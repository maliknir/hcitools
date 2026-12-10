# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Certificate pinning: a wrong certificate means nothing (no request, no credentials) is sent."""

import json
import socketserver
import ssl
import tempfile
import threading

import pytest

from hcitools import pins
from hcitools.cli import main
from hcitools.mock import make_server
from hcitools.tlsutil import self_signed_cert


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HCITOOLS_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("HCITOOLS_POLICY", str(tmp_path / "no-policy.json"))
    for v in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(v, raising=False)


@pytest.fixture(scope="module")
def pc():
    srv = make_server(port=0, api="v4", num_vms=10, num_clusters=1)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


class _Recorder(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            data = self.connection.recv(65536)
        except (ssl.SSLError, OSError):
            data = b""
        self.server.received.append(data)


@pytest.fixture
def listener():
    """A TLS server that only records what reaches it after the handshake."""
    tmp = tempfile.mkdtemp(prefix="hcipin")
    cp, kp = self_signed_cert(tmp, "listener.local")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cp, kp)
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Recorder)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.received = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv, f"127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _export(server, out, *extra):
    return main(["-s", server, "-u", "admin", "-p", "nutanix/4u", "-d", str(out), "-f", "x.xlsx", "-quiet", *extra])


def test_wrong_pin_sends_nothing(listener, tmp_path, capsys):
    srv, server = listener
    rc = _export(server, tmp_path, "-PinCert", "00" * 32)
    assert rc != 0
    assert "MISMATCH" in capsys.readouterr().err
    assert all(b"nutanix" not in d and b"Authorization" not in d and d == b"" for d in srv.received)


def test_correct_pin_connects(pc, tmp_path):
    fp = pins.fetch(pc)["sha256"]
    assert _export(pc, tmp_path, "-PinCert", pins.pretty(fp)) == 0
    assert (tmp_path / "x.xlsx").exists()


def test_unverified_self_signed_is_refused_by_default(pc, tmp_path, capsys):
    assert _export(pc, tmp_path) != 0
    assert "hcitools trust" in capsys.readouterr().err


def test_stored_pin_is_used_automatically(pc, tmp_path):
    info = pins.fetch(pc)
    assert main(["trust", "-s", pc, "-fingerprint", info["sha256"]]) == 0
    assert pins.get(pc) == info["sha256"]
    assert _export(pc, tmp_path) == 0
    from openpyxl import load_workbook
    rows = list(load_workbook(tmp_path / "x.xlsx", read_only=True)["vSource"].iter_rows(values_only=True))
    tls = rows[1][rows[0].index("TLS")]
    assert tls.startswith("pinned certificate")


def test_trust_with_wrong_fingerprint_stores_nothing(pc):
    assert main(["trust", "-s", pc, "-fingerprint", "ab" * 32]) != 0
    assert pins.get(pc) is None


def test_trust_needs_confirmation_when_not_interactive(pc, monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    assert main(["trust", "-s", pc]) != 0
    assert pins.get(pc) is None


def test_stored_pin_mismatch_blocks_connection(listener, tmp_path, capsys):
    srv, server = listener
    pins.store(server, "cd" * 32, "someone else")
    assert _export(server, tmp_path) != 0
    assert "MISMATCH" in capsys.readouterr().err
    assert all(d == b"" for d in srv.received)


def test_pin_options_are_exclusive(pc, tmp_path):
    assert _export(pc, tmp_path, "-PinCert", "00" * 32, "-NoVerifySSL") != 0
    assert not (tmp_path / "x.xlsx").exists()


def test_gui_trust_refuses_changed_certificate(pc):
    import urllib.error
    import urllib.request

    from hcitools.gui import server as gs
    httpd = gs.ThreadingHTTPServer(("127.0.0.1", 0), gs.make_handler(gs.State(), "tok"))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"

    def post(path, body):
        req = urllib.request.Request(base + path, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json", "X-Token": "tok"})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")
    status, info = post("/api/certificate", {"server": pc})
    assert status == 200 and len(info["sha256"]) == 64
    assert post("/api/trust", {"server": pc, "sha256": "ef" * 32})[0] == 409
    assert pins.get(pc) is None
    assert post("/api/trust", {"server": pc, "sha256": info["sha256"]})[0] == 200
    assert pins.get(pc) == info["sha256"]
    httpd.shutdown()
