# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""No-egress guarantees, proven at the socket level.

Every outbound connection made by the process is recorded. Connections to anything other than
the servers a test explicitly allows are refused (and recorded), so a regression shows up as a
failing test instead of data leaving the machine.
"""

import json
import os
import socket
import socketserver
import sys
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from hcitools.cli import main
from hcitools.mock import make_server

_real_connect = socket.socket.connect


class Egress:
    def __init__(self):
        self.allowed: set[tuple[str, int]] = set()
        self.seen: list[tuple[str, int]] = []
        self.blocked: list[tuple[str, int]] = []

    def connect(self, sock, address):
        if sock.family in (socket.AF_INET, socket.AF_INET6):
            dest = (address[0], int(address[1]))
            self.seen.append(dest)
            if dest not in self.allowed:
                self.blocked.append(dest)
                raise ConnectionRefusedError(f"egress to {dest} blocked by test")
        return _real_connect(sock, address)


@pytest.fixture
def egress(monkeypatch, tmp_path):
    e = Egress()
    monkeypatch.setattr(socket.socket, "connect", lambda sock, addr: e.connect(sock, addr))
    for v in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "NO_PROXY"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("HCITOOLS_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("HCITOOLS_POLICY", str(tmp_path / "no-policy.json"))
    return e


@pytest.fixture(scope="module")
def pc():
    srv = make_server(port=0, api="v4", num_vms=30, num_clusters=3)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield ("127.0.0.1", srv.server_address[1])
    srv.shutdown()


def _export(pc, out, *extra):
    return main(["-s", f"{pc[0]}:{pc[1]}", "-u", "admin", "-p", "nutanix/4u", "-NoVerifySSL", "-d", str(out),
                 "-f", "x.xlsx", "-quiet", "-Diagnostics", *extra])


def test_full_export_talks_only_to_the_named_server(egress, pc, tmp_path):
    egress.allowed.add(pc)
    assert _export(pc, tmp_path) == 0
    assert egress.seen and set(egress.seen) == {pc}
    assert egress.blocked == []


def test_cluster_ips_are_never_contacted_without_pedirect(egress, pc, tmp_path):
    egress.allowed.add(pc)
    assert _export(pc, tmp_path) == 0
    assert not [d for d in egress.seen if d[0].startswith("10.")]  # cluster VIPs reported by the mock PC


def test_pedirect_is_what_enables_cluster_connections(egress, pc, tmp_path, monkeypatch):
    # make the PC proxy unavailable so the opt-in direct route would be tried
    from hcitools.collect import pe

    import itertools

    counter = itertools.count()
    monkeypatch.setattr(pe, "_norm", lambda u: f"no-match-{next(counter)}")  # proxy answers never validate
    egress.allowed.add(pc)
    assert _export(pc, tmp_path, "-PEDirect") == 0
    assert any(d[0].startswith("10.") for d in egress.blocked), "direct connections only happen with -PEDirect"


def test_proxy_environment_variables_are_ignored(egress, pc, tmp_path, monkeypatch):
    for v in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(v, "http://203.0.113.9:3128")
    egress.allowed.add(pc)
    assert _export(pc, tmp_path) == 0
    assert ("203.0.113.9", 3128) not in egress.seen


def test_netrc_is_ignored(egress, pc, tmp_path, monkeypatch):
    (tmp_path / ".netrc").write_text("machine 127.0.0.1 login admin password nutanix/4u\n")
    monkeypatch.setenv("NETRC", str(tmp_path / ".netrc"))
    egress.allowed.add(pc)
    rc = main(["-s", f"{pc[0]}:{pc[1]}", "-u", "nobody", "-p", "x", "-NoVerifySSL", "-d", str(tmp_path), "-quiet"])
    assert rc == 1  # .netrc credentials must not silently replace the ones given


class _Redirector(BaseHTTPRequestHandler):
    target = ""

    def log_message(self, *a):
        pass

    def do_GET(self):  # noqa: N802
        self.send_response(302)
        self.send_header("Location", self.target + self.path)
        self.end_headers()

    do_POST = do_GET


class _Sink(BaseHTTPRequestHandler):
    hits: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):  # noqa: N802
        _Sink.hits.append(dict(self.headers))
        self.send_response(200)
        self.end_headers()


def test_redirects_are_not_followed(egress, tmp_path):
    sink = ThreadingHTTPServer(("127.0.0.1", 0), _Sink)
    _Redirector.target = f"http://127.0.0.1:{sink.server_address[1]}"
    red = ThreadingHTTPServer(("127.0.0.1", 0), _Redirector)
    for s in (sink, red):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        egress.allowed.update({("127.0.0.1", red.server_address[1]), ("127.0.0.1", sink.server_address[1])})
        rc = main(["-s", f"http://127.0.0.1:{red.server_address[1]}", "-apikey", "SECRET-KEY", "-d", str(tmp_path),
                   "-quiet"])
        assert rc == 1
        assert _Sink.hits == [], "the API key must never reach a redirect target"
    finally:
        red.shutdown()
        sink.shutdown()


# ------------------------------------------------------------------ e-mail
class _FakeSMTP(socketserver.StreamRequestHandler):
    """Minimal SMTP server that does NOT offer STARTTLS and records whether data was sent."""
    got_data = False

    def handle(self):
        w = self.wfile.write
        w(b"220 fake ESMTP\r\n")
        for raw in self.rfile:
            line = raw.decode(errors="replace").strip().upper()
            if line.startswith("EHLO"):
                w(b"250-fake\r\n250 SIZE 1000000\r\n")
            elif line.startswith("DATA"):
                _FakeSMTP.got_data = True
                w(b"354 go\r\n")
            elif line == "QUIT":
                w(b"221 bye\r\n")
                return
            else:
                w(b"250 ok\r\n")


def _attachment(tmp_path):
    f = tmp_path / "export.xlsx"
    f.write_bytes(b"secret inventory")
    return f


def test_sendmail_needs_confirmation(egress, tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "stdin", open(os.devnull))  # not a terminal, no -Yes
    rc = main(["sendmail", "-SMTPserver", "smtp.example", "-Mailto", "a@example.com", "-Mailfrom", "b@example.com",
               "-Attachment", str(_attachment(tmp_path))])
    assert rc == 2 and egress.seen == []


def test_sendmail_refuses_plaintext_when_starttls_missing(egress, tmp_path):
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _FakeSMTP)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        egress.allowed.add(("127.0.0.1", srv.server_address[1]))
        rc = main(["sendmail", "-SMTPserver", "127.0.0.1", "-SMTPport", str(srv.server_address[1]),
                   "-Mailto", "a@example.com", "-Mailfrom", "b@example.com", "-Attachment",
                   str(_attachment(tmp_path)), "-Yes"])
        assert rc == 1 and _FakeSMTP.got_data is False
    finally:
        srv.shutdown()


# ------------------------------------------------------------------ policy
def _policy(tmp_path, monkeypatch, content):
    p = tmp_path / "policy.json"
    p.write_text(content)
    monkeypatch.setenv("HCITOOLS_POLICY", str(p))


def test_policy_blocks_email(egress, tmp_path, monkeypatch, capsys):
    _policy(tmp_path, monkeypatch, json.dumps({"allow_email": False}))
    rc = main(["sendmail", "-SMTPserver", "smtp.example", "-Mailto", "a@example.com", "-Mailfrom", "b@example.com",
               "-Attachment", str(_attachment(tmp_path)), "-Yes"])
    assert rc == 2 and egress.seen == [] and "disabled by the administrator" in capsys.readouterr().err


def test_policy_blocks_insecure_tls_pedirect_and_proxy(egress, pc, tmp_path, monkeypatch):
    _policy(tmp_path, monkeypatch, json.dumps({"allow_insecure_tls": False, "allow_pe_direct": False,
                                               "allow_proxy": False}))
    base = ["-s", f"{pc[0]}:{pc[1]}", "-u", "admin", "-p", "nutanix/4u", "-d", str(tmp_path), "-quiet"]
    assert main(base + ["-NoVerifySSL"]) == 2
    assert main(base + ["-PEDirect"]) == 2
    assert main(base + ["-Proxy", "http://203.0.113.9:3128"]) == 2
    assert egress.seen == []


def test_unreadable_policy_fails_closed(egress, tmp_path, monkeypatch):
    _policy(tmp_path, monkeypatch, "{not json")
    from hcitools.gui.server import serve

    assert serve("0.0.0.0", 0, open_browser=False, allow_remote=True) == 2  # remote GUI denied


# ---------------------------------------------------------- files / parsing
def test_html_report_cannot_load_anything_external(egress, pc, tmp_path):
    egress.allowed.add(pc)
    main(["-s", f"{pc[0]}:{pc[1]}", "-u", "admin", "-p", "nutanix/4u", "-NoVerifySSL", "-c", "ExportAll2html",
          "-d", str(tmp_path), "-f", "r.html", "-quiet"])
    html = (tmp_path / "r.html").read_text()
    assert "default-src 'none'" in html and "x-dns-prefetch-control" in html
    import re

    for attr in re.findall(r'(?:src|href)\s*=\s*"(https?:[^"]+)"', html):
        assert attr == "https://github.com/maliknir/hcitools/issues", attr  # only a link the user can click


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_exports_are_private_files(egress, pc, tmp_path):
    egress.allowed.add(pc)
    assert _export(pc, tmp_path) == 0
    for f in tmp_path.iterdir():
        if f.is_file():
            assert (f.stat().st_mode & 0o077) == 0, f"{f.name} is readable by other users"


def test_merge_rejects_xml_entity_bombs(tmp_path):
    from openpyxl import Workbook

    from hcitools.merge import merge_xlsx

    good = tmp_path / "good.xlsx"
    wb = Workbook()
    wb.active.append(["VM"])
    wb.active.append(["x"])
    wb.save(good)
    evil = tmp_path / "evil.xlsx"
    with zipfile.ZipFile(good) as zin, zipfile.ZipFile(evil, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "xl/worksheets/sheet1.xml":
                doctype = (b'<!DOCTYPE worksheet [<!ENTITY lol "lol"><!ENTITY lol2 '
                           b'"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]>')
                i = data.index(b"<worksheet")
                data = data[:i] + doctype + data[i:].replace(b"</worksheet>", b"<!-- &lol2; --></worksheet>", 1)
            zout.writestr(item, data)
    with pytest.raises(Exception) as e:
        merge_xlsx([evil], tmp_path / "out.xlsx", progress=lambda m: None)
    chain, exc = [], e.value
    while exc is not None:
        chain.append(type(exc).__name__)
        exc = exc.__cause__ or exc.__context__
    assert any("Forbidden" in name for name in chain), chain  # defusedxml refused the entity declaration
    assert not Path(tmp_path / "out.xlsx").exists()


def test_user_cannot_lift_the_machine_policy(egress, tmp_path, monkeypatch):
    """HCITOOLS_POLICY (or a changed ProgramData variable) must never re-enable a denied feature."""
    from hcitools import policy

    machine = tmp_path / "machine.json"
    machine.write_text(json.dumps({"allow_email": False}))
    if os.name != "nt":
        if os.geteuid() != 0:
            pytest.skip("needs root to create a root-owned policy file")
        os.chmod(machine, 0o644)
    monkeypatch.setattr(policy, "_MACHINE_PATH_OVERRIDE", machine)
    monkeypatch.setenv("HCITOOLS_POLICY", str(tmp_path / "permissive-does-not-exist.json"))
    monkeypatch.setenv("ProgramData", str(tmp_path / "elsewhere"))
    assert policy.load()["allow_email"] is False
    (tmp_path / "permissive.json").write_text(json.dumps({"allow_email": True}))
    monkeypatch.setenv("HCITOOLS_POLICY", str(tmp_path / "permissive.json"))
    assert policy.load()["allow_email"] is False          # can't loosen
    (tmp_path / "stricter.json").write_text(json.dumps({"allow_proxy": False}))
    monkeypatch.setenv("HCITOOLS_POLICY", str(tmp_path / "stricter.json"))
    pol = policy.load()
    assert pol["allow_email"] is False and pol["allow_proxy"] is False   # can tighten


@pytest.mark.skipif(os.name == "nt", reason="POSIX ownership check")
def test_writable_machine_policy_denies_everything(tmp_path, monkeypatch):
    from hcitools import policy

    machine = tmp_path / "machine.json"
    machine.write_text(json.dumps({"allow_email": True}))
    os.chmod(machine, 0o666)  # anyone could have edited it
    monkeypatch.setattr(policy, "_MACHINE_PATH_OVERRIDE", machine)
    monkeypatch.delenv("HCITOOLS_POLICY", raising=False)
    pol = policy.load()
    assert not any(pol[k] for k in policy.KEYS) and "denied" in pol["_error"]
