# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Credential store, token and GUI-hardening tests (run on Windows, macOS and Linux in CI)."""

import io
import os
import sys
import threading
import urllib.error
import urllib.request

import keyring
import pytest
from keyring.backend import KeyringBackend

from hcitools import secret
from hcitools.cli import main
from hcitools.mock import make_server


class MemoryKeyring(KeyringBackend):
    priority = 1

    def __init__(self):
        super().__init__()
        self.store = {}

    def get_password(self, service, username):
        return self.store.get((service, username))

    def set_password(self, service, username, password):
        self.store[(service, username)] = password

    def delete_password(self, service, username):
        self.store.pop((service, username))


@pytest.fixture
def memkeyring(tmp_path, monkeypatch):
    monkeypatch.setenv("HCITOOLS_HOME", str(tmp_path / "home"))
    for v in ("HCITOOLS_PASSWORD", "HCITOOLS_API_KEY", "HCITOOLS_USER"):
        monkeypatch.delenv(v, raising=False)
    old = keyring.get_keyring()
    kr = MemoryKeyring()
    keyring.set_keyring(kr)
    yield kr
    keyring.set_keyring(old)


@pytest.fixture(scope="module")
def pc():
    srv = make_server(port=0, api="v4", num_vms=12, num_clusters=1)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _stdin(monkeypatch, text):
    monkeypatch.setattr(sys, "stdin", io.StringIO(text))


def test_cred_add_list_use_remove(memkeyring, pc, tmp_path, monkeypatch, capsys):
    _stdin(monkeypatch, "nutanix/4u\n")
    assert main(["cred", "add", "-s", f"https://{pc}/", "-u", "admin", "-stdin"]) == 0
    assert ("HCITools:" + pc, "admin") in memkeyring.store
    capsys.readouterr()
    assert main(["cred", "list"]) == 0
    out = capsys.readouterr().out
    assert pc in out and "admin" in out and "nutanix" not in out  # index never holds the secret
    index = (tmp_path / "home" / "credentials.json").read_text()
    assert "nutanix" not in index

    # no -p at all: the password comes from the store, and no plain-text warning is printed
    rc = main(["-s", pc, "-u", "admin", "-NoVerifySSL", "-d", str(tmp_path), "-f", "a.xlsx", "-quiet"])
    assert rc == 0 and (tmp_path / "a.xlsx").exists()
    # not even -u: the single stored user for this server is used
    rc = main(["-s", pc, "-NoVerifySSL", "-d", str(tmp_path), "-f", "b.xlsx", "-quiet"])
    assert rc == 0

    assert main(["cred", "remove", "-s", pc, "-u", "admin"]) == 0
    assert memkeyring.store == {}


def test_passthrough_uses_stored_api_key(memkeyring, pc, tmp_path, monkeypatch):
    _stdin(monkeypatch, "demo-key\n")
    assert main(["cred", "add", "-s", pc, "-apikey", "-stdin"]) == 0
    rc = main(["-s", pc, "-passthroughAuth", "-NoVerifySSL", "-d", str(tmp_path), "-f", "k.xlsx", "-quiet"])
    assert rc == 0


def test_passthrough_without_any_key_is_a_usage_error(memkeyring, pc, tmp_path):
    assert main(["-s", pc, "-passthroughAuth", "-NoVerifySSL", "-d", str(tmp_path), "-quiet"]) == 2


def test_plain_password_warns_token_does_not(memkeyring, pc, tmp_path, capsys):
    main(["-s", pc, "-u", "admin", "-p", "nutanix/4u", "-NoVerifySSL", "-d", str(tmp_path), "-f", "p.xlsx"])
    assert "plain-text -p" in capsys.readouterr().err
    tok = secret.encrypt("nutanix/4u") if os.name == "nt" else secret._encrypt_v1("nutanix/4u")
    main(["-s", pc, "-u", "admin", "-p", tok, "-NoVerifySSL", "-d", str(tmp_path), "-f", "t.xlsx"])
    assert "plain-text -p" not in capsys.readouterr().err


def test_token_format_per_os():
    if os.name == "nt":
        tok = secret.encrypt("pa$$")
        assert tok.startswith(secret.PREFIX_V2) and secret.decrypt(tok) == "pa$$"  # DPAPI
    else:
        with pytest.raises(secret.SecretError, match="cred add"):  # no recoverable strings are made
            secret.encrypt("pa$$")
        with pytest.raises(secret.SecretError):
            secret.decrypt(secret.PREFIX_V2 + "AAAA")


@pytest.mark.skipif(os.name == "nt", reason="Linux/macOS behaviour")
def test_encrypt_command_refuses_and_points_to_vault(capsys):
    assert main(["encrypt", "whatever"]) == 2
    err = capsys.readouterr()
    assert "cred add" in err.err and "_HCIPWD" not in err.out + err.err


def test_old_weak_string_still_works_but_warns(memkeyring, pc, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(secret, "_warned_v1", False)
    tok = secret._encrypt_v1("nutanix/4u")
    assert main(["-s", pc, "-u", "admin", "-p", tok, "-NoVerifySSL", "-d", str(tmp_path), "-f", "o.xlsx"]) == 0
    err = capsys.readouterr().err
    assert "other users of this computer" in err and "cred add" in err


@pytest.mark.skipif(os.name != "nt", reason="DPAPI is Windows-only")
def test_dpapi_rejects_tampering():
    tok = secret.encrypt("x")
    raw = bytearray(__import__("base64").b64decode(tok[len(secret.PREFIX_V2):]))
    raw[-1] ^= 0xFF
    with pytest.raises(secret.SecretError):
        secret.decrypt(secret.PREFIX_V2 + __import__("base64").b64encode(bytes(raw)).decode())


@pytest.mark.skipif(os.name != "nt", reason="real Windows Credential Manager only on Windows")
def test_windows_credential_manager_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("HCITOOLS_HOME", str(tmp_path))
    ok, info = secret.store_available()
    assert ok, info
    secret.cred_set("ci-test.invalid", "ci-user", "s3cret")
    try:
        assert secret.cred_get("ci-test.invalid", "ci-user") == "s3cret"
    finally:
        assert secret.cred_delete("ci-test.invalid", "ci-user")
    assert secret.cred_get("ci-test.invalid", "ci-user") is None


# ------------------------------------------------------------------- GUI
def test_gui_refuses_remote_bind_without_flag(capsys):
    from hcitools.gui.server import serve

    assert serve("0.0.0.0", 0, open_browser=False) == 2
    assert "AllowRemote" in capsys.readouterr().err


def _gui(state, allowed=None):
    from hcitools.gui import server as gs

    httpd = gs.ThreadingHTTPServer(("127.0.0.1", 0), gs.make_handler(state, "tok"))
    port = httpd.server_address[1]
    httpd.RequestHandlerClass = gs.make_handler(state, "tok", allowed or {f"127.0.0.1:{port}"})
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{port}"


def test_gui_headers_and_dns_rebinding_guard(memkeyring):
    from hcitools.gui import server as gs

    httpd, base = _gui(gs.State())
    try:
        with urllib.request.urlopen(base + "/") as r:
            assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
            assert r.headers["X-Frame-Options"] == "DENY" and r.headers["Referrer-Policy"] == "no-referrer"
        req = urllib.request.Request(base + "/api/status", headers={"Host": "evil.example:80", "X-Token": "tok"})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req)
        assert e.value.code == 421
        # form-encoded cross-site POSTs are rejected even before auth matters
        req = urllib.request.Request(base + "/api/prefs", data=b"x=1", headers={"X-Token": "tok"})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req)
        assert e.value.code == 415
    finally:
        httpd.shutdown()


def test_gui_remember_saves_only_after_success(memkeyring, pc):
    from hcitools.gui import server as gs

    st = gs.State()
    gs._collect_job(st, {"server": pc, "user": "admin", "password": "wrong", "verify": False, "remember": True})
    assert st.job["error"] and memkeyring.store == {}
    st = gs.State()
    gs._collect_job(st, {"server": pc, "user": "admin", "password": "nutanix/4u", "verify": False, "remember": True})
    assert st.tabs and memkeyring.store[("HCITools:" + pc, "admin")] == "nutanix/4u"
    # next time: no password typed, the stored one is used
    st = gs.State()
    gs._collect_job(st, {"server": pc, "user": "admin", "password": "", "verify": False})
    assert st.tabs and any("credential store" in m for m in st.job["log"])
