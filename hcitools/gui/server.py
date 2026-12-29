# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""GUI backend: a small local web server driving viewer.html.

Binds to 127.0.0.1 by default and protects every API call with a random
session token (given once in the URL fragment, then sent only as a request header), so other users/sites cannot drive it.
"""

from __future__ import annotations

import json
import re
import secrets
import sys
import tempfile
import threading
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .. import DISCLAIMER_SHORT, TOOL_NAME, __version__
from ..client import ApiError, PrismClient
from ..collect import collect
from ..export import (default_filename, tabs_payload, viewer_template, write_csv, write_html, write_json,
                      write_xlsx)
from ..health import run_checks
from ..prefs import DEFAULTS
from ..prefs import load as load_prefs
from ..prefs import save as save_prefs
from .. import pins
from ..pins import get as stored_pin
from ..policy import PolicyError, require
from ..secret import SecretError, cred_get, cred_list, cred_set, decrypt, store_available
from ..tabs import build_tabs


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.inventory: dict | None = None
        self.tabs: dict | None = None
        self.prefs = load_prefs()
        self.options = {"exclude_annotations": False, "exclude_tags": False}
        self.job = {"running": False, "log": [], "error": None, "done": False}
        self.client = None

    def rebuild(self):
        health = run_checks(self.inventory, self.prefs)
        self.tabs = build_tabs(self.inventory, health, **self.options)


def _collect_job(state: State, params: dict) -> None:
    def progress(msg):
        with state.lock:
            state.job["log"].append(msg)
    try:
        if not params.get("verify", True):
            require("allow_insecure_tls")
        if params.get("pedirect"):
            require("allow_pe_direct")
        server = params["server"]
        user = (params.get("user") or "").strip() or None
        typed_pwd = params.get("password") or ""
        key = (params.get("apikey") or "").strip() or None
        pwd = decrypt(typed_pwd) if typed_pwd else None
        if not key and not user:
            key = cred_get(server, None, apikey=True)
            if not key:
                raise ValueError("Enter a user name and password or an API key - nothing is stored for this server")
            progress("Using the API key stored in the OS credential store")
        if user and not key and pwd is None:
            pwd = cred_get(server, user)
            if pwd is None:
                raise ValueError(f"No password entered and none stored for {user}@{server}")
            progress("Using the password stored in the OS credential store")
        client = PrismClient(server, user, pwd or "", key,
                             verify_ssl=(params.get("cacert") or True) if params.get("verify", True) else False,
                             pin=(stored_pin(server) if params.get("verify", True) else None),
                             timeout=int(params.get("timeout") or 60),
                             progress=progress)
        inv = collect(client, api=params.get("api") or "auto", with_stats=not params.get("nostats"),
                      pe_data=not params.get("nope"), pe_direct=bool(params.get("pedirect")),
                      with_cvms=bool(params.get("cvm")))
        if params.get("remember"):
            # only after a successful login, so a mistyped password is never stored
            try:
                if (params.get("apikey") or "").strip():
                    cred_set(server, None, params["apikey"].strip(), apikey=True)
                    progress("API key saved to the OS credential store")
                elif typed_pwd and user:
                    cred_set(server, user, decrypt(typed_pwd))
                    progress("Password saved to the OS credential store")
            except SecretError as exc:
                progress(f"Could not save credentials: {exc}")
        with state.lock:
            state.inventory = inv
            state.client = client
            state.options = {"exclude_annotations": bool(params.get("exclude_annotations")),
                             "exclude_tags": bool(params.get("exclude_tags"))}
            state.rebuild()
            state.job.update(running=False, done=True)
    except ApiError as exc:
        with state.lock:
            state.job.update(running=False, error=str(exc), cert_error=exc.cert_error)
    except (SecretError, ValueError, PolicyError) as exc:
        with state.lock:
            state.job.update(running=False, error=str(exc))
    except Exception as exc:  # noqa: BLE001
        with state.lock:
            state.job.update(running=False, error=f"{type(exc).__name__}: {exc}")
            state.job["log"].append(traceback.format_exc(limit=3))


SECURITY_HEADERS = {
    # the viewer is a single self-contained page: no third-party origins at all
    "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                               "img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                               "form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def make_handler(state: State, token: str, allowed_hosts: set[str] | None = None, tls: bool = False):
    class H(BaseHTTPRequestHandler):
        server_version = f"{TOOL_NAME}/{__version__}"
        sys_version = ""

        def log_message(self, *a):
            pass

        def end_headers(self):
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            if tls:
                self.send_header("Strict-Transport-Security", "max-age=86400")
            super().end_headers()

        def _host_ok(self) -> bool:
            """Block DNS-rebinding: a hostile site's hostname resolving to 127.0.0.1 must not reach us."""
            if not allowed_hosts:
                return True
            return (self.headers.get("Host") or "").lower() in allowed_hosts

        def _json(self, code, obj):
            body = json.dumps(obj, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authed(self, q) -> bool:
            # header only: a key in a link would end up in browser and download history
            return secrets.compare_digest(self.headers.get("X-Token", ""), token)

        def do_GET(self):  # noqa: N802
            if not self._host_ok():
                return self._json(421, {"error": "unexpected Host header"})
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path in ("/", "/index.html"):
                html = viewer_template().encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
                return
            if not self._authed(q):
                return self._json(403, {"error": "bad or missing session token - reopen the URL printed by 'hcitools gui'"})
            if u.path == "/api/status":
                with state.lock:
                    return self._json(200, {**state.job, "has_data": state.tabs is not None,
                                            "version": __version__})
            if u.path == "/api/data":
                with state.lock:
                    if not state.tabs:
                        return self._json(404, {"error": "no data"})
                    return self._json(200, tabs_payload(state.tabs, state.inventory["source"], state.inventory["errors"]))
            if u.path == "/api/prefs":
                return self._json(200, {"prefs": state.prefs, "defaults": DEFAULTS})
            if u.path == "/api/creds":
                ok, info = store_available()
                return self._json(200, {"available": ok, "store": info, "items": cred_list()})
            if u.path == "/api/export":
                return self._export(q)
            return self._json(404, {"error": "not found"})

        def do_POST(self):  # noqa: N802
            if not self._host_ok():
                return self._json(421, {"error": "unexpected Host header"})
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if not self._authed(q):
                return self._json(403, {"error": "bad token"})
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n > 1_000_000:
                return self._json(413, {"error": "request too large"})
            if "application/json" not in (self.headers.get("Content-Type") or ""):
                return self._json(415, {"error": "JSON only"})
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self._json(400, {"error": "bad JSON"})
            if u.path == "/api/certificate":
                # show the certificate a server presents (TLS handshake only, nothing is sent)
                try:
                    info = pins.fetch(str(body.get("server", "")))
                    info["pretty"] = pins.pretty(info["sha256"])
                    info["trusted"] = pins.get(str(body.get("server", ""))) == info["sha256"]
                    return self._json(200, info)
                except pins.PinError as exc:
                    return self._json(400, {"error": str(exc)})
            if u.path == "/api/trust":
                # pin only the exact fingerprint the user was shown and confirmed
                server, fp = str(body.get("server", "")), str(body.get("sha256", ""))
                try:
                    current = pins.fetch(server)
                    if current["sha256"] != pins.normalize(fp):
                        return self._json(409, {"error": "The server now presents a different certificate than the "
                                                         "one you confirmed - not trusted."})
                    pins.store(server, current["sha256"], current.get("subject", ""))
                    return self._json(200, {"ok": True})
                except pins.PinError as exc:
                    return self._json(400, {"error": str(exc)})
            if u.path == "/api/connect":
                with state.lock:
                    if state.job["running"]:
                        return self._json(409, {"error": "collection already running"})
                    state.job = {"running": True, "log": [], "error": None, "done": False}
                threading.Thread(target=_collect_job, args=(state, body), daemon=True).start()
                return self._json(202, {"ok": True})
            if u.path == "/api/prefs":
                with state.lock:
                    for k, v in (body.get("prefs") or {}).items():
                        if k in DEFAULTS:
                            state.prefs[k] = type(DEFAULTS[k])(v)
                    save_prefs(state.prefs)
                    if state.inventory:
                        state.rebuild()
                return self._json(200, {"ok": True, "prefs": state.prefs})
            return self._json(404, {"error": "not found"})

        def _export(self, q):
            with state.lock:
                if not state.tabs:
                    return self._json(404, {"error": "connect first"})
                tabs = state.tabs
                src, errs, inv = state.inventory["source"], state.inventory["errors"], state.inventory
            fmt = q.get("fmt", "xlsx")
            which = q.get("tab", "all")
            db = q.get("db") == "1"
            if which != "all":
                tabs = {which: tabs[which]} if which in tabs else {}
            if q.get("anon") == "1" and fmt != "diag":
                from ..anonymize import anonymize
                tabs, src, errs, _ = anonymize(inv, tabs)
                inv = None  # never ship the raw inventory with an anonymized export
            # build the file in a private temp dir that is always removed, even on error
            with tempfile.TemporaryDirectory(prefix="hciexp") as td:
                path, ctype = self._build_export(Path(td), fmt, which, tabs, src, errs, inv, db)
                data = path.read_bytes()
                fname = path.name
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", fname)[:150]  # no quotes / CR / LF from user-typed server names
            self.send_header("Content-Disposition", f'attachment; filename="{safe}"')
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        @staticmethod
        def _build_export(tmp, fmt, which, tabs, src, errs, inv, db):
            if fmt == "diag":
                from ..diagnostics import write as write_diag
                with state.lock:
                    inv = state.inventory
                path = write_diag(state.client, inv, tmp / default_filename(src, "json").replace(
                    "HCITools_", "HCITools_diagnostics_"))
                return path, "application/json"
            if fmt == "csv" and len(tabs) == 1:
                path = write_csv(tabs, tmp, db_columns=db)[0]
                ctype = "text/csv"
            elif fmt == "csv":
                import zipfile
                files = write_csv(tabs, tmp / "csv", db_columns=db)
                path = tmp / default_filename(src, "zip")
                with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
                    for f in files:
                        z.write(f, f.name)
                ctype = "application/zip"
            elif fmt == "html":
                path = write_html(tabs, tmp / default_filename(src, "html"), src, errs)
                ctype = "text/html"
            elif fmt == "json":
                path = write_json(tabs, tmp / default_filename(src, "json"), src, inventory=inv, errors=errs)
                ctype = "application/json"
            else:
                name = default_filename(src, "xlsx")
                if which != "all":
                    name = name.replace("HCITools_", f"HCITools_{which}_")
                path = write_xlsx(tabs, tmp / name, src, db_columns=db, errors=errs)
                ctype = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            return path, ctype

    return H


LOOPBACK = {"127.0.0.1", "localhost", "::1"}
# Used only to recognise a wildcard -host value; binding to it still requires -AllowRemote and the policy.
WILDCARD = {"0.0.0.0", "::"}  # nosec B104


def serve(host: str = "127.0.0.1", port: int = 0, open_browser: bool = True, allow_remote: bool = False,
          cert: str | None = None, key: str | None = None) -> int:
    import socket
    import ssl

    from ..tlsutil import cert_fingerprint, self_signed_cert

    remote = host not in LOOPBACK
    if remote:
        try:
            require("allow_remote_gui")
        except PolicyError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
    if remote and not allow_remote:
        print(f"Refusing to listen on {host}: the GUI handles Prism credentials and is meant for this machine only.\n"
              "If you really need remote access, add -AllowRemote (the GUI is then served over HTTPS).",
              file=sys.stderr)
        return 2
    if bool(cert) != bool(key):
        print("Error: -cert and -key must be given together", file=sys.stderr)
        return 2

    state = State()
    token = secrets.token_urlsafe(24)
    use_tls = remote or bool(cert)
    display_host = "127.0.0.1" if not remote else (socket.getfqdn() if host in WILDCARD else host)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET

    class Server(ThreadingHTTPServer):
        address_family = family

    srv = Server((host, port), make_handler(state, token, None, use_tls))
    actual_port = srv.server_address[1]
    if not remote:
        allowed = {f"127.0.0.1:{actual_port}", f"localhost:{actual_port}", f"[::1]:{actual_port}"}
        srv.RequestHandlerClass = make_handler(state, token, allowed, use_tls)
    fp = None
    if use_tls:
        tmpdir = tempfile.mkdtemp(prefix="hcigui")
        if not cert:
            sans = sorted({display_host, socket.gethostname(), "localhost", "127.0.0.1"}
                          | ({host} if host not in WILDCARD else set()))
            cert, key = self_signed_cert(tmpdir, display_host, sans)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        fp = cert_fingerprint(cert)
    scheme = "https" if use_tls else "http"
    url = f"{scheme}://{display_host}:{actual_port}/#t={token}"
    print(f"{TOOL_NAME} {__version__} - {DISCLAIMER_SHORT}", flush=True)
    print(f"GUI running at:\n  {url}", flush=True)
    if remote:
        print("WARNING: reachable from the network. Anyone with this URL (it contains the session token) can use it.",
              file=sys.stderr)
    if fp:
        print(f"TLS certificate SHA-256 fingerprint (check it in the browser before trusting):\n  {fp}", flush=True)
    print("Press Ctrl+C to quit.", flush=True)
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("bye")
    return 0
