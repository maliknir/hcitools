# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for the security fixes: formula injection, temp-file cleanup, TLS default."""

import csv
import json
import threading
import urllib.request
from pathlib import Path

from openpyxl import Workbook, load_workbook

from hcitools.cli import main
from hcitools.export import write_csv, write_xlsx
from hcitools.merge import merge_xlsx
from hcitools.mock import make_server
from hcitools.safe import csv_safe
from hcitools.tabs import Tab

EVIL = '=HYPERLINK("http://evil.example","click")'


def _tabs():
    return {"vInfo": Tab("vInfo", ["VM", "Annotation", "CPUs"],
                         [[EVIL, "+cmd|' /C calc'!A0", 4], ["ok-vm", "-not a formula", 2], ["@SUM(1)", None, 1]])}


def test_xlsx_never_contains_formulas(tmp_path):
    p = write_xlsx(_tabs(), tmp_path / "x.xlsx", {"server": "pc"})
    wb = load_workbook(p)
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for c in row:
                assert c.data_type != "f", f"{ws.title}!{c.coordinate} is a formula"
    # the text itself is preserved verbatim
    assert wb["vInfo"]["A2"].value == EVIL


def test_csv_values_are_neutralised(tmp_path):
    f = write_csv(_tabs(), tmp_path)[0]
    rows = list(csv.reader(f.open(encoding="utf-8-sig")))
    assert rows[1][0] == "'" + EVIL
    assert rows[1][1].startswith("'+")
    assert rows[2][1] == "'-not a formula"
    assert rows[3][0] == "'@SUM(1)"
    assert rows[1][2] == "4"  # numbers untouched
    assert csv_safe(-5) == -5


def test_merge_does_not_recreate_formulas(tmp_path):
    wb = Workbook()
    ws = wb.active
    ws.title = "vInfo"
    ws.append(["VM"])
    ws.append([EVIL])  # a hostile third-party workbook with a real formula
    src = tmp_path / "in.xlsx"
    wb.save(src)
    out = merge_xlsx([src], tmp_path / "out.xlsx", progress=lambda m: None)
    c = load_workbook(out)["vInfo"]["A2"]
    assert c.data_type != "f"


def _serve(api="v4"):
    srv = make_server(port=0, api=api, num_vms=20, num_clusters=1)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"127.0.0.1:{srv.server_address[1]}"


def test_tls_verification_is_on_by_default(tmp_path, capsys):
    srv, server = _serve()
    try:
        rc = main(["-s", server, "-u", "admin", "-p", "nutanix/4u", "-d", str(tmp_path), "-quiet"])
        assert rc == 1  # self-signed mock certificate must be rejected
        assert "could not be verified" in capsys.readouterr().err
        rc = main(["-s", server, "-u", "admin", "-p", "nutanix/4u", "-NoVerifySSL", "-d", str(tmp_path),
                   "-f", "ok.xlsx", "-quiet"])
        assert rc == 0 and (tmp_path / "ok.xlsx").exists()
        assert "WARNING" in capsys.readouterr().err
    finally:
        srv.shutdown()


def test_gui_export_leaves_no_temp_files(tmp_path, monkeypatch):
    import tempfile

    from hcitools.gui import server as gs

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    mock, pc = _serve()
    state = gs.State()
    httpd = gs.ThreadingHTTPServer(("127.0.0.1", 0), gs.make_handler(state, "tok"))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        gs._collect_job(state, {"server": pc, "user": "admin", "password": "nutanix/4u", "verify": False})
        assert state.tabs, state.job
        for fmt in ("xlsx", "csv", "html", "json"):
            req = urllib.request.Request(f"{base}/api/export?fmt={fmt}&tab=all", headers={"X-Token": "tok"})
            with urllib.request.urlopen(req) as r:
                assert r.status == 200 and len(r.read()) > 100
        # a key in the link itself is refused, so it can't end up in browser or download history
        for path in ("/api/export?fmt=xlsx&tab=all&t=tok", "/api/status?t=tok", "/api/data?t=tok"):
            try:
                urllib.request.urlopen(base + path)
                raise AssertionError(f"{path} accepted a key in the link")
            except urllib.error.HTTPError as e:
                assert e.code == 403
        leftovers = [p for p in Path(tmp_path).iterdir() if p.name.startswith("hciexp")]
        assert leftovers == []
        # and the API refuses requests without the session token
        try:
            urllib.request.urlopen(f"{base}/api/status")
            raise AssertionError("expected 403")
        except urllib.error.HTTPError as e:
            assert e.code == 403 and "token" in json.loads(e.read())["error"]
    finally:
        httpd.shutdown()
        mock.shutdown()
