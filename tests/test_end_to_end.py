# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""End-to-end tests: run every API generation against the built-in mock Prism."""

import threading

import pytest
from openpyxl import load_workbook

from hcitools.cli import main
from hcitools.mock import make_server


@pytest.fixture(scope="module", params=["v4", "v3", "v2"])
def mock(request):
    srv = make_server(port=0, api=request.param, num_vms=60, num_clusters=3)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield request.param, f"127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_export_all_xlsx(mock, tmp_path):
    api, server = mock
    rc = main(["-s", server, "-u", "admin", "-p", "nutanix/4u", "-NoVerifySSL", "-c", "ExportAll2xlsx",
               "-d", str(tmp_path), "-f", "out.xlsx", "-quiet"])
    assert rc == 0
    wb = load_workbook(tmp_path / "out.xlsx", read_only=True)
    names = [ws.title for ws in wb.worksheets]
    for tab in ("vInfo", "vCPU", "vMemory", "vDisk", "vPartition", "vHost", "vCluster", "vHealth", "vMetaData"):
        assert tab in names
    rows = list(wb["vInfo"].iter_rows(values_only=True))
    header = rows[0]
    # RVTools-compatible columns used by downstream importers
    for col in ("VM", "Powerstate", "CPUs", "Memory", "Provisioned MiB", "In Use MiB",
                "OS according to the configuration file", "VM UUID"):
        assert col in header
    assert len(rows) > 1
    hosts = list(wb["vHost"].iter_rows(values_only=True))
    assert len(hosts) > 1


def test_single_tab_csv_and_dbcolumns(mock, tmp_path):
    api, server = mock
    rc = main(["-s", server, "-apikey", "demo-key", "-NoVerifySSL", "-c", "ExportvInfo2csv", "-DBColumnNames",
               "-d", str(tmp_path), "-quiet"])
    assert rc == 0
    text = (tmp_path / "HCITools_tabvInfo.csv").read_text(encoding="utf-8-sig")
    assert text.splitlines()[0].startswith("vm,powerstate")


def test_bad_password(mock, tmp_path):
    api, server = mock
    assert main(["-s", server, "-u", "admin", "-p", "nope", "-NoVerifySSL", "-d", str(tmp_path), "-quiet"]) == 1


def test_encrypted_password_roundtrip():
    import os

    from hcitools.secret import _encrypt_v1, decrypt, encrypt

    if os.name == "nt":
        tok = encrypt("s3cret!")  # DPAPI (_HCIPWD2)
        assert tok.startswith("_HCIPWD2:") and decrypt(tok) == "s3cret!"
    legacy = _encrypt_v1("old")  # tokens made by 1.0.0 keep working everywhere
    assert legacy.startswith("_HCIPWD1:") and decrypt(legacy) == "old"
