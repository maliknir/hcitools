# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""-CVM: controller VM size and consumption (vCVM tab, vCluster totals, vHealth checks)."""

import threading

import pytest
from openpyxl import load_workbook

from hcitools.cli import main
from hcitools.mock import make_server


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HCITOOLS_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("HCITOOLS_POLICY", str(tmp_path / "no-policy.json"))


def _run(api, out, *extra, clusters=3):
    srv = make_server(port=0, api=api, num_vms=30, num_clusters=clusters)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        rc = main(["-s", f"127.0.0.1:{srv.server_address[1]}", "-u", "admin", "-p", "nutanix/4u", "-NoVerifySSL",
                   "-d", str(out), "-f", "x.xlsx", "-quiet", *extra])
        return rc
    finally:
        srv.shutdown()


def _tab(path, name):
    rows = list(load_workbook(path, read_only=True)[name].iter_rows(values_only=True))
    return [dict(zip(rows[0], r)) for r in rows[1:]], rows[0]


def test_off_by_default(tmp_path):
    assert _run("v4", tmp_path) == 0
    wb = load_workbook(tmp_path / "x.xlsx", read_only=True)
    assert "vCVM" not in wb.sheetnames
    assert "CVM vCPUs" not in next(wb["vCluster"].iter_rows(values_only=True))


@pytest.mark.parametrize("api,expected", [("v4", 10), ("v3", 10), ("v2", 4)])
def test_cvm_tab(tmp_path, api, expected):
    assert _run(api, tmp_path, "-CVM") == 0
    rows, cols = _tab(tmp_path / "x.xlsx", "vCVM")
    assert len(rows) == expected
    hosts, _ = _tab(tmp_path / "x.xlsx", "vHost")
    by_host = {h["Host"]: h for h in hosts}
    for r in rows:
        assert r["CVM"].endswith("-CVM") and r["vCPUs"] and r["Memory MiB"]
        h = by_host[r["Host"]]  # every CVM is placed on a real host
        assert r["Cluster"] == h["Cluster"] and r["CVM IP"] == h["CVM IP"]
        assert r["Host memory left for VMs MiB"] == h["# Memory"] - r["Memory MiB"]
        if r["Powerstate"] == "poweredOn":
            assert r["CPU usage %"] is not None and r["Memory usage %"] is not None
    clusters, _ = _tab(tmp_path / "x.xlsx", "vCluster")
    for c in clusters:
        mine = [r for r in rows if r["Cluster"] == c["Name"]]
        assert c["CVM vCPUs"] == sum(r["vCPUs"] for r in mine)
        assert c["Memory for VMs GiB"] < c["TotalMemory GiB"]


def test_cvm_health_checks(tmp_path):
    assert _run("v4", tmp_path, "-CVM") == 0
    health, _ = _tab(tmp_path / "x.xlsx", "vHealth")
    types = {r["Message type"] for r in health}
    assert {"CVM not running", "CVM CPU high", "CVM size mismatch"} <= types
    down = [r for r in health if r["Message type"] == "CVM not running"]
    assert down and all(r["Severity"] == "Critical" for r in down)


def test_no_stats_keeps_size_drops_usage(tmp_path):
    assert _run("v4", tmp_path, "-CVM", "-NoStats") == 0
    rows, _ = _tab(tmp_path / "x.xlsx", "vCVM")
    assert all(r["vCPUs"] and r["CPU usage %"] is None for r in rows)


def test_cvm_anonymized(tmp_path):
    assert _run("v4", tmp_path, "-CVM", "-Anonymize") == 0
    rows, _ = _tab(tmp_path / "x.xlsx", "vCVM")
    assert rows and all(r["CVM"].startswith("cvm-") for r in rows)
    import zipfile
    with zipfile.ZipFile(tmp_path / "x.xlsx") as z:
        xml = "".join(z.read(n).decode("utf-8", "replace") for n in z.namelist() if n.endswith(".xml"))
    assert "-CVM" not in xml and "23SM" not in xml  # CVM names carry block serials


def test_groups_request_filters_cvms(monkeypatch):
    from hcitools.client import PrismClient
    from hcitools.collect.cvm import collect_cvms
    seen = []

    def fake_groups(self, et, attrs, page=500, filter_criteria=None):
        seen.append((et, filter_criteria))
        return {}
    monkeypatch.setattr(PrismClient, "groups", fake_groups)
    inv = {"hosts": [], "clusters": [], "errors": []}
    c = PrismClient.__new__(PrismClient)
    c.progress = lambda *a, **k: None
    collect_cvms(c, inv, "v4")
    assert seen == [("mh_vm", "is_cvm==1")] and inv["cvms"] == [] and inv["errors"] == []


def _hosts(path):
    rows, _ = _tab(path, "vHost")
    return {r["Host"]: r for r in rows}


def test_v3_thread_counts_match_v4(tmp_path):
    assert _run("v4", tmp_path / "a") == 0
    assert _run("v3", tmp_path / "b") == 0
    a, b = _hosts(tmp_path / "a" / "x.xlsx"), _hosts(tmp_path / "b" / "x.xlsx")
    assert a.keys() == b.keys()
    for name in a:
        assert b[name]["# Threads"] == a[name]["# Threads"] > b[name]["# Cores"]
        assert b[name]["HT Active"] is True


def test_v3_without_pe_leaves_threads_empty_not_wrong(tmp_path):
    assert _run("v3", tmp_path, "-NoPE", "-CVM") == 0
    hosts = _hosts(tmp_path / "x.xlsx")
    assert all(h["# Threads"] is None and h["HT Active"] is None for h in hosts.values())
    cvms, _ = _tab(tmp_path / "x.xlsx", "vCVM")
    assert all(c["vCPUs % of host threads"] is None for c in cvms)
    clusters, _ = _tab(tmp_path / "x.xlsx", "vCluster")
    assert all(c["NumCpuThreads"] is None for c in clusters)
    health, _ = _tab(tmp_path / "x.xlsx", "vHealth")
    assert [r for r in health if r["Message type"] == "CPU threads unknown"]
    src, _ = _tab(tmp_path / "x.xlsx", "vSource")
    assert "-NoPE" in src[0]["Notes"]
