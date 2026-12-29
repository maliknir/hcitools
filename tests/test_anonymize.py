# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""-Anonymize: no original identifier from the (mock) environment survives in any export format."""

import json
import re
import threading
import zipfile

import pytest
from openpyxl import load_workbook

from hcitools.cli import main
from hcitools.mock import make_server

UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
MAC = re.compile(r"\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b", re.I)
IDENT_KEYS = {"name", "vm_name", "host_name", "cluster_name", "description", "serial", "block_serial", "fqdn",
              "hostname", "iqn", "owner", "project", "subnet_name", "container_name", "vpc", "policy_name"}
KEEP = {"default", "vs0", "admin"}  # generic values that are kept on purpose (admin is the mock's user)
GENERIC = re.compile(r"^(eth|br|bond)\d+$|^nvidia ", re.I)  # NIC device names, GPU profiles: not identifying


@pytest.fixture(scope="module")
def pc():
    srv = make_server(port=0, api="v4", num_vms=40, num_clusters=3)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HCITOOLS_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("HCITOOLS_POLICY", str(tmp_path / "no-policy.json"))


def _sensitive(server):
    """Every identifier the real export would contain, gathered from the raw inventory."""
    raw_dir = __import__("tempfile").mkdtemp()
    assert main(["-s", server, "-u", "admin", "-p", "nutanix/4u", "-NoVerifySSL", "-c", "ExportAll2json", "-CVM",
                 "-d", raw_dir, "-f", "raw.json", "-quiet"]) == 0
    blob = open(f"{raw_dir}/raw.json", encoding="utf-8").read()
    data = json.loads(blob)
    found = set(UUID.findall(blob)) | set(MAC.findall(blob))
    found |= {ip for ip in IPV4.findall(blob) if ip != "0.0.0.0"}

    def walk(o, key=None):
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, k)
        elif isinstance(o, list):
            for v in o:
                walk(v, key)
        elif isinstance(o, str) and key in IDENT_KEYS and len(o) >= 3 and o.lower() not in KEEP \
                and not GENERIC.search(o):
            found.add(o)
    walk(data["inventory"])
    found.add(data["source"]["pc_name"])
    found.add(server)
    return found, data


def _text_of(path):
    if path.suffix == ".xlsx":
        with zipfile.ZipFile(path) as z:
            return "\n".join(z.read(n).decode("utf-8", "replace") for n in z.namelist() if n.endswith(".xml"))
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix == ".html":  # only the embedded data; the static viewer (author credits etc.) is not data
        from hcitools.export import viewer_template
        head, _, tail = viewer_template().partition("/*__HCI_DATA__*/null")
        text = text[len(head):len(text) - len(tail)]
    return text


def _leaks(text, secrets):
    out = []
    for s in secrets:
        if re.search(r"(?<![A-Za-z0-9_-])" + re.escape(s) + r"(?![A-Za-z0-9_-])", text, re.I):
            out.append(s)
    return out


@pytest.mark.parametrize("fmt", ["xlsx", "csv", "html", "json"])
def test_no_original_identifier_survives(pc, tmp_path, fmt):
    secrets, _ = _sensitive(pc)
    assert len(secrets) > 100  # sanity: the mock really has names, IPs, MACs and UUIDs
    out = tmp_path / "anon"
    assert main(["-s", pc, "-u", "admin", "-p", "nutanix/4u", "-NoVerifySSL", "-c", f"ExportAll2{fmt}",
                 "-d", str(out), "-Anonymize", "-CVM", "-quiet"]) == 0
    files = list(out.iterdir())
    assert files
    for f in files:
        assert "127.0.0.1" not in f.name
        leaks = _leaks(_text_of(f), secrets)
        assert leaks == [], f"{f.name} leaks {sorted(leaks)[:10]}"


def test_pseudonyms_are_consistent_across_tabs(pc, tmp_path):
    assert main(["-s", pc, "-u", "admin", "-p", "nutanix/4u", "-NoVerifySSL", "-d", str(tmp_path),
                 "-f", "a.xlsx", "-Anonymize", "-quiet"]) == 0
    wb = load_workbook(tmp_path / "a.xlsx", read_only=True)

    def col(tab, name):
        rows = list(wb[tab].iter_rows(values_only=True))
        i = rows[0].index(name)
        return [r[i] for r in rows[1:]]
    vms = set(col("vInfo", "VM"))
    assert vms and all(re.fullmatch(r"vm-\d{4}", v) for v in vms)
    assert set(col("vDisk", "VM")) <= vms and set(col("vNetwork", "VM")) <= vms
    assert set(col("vInfo", "Host")) - {None, ""} <= set(col("vHost", "Host"))
    assert set(col("vInfo", "Cluster")) <= set(col("vCluster", "Name"))
    # same VM UUID per VM across tabs
    pairs = dict(zip(col("vInfo", "VM UUID"), col("vInfo", "VM")))
    assert all(pairs[u] == v for v, u in zip(col("vCPU", "VM"), col("vCPU", "VM UUID")))
    # sizing data is untouched
    assert sum(col("vInfo", "CPUs")) > 0
    meta = dict(r[:2] for r in wb["vMetaData"].iter_rows(values_only=True) if r and r[0])
    assert str(meta.get("Anonymized", "")).startswith("yes")
    assert all(a == "" or a is None for a in col("vInfo", "Annotation"))


def test_ip_subnets_stay_grouped(pc, tmp_path):
    assert main(["-s", pc, "-u", "admin", "-p", "nutanix/4u", "-NoVerifySSL", "-d", str(tmp_path),
                 "-f", "a.xlsx", "-Anonymize", "-quiet"]) == 0
    wb = load_workbook(tmp_path / "a.xlsx", read_only=True)
    rows = list(wb["vHost"].iter_rows(values_only=True))
    i, c = rows[0].index("CVM IP"), rows[0].index("Cluster")
    by_cluster = {}
    for r in rows[1:]:
        by_cluster.setdefault(r[c], set()).add(r[i].rsplit(".", 1)[0])
    assert all(len(nets) == 1 for nets in by_cluster.values())  # each cluster's CVMs still share one /24


def test_mapping_file_only_on_request(pc, tmp_path):
    out = tmp_path / "o"
    assert main(["-s", pc, "-u", "admin", "-p", "nutanix/4u", "-NoVerifySSL", "-d", str(out), "-Anonymize",
                 "-quiet"]) == 0
    assert [f.suffix for f in out.iterdir()] == [".xlsx"]
    m = tmp_path / "private" / "map.json"
    assert main(["-s", pc, "-u", "admin", "-p", "nutanix/4u", "-NoVerifySSL", "-d", str(out), "-Anonymize",
                 "-AnonymizeMap", str(m), "-quiet"]) == 0
    mapping = json.loads(m.read_text())["pseudonym_to_original"]
    assert "vm-0001" in mapping["vm"]
    if __import__("os").name != "nt":
        assert m.stat().st_mode & 0o077 == 0


def test_map_requires_anonymize(pc, tmp_path):
    assert main(["-s", pc, "-u", "admin", "-p", "nutanix/4u", "-NoVerifySSL", "-d", str(tmp_path),
                 "-AnonymizeMap", str(tmp_path / "m.json"), "-quiet"]) != 0


def test_gui_export_can_anonymize(pc, tmp_path):
    import urllib.request

    from hcitools.gui import server as gs
    state = gs.State()
    httpd = gs.ThreadingHTTPServer(("127.0.0.1", 0), gs.make_handler(state, "tok"))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        gs._collect_job(state, {"server": pc, "user": "admin", "password": "nutanix/4u", "verify": False})
        base = f"http://127.0.0.1:{httpd.server_address[1]}/api/export?fmt=json&tab=all"
        hdr = {"X-Token": "tok"}
        with urllib.request.urlopen(urllib.request.Request(base + "&anon=1", headers=hdr)) as r:
            anon = r.read().decode()
            assert "127.0.0.1" not in r.headers["Content-Disposition"]
        with urllib.request.urlopen(urllib.request.Request(base, headers=hdr)) as r:
            plain = r.read().decode()
        vm = state.inventory["vms"][0]["name"]
        assert vm in plain and vm not in anon
        assert "inventory" not in json.loads(anon)
    finally:
        httpd.shutdown()

