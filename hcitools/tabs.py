# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Turns the normalized inventory into RVTools-style tab pages.

Column names deliberately reuse RVTools' own names wherever the concept maps
("VM", "Powerstate", "CPUs", "Memory", "Provisioned MiB", "In Use MiB",
"OS according to the configuration file", "VM UUID", "Capacity MiB",
"Consumed MiB", "Size MiB", "Reservation", ...). Tools that already import
RVTools workbooks (Nutanix Sizer/Collector imports, Azure Migrate, rvcrunch,
home-grown scripts) can therefore read HCITools exports with little or no change.
"""

from __future__ import annotations

import datetime as dt
import re
from collections import Counter, defaultdict
from typing import Any, Callable

MIB = 1024 * 1024

# Order matters: it is the tab order in the GUI and in the workbook.
TAB_ORDER = [
    "vInfo", "vCPU", "vMemory", "vDisk", "vPartition", "vNetwork", "vCD", "vGPU", "vSnapshot",
    "vNGT", "vCategory", "vCluster", "vHost", "vCVM", "vNIC", "vSwitch", "vSubnet", "vContainer",
    "vVolumeGroup", "vImage", "vProtection", "vHealth", "vSource",
]

TAB_DESCRIPTIONS = {
    "vInfo": "One row per VM: power state, sizing, placement, OS, protection (RVTools vInfo)",
    "vCPU": "vCPU topology, pinning and live CPU usage (RVTools vCPU)",
    "vMemory": "Configured memory, overcommit and live memory usage (RVTools vMemory)",
    "vDisk": "One row per virtual disk: size, bus, storage container (RVTools vDisk)",
    "vPartition": "Per-VM capacity vs. consumed storage (RVTools vPartition; storage-layer, not guest FS)",
    "vNetwork": "One row per vNIC: subnet, VLAN, MAC, IPs (RVTools vNetwork)",
    "vCD": "CD-ROM devices and mounted ISOs (RVTools vCD)",
    "vGPU": "GPUs assigned to VMs (passthrough / vGPU)",
    "vSnapshot": "EC recovery points, PD snapshots and VM snapshots: owning VM, age, reclaimable space (RVTools vSnapshot)",
    "vNGT": "Nutanix Guest Tools status per VM (RVTools vTools)",
    "vCategory": "Category (tag) assignments per VM",
    "vCluster": "Cluster capacity, allocation ratios, versions (RVTools vCluster)",
    "vHost": "AHV hosts: hardware, versions, load, VM density (RVTools vHost)",
    "vCVM": "Controller VMs: size, live consumption and share of each host (only with -CVM or 'Include CVM consumption')",
    "vNIC": "Physical host NICs (RVTools vNIC)",
    "vSwitch": "AHV virtual switches / bonds (RVTools vSwitch / dvSwitch)",
    "vSubnet": "Subnets: basic vs. advanced (Flow Virtual Networking), VLAN/VNI, IPAM (RVTools vPort / dvPort)",
    "vContainer": "Storage containers: capacity, usage, data efficiency (RVTools vDatastore)",
    "vVolumeGroup": "Volume groups and their attachments (RVTools vMultiPath / RDM)",
    "vImage": "Image service library (RVTools vFileInfo)",
    "vProtection": "Protection policies (EC / Leap) and protection domains (PD) with snapshot space",
    "vHealth": "Health-check findings (RVTools vHealth)",
    "vSource": "Connection and collection details (RVTools vSource)",
}


def mib(b: Any) -> int | None:
    if b is None:
        return None
    return int(round(float(b) / MIB))


def gib(b: Any) -> float | None:
    if b is None:
        return None
    return round(float(b) / (1024 ** 3), 1)


def yn(v: Any) -> Any:
    if v is None or v == "":
        return None
    return bool(v)


def powerstate(vm: dict) -> str:
    ps = (vm.get("power_state") or "").upper()
    return {"ON": "poweredOn", "OFF": "poweredOff", "PAUSED": "suspended", "SUSPENDED": "suspended"}.get(ps, ps.lower())


def db_name(display: str) -> str:
    s = display.replace("%", "pct").replace("#", "num").replace("/", "_per_").replace(":", "_")
    s = re.sub(r"[^0-9a-zA-Z]+", "_", s).strip("_").lower()
    return s


class Tab:
    def __init__(self, name: str, columns: list[str], rows: list[list[Any]]):
        self.name = name
        self.columns = columns
        self.rows = rows

    def drop_columns(self, names: set[str]) -> None:
        keep = [i for i, c in enumerate(self.columns) if c not in names]
        self.columns = [self.columns[i] for i in keep]
        self.rows = [[r[i] for i in keep] for r in self.rows]

    def as_dicts(self) -> list[dict]:
        return [dict(zip(self.columns, r)) for r in self.rows]


def _build(name: str, spec: list[tuple[str, Callable[[Any], Any]]], items) -> Tab:
    cols = [c for c, _ in spec]
    rows = []
    for it in items:
        row = []
        for _, fn in spec:
            try:
                row.append(fn(it))
            except Exception:  # noqa: BLE001 - a bad field must not break the whole tab
                row.append(None)
        rows.append(row)
    return Tab(name, cols, rows)


# ------------------------------------------------------------------ helpers
def _vm_derived(inv: dict) -> None:
    vg_size = {vg["uuid"]: vg.get("size_bytes") or 0 for vg in inv["volume_groups"]}
    for vm in inv["vms"]:
        disk_bytes = sum(d.get("size_bytes") or 0 for d in vm["disks"] if not d.get("is_vg"))
        vg_bytes = sum(vg_size.get(d.get("vg_uuid"), 0) for d in vm["disks"] if d.get("is_vg"))
        vm["_disk_bytes"] = disk_bytes
        vm["_provisioned_bytes"] = disk_bytes + vg_bytes
        ips = [ip for n in vm["nics"] for ip in n.get("ips", [])]
        vm["_ips"] = ips
        vm["_os"] = vm["ngt"].get("guest_os") or ""
        vm["_cats"] = "; ".join(f"{k}:{v}" for k, vals in sorted(vm["categories"].items()) for v in vals)


def _os_family(os_name: str) -> str:
    o = (os_name or "").lower()
    if "windows" in o:
        return "Windows"
    if any(x in o for x in ("linux", "rhel", "red hat", "centos", "ubuntu", "suse", "sles", "debian",
                            "oracle", "rocky", "alma", "photon", "coreos")):
        return "Linux"
    return ""


def build_tabs(inv: dict, health_rows: list[dict] | None = None, exclude_annotations: bool = False,
               exclude_tags: bool = False, dc_name: str | None = None) -> dict[str, Tab]:
    _vm_derived(inv)
    src = inv["source"]
    server = src.get("server", "")
    dc = dc_name or src.get("pc_name") or server
    vms = sorted(inv["vms"], key=lambda v: (v["name"] or "").lower())
    hosts_by_uuid = {h["uuid"]: h for h in inv["hosts"]}
    tabs: dict[str, Tab] = {}

    common_tail = [
        ("Annotation", lambda v: v["description"]),
        ("Datacenter", lambda v: dc),
        ("Cluster", lambda v: v["cluster_name"]),
        ("Host", lambda v: v["host_name"]),
        ("OS according to the configuration file", lambda v: v["_os"]),
        ("VM UUID", lambda v: v["uuid"]),
    ]

    # ---------------------------------------------------------------- vInfo
    def net(i):
        return lambda v: (v["nics"][i]["subnet_name"] if len(v["nics"]) > i else None)

    tabs["vInfo"] = _build("vInfo", [
        ("VM", lambda v: v["name"]),
        ("Powerstate", powerstate),
        ("Template", lambda v: bool(v.get("is_template"))),
        ("Guest state", lambda v: ("running" if v["ngt"].get("reachable") else "notRunning")
            if v["ngt"].get("installed") else ("notRunning" if powerstate(v) != "poweredOn" else "unknown")),
        ("Creation date", lambda v: v["created"]),
        ("Last update", lambda v: v["updated"]),
        ("CPUs", lambda v: v["vcpus"]),
        ("Memory", lambda v: mib(v["memory_bytes"])),
        ("NICs", lambda v: len(v["nics"])),
        ("Disks", lambda v: len(v["disks"])),
        ("Total disk capacity MiB", lambda v: mib(v["_disk_bytes"])),
        ("Provisioned MiB", lambda v: mib(v["_provisioned_bytes"])),
        ("In Use MiB", lambda v: mib(v["stats"].get("used_bytes"))),
        ("Primary IP Address", lambda v: v["_ips"][0] if v["_ips"] else None),
        ("All IP Addresses", lambda v: ", ".join(v["_ips"])),
        ("Network #1", net(0)), ("Network #2", net(1)), ("Network #3", net(2)), ("Network #4", net(3)),
        ("Firmware", lambda v: {"LEGACY": "bios", "UEFI": "efi", "SECURE_BOOT": "efi"}.get(v["boot_type"], v["boot_type"].lower())),
        ("EFI Secure boot", lambda v: v["boot_type"] == "SECURE_BOOT"),
        ("vTPM", lambda v: v["vtpm"]),
        ("Machine type", lambda v: v["machine_type"]),
        ("GPUs", lambda v: len(v["gpus"])),
        ("Agent VM", lambda v: v["is_agent_vm"]),
        ("Project", lambda v: v["project"]),
        ("Owner", lambda v: v["owner"]),
        ("Categories", lambda v: v["_cats"]),
        ("Protection", lambda v: v["protection_type"]),
        ("Protection policy", lambda v: v["protection_policy"]),
        *common_tail[:4],
        ("OS according to the configuration file", lambda v: v["_os"]),
        ("OS according to the NGT", lambda v: v["_os"]),
        ("OS family", lambda v: _os_family(v["_os"])),
        ("NGT version", lambda v: v["ngt"].get("version")),
        ("BIOS UUID", lambda v: v["bios_uuid"]),
        ("VM ID", lambda v: v["uuid"]),
        ("VM UUID", lambda v: v["uuid"]),
        ("Cluster UUID", lambda v: v["cluster_uuid"]),
        ("Host UUID", lambda v: v["host_uuid"]),
        ("VI SDK Server", lambda v: server),
        ("VI SDK API Version", lambda v: src.get("api", "")),
    ], vms)

    # ----------------------------------------------------------------- vCPU
    tabs["vCPU"] = _build("vCPU", [
        ("VM", lambda v: v["name"]), ("Powerstate", powerstate), ("Template", lambda v: False),
        ("CPUs", lambda v: v["vcpus"]), ("Sockets", lambda v: v["sockets"]),
        ("Cores p/s", lambda v: v["cores_per_socket"]), ("Threads p/c", lambda v: v["threads_per_core"]),
        ("CPU usage %", lambda v: v["stats"].get("cpu_pct")),
        ("Overall", lambda v: int(round(v["stats"]["cpu_pct"] / 100.0 * v["vcpus"] *
                                        ((hosts_by_uuid.get(v["host_uuid"], {}).get("cpu_hz") or 0) / 1e6)))
            if v["stats"].get("cpu_pct") is not None and hosts_by_uuid.get(v["host_uuid"], {}).get("cpu_hz") else None),
        ("vNUMA nodes", lambda v: v["vnuma_nodes"]),
        ("Hard pinning", lambda v: v["hard_pinning"]),
        ("CPU passthrough", lambda v: v["cpu_passthrough"]),
        ("Hot Add", lambda v: "sockets"),
        *common_tail,
    ], vms)

    # -------------------------------------------------------------- vMemory
    tabs["vMemory"] = _build("vMemory", [
        ("VM", lambda v: v["name"]), ("Powerstate", powerstate), ("Template", lambda v: False),
        ("Size MiB", lambda v: mib(v["memory_bytes"])),
        ("Memory overcommit", lambda v: v["mem_overcommit"]),
        # AHV backs guest memory 1:1 unless memory overcommit is enabled -> effectively fully reserved
        ("Reservation", lambda v: 0 if v["mem_overcommit"] else mib(v["memory_bytes"])),
        ("Memory usage %", lambda v: v["stats"].get("mem_pct")),
        ("Consumed", lambda v: int(mib(v["memory_bytes"]) * v["stats"]["mem_pct"] / 100.0)
            if v["stats"].get("mem_pct") is not None else None),
        ("Hot Add", lambda v: True),
        *common_tail,
    ], vms)

    # ---------------------------------------------------------------- vDisk
    disk_rows = []
    for vm in vms:
        for i, d in enumerate(sorted(vm["disks"], key=lambda d: (str(d.get("bus")), d.get("index") or 0)), 1):
            disk_rows.append((vm, d, i))
    vg_names = {vg["uuid"]: vg["name"] for vg in inv["volume_groups"]}
    tabs["vDisk"] = _build("vDisk", [
        ("VM", lambda t: t[0]["name"]), ("Powerstate", lambda t: powerstate(t[0])), ("Template", lambda t: False),
        ("Disk", lambda t: f"Hard disk {t[2]}"),
        ("Disk UUID", lambda t: t[1]["uuid"]),
        ("Capacity MiB", lambda t: mib(t[1]["size_bytes"]) if not t[1]["is_vg"] else None),
        ("Controller", lambda t: t[1]["bus"]),
        ("Unit #", lambda t: t[1]["index"]),
        ("Device", lambda t: f"{str(t[1]['bus']).lower()}.{t[1]['index']}"),
        ("Storage container", lambda t: t[1]["container_name"]),
        ("Thin", lambda t: True),
        ("Source image", lambda t: t[1]["image_name"]),
        ("Volume group", lambda t: vg_names.get(t[1]["vg_uuid"], t[1]["vg_uuid"]) if t[1]["is_vg"] else None),
        ("Annotation", lambda t: t[0]["description"]),
        ("Datacenter", lambda t: dc), ("Cluster", lambda t: t[0]["cluster_name"]),
        ("Host", lambda t: t[0]["host_name"]),
        ("OS according to the configuration file", lambda t: t[0]["_os"]),
        ("VM UUID", lambda t: t[0]["uuid"]),
    ], disk_rows)

    # ----------------------------------------------------------- vPartition
    def consumed(v):
        return mib(v["stats"].get("used_bytes"))

    tabs["vPartition"] = _build("vPartition", [
        ("VM", lambda v: v["name"]), ("Powerstate", powerstate), ("Template", lambda v: False),
        ("Disk", lambda v: "All vDisks (storage layer)"),
        ("Capacity MiB", lambda v: mib(v["_provisioned_bytes"])),
        ("Consumed MiB", consumed),
        ("Free MiB", lambda v: (mib(v["_provisioned_bytes"]) - consumed(v)) if consumed(v) is not None else None),
        ("Free %", lambda v: round(100.0 * (v["_provisioned_bytes"] - v["stats"]["used_bytes"]) / v["_provisioned_bytes"], 1)
            if v["stats"].get("used_bytes") is not None and v["_provisioned_bytes"] else None),
        *common_tail,
    ], vms)

    # ------------------------------------------------------------- vNetwork
    nic_rows = [(vm, n, i) for vm in vms for i, n in enumerate(vm["nics"], 1)]
    tabs["vNetwork"] = _build("vNetwork", [
        ("VM", lambda t: t[0]["name"]), ("Powerstate", lambda t: powerstate(t[0])), ("Template", lambda t: False),
        ("NIC label", lambda t: f"Network adapter {t[2]}"),
        ("Adapter", lambda t: t[1]["model"]),
        ("Network", lambda t: t[1]["subnet_name"]),
        ("VLAN", lambda t: t[1]["vlan"]),
        ("Switch", lambda t: t[1]["vswitch"]),
        ("Connected", lambda t: t[1]["connected"]),
        ("Mac Address", lambda t: t[1]["mac"]),
        ("Type", lambda t: t[1]["nic_type"]),
        ("VLAN mode", lambda t: t[1]["vlan_mode"]),
        ("IPv4 Address", lambda t: ", ".join(t[1]["ips"])),
        ("Requested IP", lambda t: t[1]["requested_ip"]),
        ("Datacenter", lambda t: dc), ("Cluster", lambda t: t[0]["cluster_name"]),
        ("Host", lambda t: t[0]["host_name"]),
        ("OS according to the configuration file", lambda t: t[0]["_os"]),
        ("VM UUID", lambda t: t[0]["uuid"]),
    ], nic_rows)

    # ------------------------------------------------------------------ vCD
    cd_rows = [(vm, c) for vm in vms for c in vm["cdroms"]]
    tabs["vCD"] = _build("vCD", [
        ("VM", lambda t: t[0]["name"]), ("Powerstate", lambda t: powerstate(t[0])), ("Template", lambda t: False),
        ("Device Node", lambda t: f"{str(t[1]['bus']).lower()}.{t[1]['index']}"),
        ("Connected", lambda t: not t[1]["empty"]),
        ("ISO / Image", lambda t: t[1]["image_name"] or t[1]["iso_type"]),
        ("Size MiB", lambda t: mib(t[1]["size_bytes"]) if t[1]["size_bytes"] else None),
        ("Annotation", lambda t: t[0]["description"]),
        ("Datacenter", lambda t: dc), ("Cluster", lambda t: t[0]["cluster_name"]),
        ("Host", lambda t: t[0]["host_name"]), ("VM UUID", lambda t: t[0]["uuid"]),
    ], cd_rows)

    # ----------------------------------------------------------------- vGPU
    gpu_rows = [(vm, g) for vm in vms for g in vm["gpus"]]
    tabs["vGPU"] = _build("vGPU", [
        ("VM", lambda t: t[0]["name"]), ("Powerstate", lambda t: powerstate(t[0])),
        ("Mode", lambda t: t[1]["mode"]), ("Vendor", lambda t: t[1]["vendor"]),
        ("Name", lambda t: t[1]["name"]), ("Device ID", lambda t: t[1]["device_id"]),
        ("Cluster", lambda t: t[0]["cluster_name"]), ("Host", lambda t: t[0]["host_name"]),
        ("VM UUID", lambda t: t[0]["uuid"]),
    ], gpu_rows)

    # ------------------------------------------------------------ vSnapshot
    now = src.get("collected_at") or dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    rps = sorted(inv["recovery_points"], key=lambda r: ((r["vm_name"] or "").lower(), r["created"] or dt.datetime.min))
    tabs["vSnapshot"] = _build("vSnapshot", [
        ("VM", lambda r: r["vm_name"] or (f"(VM {r['vm_uuid'][:8]}… not in inventory)" if r["vm_uuid"] else None)),
        ("Powerstate", lambda r: powerstate({"power_state": r["power_state"]}) if r["power_state"] else None),
        ("Snapshot type", lambda r: r.get("kind")),
        ("Name", lambda r: r["name"] or "(unnamed)"),
        ("Protection domain / policy", lambda r: r.get("group")),
        ("Date / time", lambda r: r["created"]),
        ("Age (days)", lambda r: (now - r["created"]).days if r["created"] else None),
        ("Expiration", lambda r: r["expires"]),
        ("Consistency", lambda r: r["type"]),
        ("Status", lambda r: r["status"]),
        # space freed if only this snapshot is deleted (Nutanix "Reclaimable space"); per snapshot, so a
        # multi-VM PD snapshot shows the same value on each of its VM rows
        ("Reclaimable MiB", lambda r: mib(r.get("reclaimable_bytes"))),
        ("Snapshot size MiB", lambda r: mib(r.get("size_bytes"))),
        ("VMs in snapshot", lambda r: r.get("vms_in_snapshot")),
        ("Location", lambda r: r["location"]),
        ("Datacenter", lambda r: dc), ("Cluster", lambda r: r["cluster_name"]), ("Host", lambda r: r["host_name"]),
        ("Snapshot ID", lambda r: r.get("snapshot_id") or r["uuid"]), ("VM UUID", lambda r: r["vm_uuid"]),
    ], rps)

    # ----------------------------------------------------------------- vNGT
    def upgradeable(v):
        n = v["ngt"]
        return bool(n.get("installed") and n.get("available_version") and n.get("version")
                    and n["available_version"] != n["version"])

    tabs["vNGT"] = _build("vNGT", [
        ("VM", lambda v: v["name"]), ("Powerstate", powerstate), ("Template", lambda v: False),
        ("NGT installed", lambda v: v["ngt"].get("installed")),
        ("NGT enabled", lambda v: v["ngt"].get("enabled")),
        ("NGT version", lambda v: v["ngt"].get("version")),
        ("Available version", lambda v: v["ngt"].get("available_version")),
        ("Upgradeable", upgradeable),
        ("Communication link", lambda v: yn(v["ngt"].get("reachable"))),
        ("ISO mounted", lambda v: v["ngt"].get("iso_mounted")),
        ("VSS capable", lambda v: yn(v["ngt"].get("vss"))),
        ("Capabilities", lambda v: ", ".join(v["ngt"].get("capabilities") or [])),
        ("Guest OS", lambda v: v["_os"]),
        ("Datacenter", lambda v: dc), ("Cluster", lambda v: v["cluster_name"]), ("Host", lambda v: v["host_name"]),
        ("VM UUID", lambda v: v["uuid"]),
    ], vms)

    # ------------------------------------------------------------ vCategory
    cat_rows = [(vm, k, val) for vm in vms for k, vals in sorted(vm["categories"].items()) for val in vals]
    tabs["vCategory"] = _build("vCategory", [
        ("VM", lambda t: t[0]["name"]), ("Powerstate", lambda t: powerstate(t[0])),
        ("Category", lambda t: t[1]), ("Value", lambda t: t[2]),
        ("Cluster", lambda t: t[0]["cluster_name"]), ("VM UUID", lambda t: t[0]["uuid"]),
    ], cat_rows)

    # -------------------------------------------------------------- vCluster
    cl_hosts = defaultdict(list)
    for h in inv["hosts"]:
        cl_hosts[h["cluster_uuid"]].append(h)
    cl_vms = defaultdict(list)
    for v in inv["vms"]:
        cl_vms[v["cluster_uuid"]].append(v)
    cl_ctr = defaultdict(list)
    for c in inv["containers"]:
        cl_ctr[c["cluster_uuid"]].append(c)

    def cl_metrics(c):
        hs = cl_hosts.get(c["uuid"], [])
        on = [v for v in cl_vms.get(c["uuid"], []) if powerstate(v) == "poweredOn"]
        cores = sum(h["cores"] or 0 for h in hs)
        mem = sum(h["memory_bytes"] or 0 for h in hs)
        vcpu = sum(v["vcpus"] for v in on)
        vmem = sum(v["memory_bytes"] for v in on)
        biggest = max((h["memory_bytes"] or 0 for h in hs), default=0)
        return {"hosts": hs, "on": on, "cores": cores,
                "threads": sum(h["threads"] for h in hs) if hs and all(h["threads"] for h in hs) else None,
                "ghz": round(sum((h["cpu_hz"] or 0) * (h["cores"] or 0) for h in hs) / 1e9, 1),
                "mem": mem, "vcpu": vcpu, "vmem": vmem, "n1_mem": mem - biggest,
                "cap": c.get("storage_capacity_bytes") or sum(x.get("capacity_bytes") or 0 for x in cl_ctr.get(c["uuid"], [])) or None,
                "used": c.get("storage_used_bytes") or sum(x.get("used_bytes") or 0 for x in cl_ctr.get(c["uuid"], [])) or None}

    cl_list = sorted(inv["clusters"], key=lambda c: c["name"].lower())
    cm = {c["uuid"]: cl_metrics(c) for c in cl_list}
    for c in cl_list:
        c["_m"] = cm[c["uuid"]]
    tabs["vCluster"] = _build("vCluster", [
        ("Name", lambda c: c["name"]),
        ("Datacenter", lambda c: dc),
        ("AOS version", lambda c: c["version"]),
        ("Full version", lambda c: c["full_version"]),
        ("Hypervisor", lambda c: c["hypervisors"]),
        ("AHV versions", lambda c: ", ".join(sorted({h["hypervisor_version"] for h in c["_m"]["hosts"] if h["hypervisor_version"]}))),
        ("NumHosts", lambda c: len(c["_m"]["hosts"]) or c["num_nodes"]),
        ("NumVMs", lambda c: len(cl_vms.get(c["uuid"], []))),
        ("NumVMs powered on", lambda c: len(c["_m"]["on"])),
        ("NumCpuCores", lambda c: c["_m"]["cores"]),
        ("NumCpuThreads", lambda c: c["_m"]["threads"]),
        ("TotalCpu GHz", lambda c: c["_m"]["ghz"]),
        ("TotalMemory GiB", lambda c: gib(c["_m"]["mem"])),
        ("vCPUs (powered on)", lambda c: c["_m"]["vcpu"]),
        ("vCPU per Core", lambda c: round(c["_m"]["vcpu"] / c["_m"]["cores"], 2) if c["_m"]["cores"] else None),
        ("vRAM GiB (powered on)", lambda c: gib(c["_m"]["vmem"])),
        ("Memory allocated %", lambda c: round(100.0 * c["_m"]["vmem"] / c["_m"]["mem"], 1) if c["_m"]["mem"] else None),
        ("N+1 memory GiB", lambda c: gib(c["_m"]["n1_mem"])),
        ("N+1 OK", lambda c: c["_m"]["vmem"] <= c["_m"]["n1_mem"] if len(c["_m"]["hosts"]) > 1 else None),
        ("CPU usage %", lambda c: c.get("cpu_usage_pct")),
        ("Memory usage %", lambda c: c.get("mem_usage_pct")),
        ("Storage capacity GiB", lambda c: gib(c["_m"]["cap"])),
        ("Storage used GiB", lambda c: gib(c["_m"]["used"])),
        ("Storage free %", lambda c: round(100.0 * (c["_m"]["cap"] - c["_m"]["used"]) / c["_m"]["cap"], 1)
            if c["_m"]["cap"] and c["_m"]["used"] is not None else None),
        ("Redundancy factor", lambda c: c["rf"]),
        ("FT current", lambda c: c["ft_current"]),
        ("FT desired", lambda c: c["ft_desired"]),
        ("Domain awareness", lambda c: c["domain_awareness"]),
        ("LTS", lambda c: c["is_lts"]),
        ("Arch", lambda c: c["arch"]),
        ("Time zone", lambda c: c["timezone"]),
        ("External IP", lambda c: c["external_ip"]),
        ("DNS Servers", lambda c: ", ".join(c["dns"])),
        ("NTP Server(s)", lambda c: ", ".join(c["ntp"])),
        ("Cluster UUID", lambda c: c["uuid"]),
        ("VI SDK Server", lambda c: server),
    ], cl_list)
    if "cvms" in inv:  # -CVM: what the controller VMs take out of each cluster
        cl_cvms = defaultdict(list)
        for x in inv["cvms"]:
            cl_cvms[x["cluster_uuid"]].append(x)
        extra = [
            ("CVM vCPUs", lambda c: sum(x["vcpus"] or 0 for x in cl_cvms.get(c["uuid"], [])) or None),
            ("CVM memory GiB", lambda c: gib(sum(x["memory_bytes"] or 0 for x in cl_cvms.get(c["uuid"], []))) or None),
            ("Memory for VMs GiB", lambda c: gib(c["_m"]["mem"] - sum(x["memory_bytes"] or 0
                                                                       for x in cl_cvms.get(c["uuid"], [])))
                if cl_cvms.get(c["uuid"]) and c["_m"]["mem"] else None),
        ]
        at = tabs["vCluster"].columns.index("CPU usage %")
        add = _build("vCluster", extra, cl_list)
        tabs["vCluster"].columns[at:at] = add.columns
        for row, new in zip(tabs["vCluster"].rows, add.rows):
            row[at:at] = new

    # ----------------------------------------------------------------- vHost
    h_vms = defaultdict(list)
    for v in inv["vms"]:
        h_vms[v["host_uuid"]].append(v)
    nics_per_host = Counter(n["host_uuid"] for n in inv["host_nics"])

    def hv_on(h):
        return [v for v in h_vms.get(h["uuid"], []) if powerstate(v) == "poweredOn"]

    hosts = sorted(inv["hosts"], key=lambda h: (h["cluster_name"].lower(), h["name"].lower()))
    tabs["vHost"] = _build("vHost", [
        ("Host", lambda h: h["name"]),
        ("Datacenter", lambda h: dc),
        ("Cluster", lambda h: h["cluster_name"]),
        ("in Maintenance Mode", lambda h: str(h["maintenance"]).upper() not in ("", "NORMAL", "NONE", "FALSE", "EXITED")),
        ("Maintenance state", lambda h: h["maintenance"]),
        ("Node status", lambda h: h["node_status"]),
        ("Host type", lambda h: h["host_type"]),
        ("CPU Model", lambda h: h["cpu_model"]),
        ("Speed", lambda h: int(h["cpu_hz"] / 1e6) if h["cpu_hz"] else None),
        ("HT Active", lambda h: h["threads"] > (h["cores"] or 0) if h["threads"] else None),
        ("# CPU", lambda h: h["sockets"]),
        ("Cores per CPU", lambda h: int(h["cores"] / h["sockets"]) if h["sockets"] else None),
        ("# Cores", lambda h: h["cores"]),
        ("# Threads", lambda h: h["threads"]),
        ("CPU usage %", lambda h: h["cpu_usage_pct"]),
        ("# Memory", lambda h: mib(h["memory_bytes"])),
        ("Memory usage %", lambda h: h["mem_usage_pct"]),
        ("# NICs", lambda h: nics_per_host.get(h["uuid"])),
        ("# VMs total", lambda h: len(h_vms.get(h["uuid"], []))),
        ("# VMs", lambda h: len(hv_on(h))),
        ("VMs per Core", lambda h: round(len(hv_on(h)) / h["cores"], 2) if h["cores"] else None),
        ("# vCPUs", lambda h: sum(v["vcpus"] for v in hv_on(h))),
        ("vCPUs per Core", lambda h: round(sum(v["vcpus"] for v in hv_on(h)) / h["cores"], 2) if h["cores"] else None),
        ("vRAM", lambda h: mib(sum(v["memory_bytes"] for v in hv_on(h)))),
        ("AHV Version", lambda h: h["hypervisor_version"]),
        ("Boot time", lambda h: h["boot_time"]),
        ("Model", lambda h: h["block_model"]),
        ("Serial number", lambda h: h["node_serial"]),
        ("Block serial", lambda h: h["block_serial"]),
        ("BIOS Version", lambda h: h["bios_version"]),
        ("BMC Version", lambda h: h["bmc_version"]),
        ("Secure boot", lambda h: h["secure_booted"]),
        ("GPUs", lambda h: ", ".join(h["gpus"])),
        ("Hypervisor IP", lambda h: h["hypervisor_ip"]),
        ("CVM IP", lambda h: h["cvm_ip"]),
        ("IPMI IP", lambda h: h["ipmi_ip"]),
        ("UUID", lambda h: h["uuid"]),
        ("VI SDK Server", lambda h: server),
    ], hosts)

    # ------------------------------------------------------------------ vCVM
    if "cvms" in inv:
        def host_of(c):
            return hosts_by_uuid.get(c["host_uuid"]) or {}

        def pct(a, b):
            return round(100.0 * a / b, 1) if a is not None and b else None

        tabs["vCVM"] = _build("vCVM", [
            ("CVM", lambda c: c["name"]),
            ("Powerstate", lambda c: "poweredOn" if c["power_state"] == "ON" else
                ("poweredOff" if c["power_state"] == "OFF" else c["power_state"].lower())),
            ("Datacenter", lambda c: dc),
            ("Cluster", lambda c: c["cluster_name"]),
            ("Host", lambda c: c["host_name"]),
            ("CVM IP", lambda c: c["ip"]),
            ("vCPUs", lambda c: c["vcpus"]),
            ("Memory MiB", lambda c: mib(c["memory_bytes"])),
            ("CPU usage %", lambda c: c["cpu_pct"]),
            ("Memory usage %", lambda c: c["mem_pct"]),
            ("Memory consumed MiB", lambda c: int(mib(c["memory_bytes"]) * c["mem_pct"] / 100.0)
                if c["memory_bytes"] and c["mem_pct"] is not None else None),
            ("Host # Threads", lambda c: host_of(c).get("threads")),
            ("vCPUs % of host threads", lambda c: pct(c["vcpus"], host_of(c).get("threads"))),
            ("Host # Memory", lambda c: mib(host_of(c).get("memory_bytes"))),
            ("Memory % of host", lambda c: pct(c["memory_bytes"], host_of(c).get("memory_bytes"))),
            ("Host memory left for VMs MiB", lambda c: mib(host_of(c)["memory_bytes"] - c["memory_bytes"])
                if host_of(c).get("memory_bytes") and c["memory_bytes"] else None),
            ("VM UUID", lambda c: c["uuid"]),
            ("VI SDK Server", lambda c: server),
        ], inv["cvms"])

    # ------------------------------------------------------------------ vNIC
    tabs["vNIC"] = _build("vNIC", [
        ("Host", lambda n: n["host_name"]), ("Datacenter", lambda n: dc), ("Cluster", lambda n: n["cluster_name"]),
        ("Network Device", lambda n: n["name"]), ("MAC", lambda n: n["mac"]),
        ("Speed", lambda n: int(n["speed_kbps"] / 1000) if n["speed_kbps"] else None),
        ("Link status", lambda n: n["status"]),
        ("Switch", lambda n: n["vswitch"]),
        ("Driver", lambda n: n["driver"]), ("Firmware", lambda n: n["firmware"]),
        ("Physical switch", lambda n: n["switch_id"]), ("Switch port", lambda n: n["switch_port"]),
        ("IPv4", lambda n: n["ip"]),
    ], sorted(inv["host_nics"], key=lambda n: (n["host_name"], n["name"])))

    # --------------------------------------------------------------- vSwitch
    tabs["vSwitch"] = _build("vSwitch", [
        ("Switch", lambda s: s["name"]), ("Datacenter", lambda s: dc),
        ("Cluster(s)", lambda s: ", ".join(s["clusters"])),
        ("Default", lambda s: s["is_default"]), ("Bond mode", lambda s: s["bond_mode"]), ("MTU", lambda s: s["mtu"]),
        ("# Hosts", lambda s: len(s["hosts"])),
        ("Uplinks per host", lambda s: max((len(h["nics"]) for h in s["hosts"]), default=0)),
        ("Description", lambda s: s["description"]), ("UUID", lambda s: s["uuid"]),
    ], sorted(inv["vswitches"], key=lambda s: s["name"]))

    # --------------------------------------------------------------- vSubnet
    nics_per_subnet = Counter(n["subnet_uuid"] for v in inv["vms"] for n in v["nics"])
    tabs["vSubnet"] = _build("vSubnet", [
        ("Subnet", lambda s: s["name"]), ("Type", lambda s: s["type"]),
        ("Networking", lambda s: {True: "Advanced (Flow Virtual Networking)", False: "Basic"}.get(s.get("advanced"))),
        ("VLAN / VNI", lambda s: s["vlan"]),
        ("Datacenter", lambda s: dc), ("Cluster", lambda s: s["cluster_name"]), ("Virtual switch", lambda s: s["vswitch"]),
        ("VPC", lambda s: s["vpc"]), ("Network", lambda s: s["cidr"]), ("Gateway", lambda s: s["gateway"]),
        ("IPAM", lambda s: s["ipam"]), ("IP pools", lambda s: s["pools"]), ("DHCP server", lambda s: s["dhcp_server"]),
        ("External", lambda s: s["external"]), ("NAT", lambda s: s["nat"]),
        ("# VM NICs", lambda s: nics_per_subnet.get(s["uuid"], 0)), ("UUID", lambda s: s["uuid"]),
    ], sorted(inv["subnets"], key=lambda s: (s["cluster_name"], s["name"])))

    # ------------------------------------------------------------ vContainer
    # filled by collect.linking (UUID, name, NDFS path and Prism Element vDisk map)
    ctr_prov = inv.get("container_prov") or {}
    ctr_vms = inv.get("container_vms") or {}
    ctr_disks = Counter(d["container_uuid"] for v in inv["vms"] for d in v["disks"] if d.get("container_uuid"))
    if not ctr_disks:  # VM payloads had no container IDs: count Prism Element's vDisks instead
        ctr_disks = Counter(c for _, c, _ in (inv.get("vdisk_map") or []))

    def free_pct(c):
        cap, free = c.get("capacity_bytes"), c.get("free_bytes")
        if cap and free is not None:
            return round(100.0 * free / cap, 1)
        return None

    tabs["vContainer"] = _build("vContainer", [
        ("Name", lambda c: c["name"]), ("Datacenter", lambda c: dc), ("Cluster", lambda c: c["cluster_name"]),
        ("Capacity MiB", lambda c: mib(c["capacity_bytes"])),
        ("Provisioned MiB", lambda c: mib(ctr_prov.get(c["uuid"], 0))),
        ("In Use MiB", lambda c: mib(c["used_bytes"])),
        ("Free MiB", lambda c: mib(c["free_bytes"])),
        ("Free %", free_pct),
        ("Provisioned %", lambda c: round(100.0 * ctr_prov.get(c["uuid"], 0) / c["capacity_bytes"], 1) if c.get("capacity_bytes") else None),
        ("Replication factor", lambda c: c["rf"]),
        ("Compression", lambda c: c["compression"]),
        ("Compression delay (s)", lambda c: c["compression_delay"]),
        ("Dedup (cache)", lambda c: c["dedup_cache"]),
        ("Dedup (capacity)", lambda c: c["dedup_disk"]),
        ("Erasure coding", lambda c: c["ec"]),
        ("Encrypted", lambda c: c["encrypted"]),
        ("Advertised MiB", lambda c: mib(c["advertised"])),
        ("Reserved MiB", lambda c: mib(c["reserved"])),
        ("# VMs", lambda c: len(ctr_vms.get(c["uuid"], ()))),
        ("# vDisks", lambda c: ctr_disks.get(c["uuid"], 0)),
        ("System container", lambda c: bool(c.get("internal"))),
        ("UUID", lambda c: c["uuid"]),
    ], sorted(inv["containers"], key=lambda c: (c["cluster_name"], bool(c.get("internal")), c["name"])))

    # ---------------------------------------------------------- vVolumeGroup
    tabs["vVolumeGroup"] = _build("vVolumeGroup", [
        ("Name", lambda v: v["name"]), ("Cluster", lambda v: v["cluster_name"]),
        ("Sharing", lambda v: v["sharing"]), ("iSCSI target", lambda v: v["target"]),
        ("Usage type", lambda v: v["usage_type"]), ("# Disks", lambda v: v["disk_count"]),
        ("Capacity MiB", lambda v: mib(v["size_bytes"])),
        ("Attached to", lambda v: ", ".join(filter(None, v["attachments"]))),
        ("Description", lambda v: v["description"]), ("UUID", lambda v: v["uuid"]),
    ], sorted([v for v in inv["volume_groups"] if not v.get("hidden")], key=lambda v: v["name"]))

    # ---------------------------------------------------------------- vImage
    img_use = Counter()
    for v in inv["vms"]:
        for d in v["disks"] + v["cdroms"]:
            if d.get("image_name"):
                img_use[d["image_name"]] += 1
    tabs["vImage"] = _build("vImage", [
        ("Name", lambda i: i["name"]), ("Type", lambda i: i["type"]), ("Size MiB", lambda i: mib(i["size_bytes"])),
        ("Description", lambda i: i["description"]), ("Created", lambda i: i["created"]),
        ("Updated", lambda i: i["updated"]), ("Source", lambda i: i["source"]),
        ("Clusters", lambda i: ", ".join(i["clusters"])), ("Used by vDisks/CDs", lambda i: img_use.get(i["name"], 0)),
        ("UUID", lambda i: i["uuid"]),
    ], sorted(inv["images"], key=lambda i: i["name"].lower()))

    # ----------------------------------------------------------- vProtection
    prot_count = Counter(v["protection_policy"] for v in inv["vms"] if v["protection_policy"])

    def rpo(p):
        out = []
        for s in p["rpo_seconds"]:
            s = int(s)
            out.append(f"{s // 3600}h" if s >= 3600 and s % 3600 == 0 else f"{s // 60}m")
        return ", ".join(out)

    prot_rows = [{"kind": "Protection policy (EC)", "name": p["name"], "cluster": "", "description": p["description"],
                  "categories": ", ".join(p["categories"]), "rpo": rpo(p),
                  "locations": ", ".join(filter(None, p["locations"])), "vms": prot_count.get(p["name"], 0),
                  "exclusive": None, "active": None, "uuid": p["uuid"]}
                 for p in sorted(inv["protection_policies"], key=lambda p: p["name"])]
    prot_rows += [{"kind": "Protection domain (PD)" + (" - Metro" if d["metro"] else ""), "name": d["name"],
                   "cluster": d["cluster_name"], "description": "", "categories": "",
                   "rpo": f"{d['schedules']} schedule(s)", "locations": ", ".join(d["remote_sites"]),
                   "vms": len(d["vms"]), "exclusive": d["exclusive_bytes"], "active": d["active"], "uuid": ""}
                  for d in sorted(inv.get("protection_domains") or [], key=lambda d: (d["cluster_name"], d["name"]))]
    tabs["vProtection"] = _build("vProtection", [
        ("Type", lambda p: p["kind"]), ("Name", lambda p: p["name"]), ("Cluster", lambda p: p["cluster"]),
        ("Description", lambda p: p["description"]), ("Categories", lambda p: p["categories"]),
        ("RPO / schedules", lambda p: p["rpo"]), ("Remote sites / locations", lambda p: p["locations"]),
        ("# VMs", lambda p: p["vms"]), ("Active", lambda p: p["active"]),
        ("Snapshot exclusive usage MiB", lambda p: mib(p["exclusive"])), ("UUID", lambda p: p["uuid"]),
    ], prot_rows)

    # --------------------------------------------------------------- vHealth
    tabs["vHealth"] = _build("vHealth", [
        ("Name", lambda r: r["name"]), ("Message", lambda r: r["message"]),
        ("Message type", lambda r: r["type"]), ("Severity", lambda r: r["severity"]),
        ("Object type", lambda r: r["object"]), ("Cluster", lambda r: r.get("cluster", "")),
    ], health_rows or [])

    # --------------------------------------------------------------- vSource
    tabs["vSource"] = _build("vSource", [
        ("Name", lambda s: s.get("server")),
        ("Fullname", lambda s: f"Prism {'Element' if 'v2' in s.get('api', '') else 'Central'} {s.get('pc_version', '')}".strip()),
        ("Prism name", lambda s: s.get("pc_name")),
        ("API type", lambda s: s.get("api")),
        ("Base URL", lambda s: s.get("base_url")),
        ("Instance UUID", lambda s: s.get("pc_uuid")),
        ("User", lambda s: s.get("user")),
        ("Collected (UTC)", lambda s: s.get("collected_at")),
        ("Duration (s)", lambda s: s.get("duration_s")),
        ("API calls", lambda s: s.get("api_calls")),
        ("Warnings", lambda s: len(inv["errors"])),
        ("TLS", lambda s: s.get("tls")),
        ("Prism Element access", lambda s: s.get("pe_access")),
        ("Notes", lambda s: s.get("threads_note") or ""),
        ("vDisk to container links", lambda s: s.get("disk_container_links")),
        ("Collected by", lambda s: s.get("tool")),
    ], [src])

    for c in cl_list:
        c.pop("_m", None)

    # ------------------------------------------------------------- options
    if exclude_annotations:
        for t in tabs.values():
            t.drop_columns({"Annotation", "Description"} if t.name.startswith("v") and t.name not in
                           ("vImage", "vSwitch", "vVolumeGroup", "vProtection") else {"Annotation"})
    if exclude_tags:
        tabs["vInfo"].drop_columns({"Categories"})
        tabs.pop("vCategory", None)
    return {k: tabs[k] for k in TAB_ORDER if k in tabs}


def tab_key(name: str) -> str | None:
    """Case-insensitive lookup used by the CLI (-c ExportvInfo2xlsx)."""
    for t in TAB_ORDER:
        if t.lower() == name.lower():
            return t
    return None
