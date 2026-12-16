# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Controller VMs (CVMs): size and live consumption, collected only with -CVM.

The VM APIs (v4 vmm, v3 vms/list, v2 /vms) never return CVMs. They are read from:
  * Prism Central: v3 groups, entity_type mh_vm with filter is_cvm==1
  * Prism Element: v1 /vms, entities flagged controllerVm
Every CVM is matched to its host by host UUID, host name or CVM IP (whichever the API provides).
"""

from __future__ import annotations

from typing import Any

from ..client import PrismClient
from .common import ppm_to_pct, record_error, to_int

CVM_ATTRS = [
    "vm_name", "num_vcpus", "memory_size_bytes", "power_state", "hypervisor_cpu_usage_ppm",
    "memory_usage_ppm", "host_name", "node_uuid", "host_uuid", "cluster_name", "cluster", "ip_addresses",
]
V1 = "/PrismGateway/services/rest/v1"


def _new(name: str, uuid: str) -> dict:
    return {"uuid": uuid, "name": name, "power_state": "", "vcpus": None, "memory_bytes": None,
            "cpu_pct": None, "mem_pct": None, "ip": "", "host_uuid": "", "host_name": "",
            "cluster_uuid": "", "cluster_name": ""}


def _place(cvm: dict, inv: dict, host_uuid: str = "", host_name: str = "", ips: list[str] | None = None) -> None:
    """Attach the CVM to its host (and so its cluster)."""
    hosts = inv["hosts"]
    h = next((x for x in hosts if host_uuid and x["uuid"] == host_uuid), None)
    if not h and host_name:
        h = next((x for x in hosts if x["name"].lower() == host_name.lower()), None)
    for ip in ips or []:
        if h:
            break
        h = next((x for x in hosts if x.get("cvm_ip") and x["cvm_ip"] == ip), None)
    if h:
        cvm.update(host_uuid=h["uuid"], host_name=h["name"], cluster_uuid=h["cluster_uuid"],
                   cluster_name=h["cluster_name"])
        cvm["ip"] = h.get("cvm_ip") or (ips or [""])[0]
    else:
        cvm.update(host_uuid=host_uuid, host_name=host_name)
        cvm["ip"] = (ips or [""])[0]


def _ips(v: Any) -> list[str]:
    if isinstance(v, list):
        return [str(x) for x in v if x]
    return [x.strip() for x in str(v or "").split(",") if x.strip()]


def from_groups(client: PrismClient, inv: dict, with_stats: bool = True) -> None:
    client.progress("Controller VMs (groups API)")
    rows = client.groups("mh_vm", CVM_ATTRS, filter_criteria="is_cvm==1")
    clusters = {c["uuid"]: c["name"] for c in inv["clusters"]}
    for uuid, s in rows.items():
        cvm = _new(s.get("vm_name", ""), uuid)
        cvm["power_state"] = str(s.get("power_state", "")).upper()
        cvm["vcpus"] = to_int(s.get("num_vcpus"))
        cvm["memory_bytes"] = to_int(s.get("memory_size_bytes"))
        if with_stats:
            cvm["cpu_pct"] = ppm_to_pct(s.get("hypervisor_cpu_usage_ppm"))
            cvm["mem_pct"] = ppm_to_pct(s.get("memory_usage_ppm"))
        _place(cvm, inv, s.get("node_uuid") or s.get("host_uuid") or "", s.get("host_name") or "",
               _ips(s.get("ip_addresses")))
        if not cvm["cluster_name"]:
            cvm["cluster_uuid"] = s.get("cluster", "")
            cvm["cluster_name"] = s.get("cluster_name") or clusters.get(cvm["cluster_uuid"], "")
        inv["cvms"].append(cvm)


def from_v1(client: PrismClient, inv: dict, with_stats: bool = True) -> None:
    client.progress("Controller VMs (v1)")
    for v in client.get(f"{V1}/vms/").get("entities") or []:
        if not v.get("controllerVm"):
            continue
        cvm = _new(v.get("vmName", ""), v.get("uuid", ""))
        cvm["power_state"] = str(v.get("powerState", "")).upper()
        cvm["vcpus"] = to_int(v.get("numVCpus"))
        cvm["memory_bytes"] = to_int(v.get("memoryCapacityInBytes"))
        if with_stats:
            st = v.get("stats") or {}
            cvm["cpu_pct"] = ppm_to_pct(st.get("hypervisor_cpu_usage_ppm"))
            cvm["mem_pct"] = ppm_to_pct(st.get("memory_usage_ppm") or st.get("guest.memory_usage_ppm"))
        _place(cvm, inv, v.get("hostUuid") or "", v.get("hostName") or "", _ips(v.get("ipAddresses")))
        inv["cvms"].append(cvm)


def collect_cvms(client: PrismClient, inv: dict, api: str, with_stats: bool = True) -> None:
    inv["cvms"] = []
    try:
        (from_v1 if api == "v2" else from_groups)(client, inv, with_stats)
    except Exception as exc:  # noqa: BLE001
        record_error(inv, "Controller VMs", exc)
    inv["cvms"].sort(key=lambda c: (c["cluster_name"].lower(), c["host_name"].lower(), c["name"].lower()))
