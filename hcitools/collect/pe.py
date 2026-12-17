# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Prism Element data that Prism Central does not expose: protection domains (PD), PD snapshots
with their reclaimable space, and the authoritative vDisk -> storage container map.

From Prism Central each registered cluster is reached either
  1. through Prism Central's proxy (``proxyClusterUuid`` query parameter), or
  2. directly on the cluster's virtual IP with the same user/password
     (API keys are Prism Central-only and cannot be used here).
Every route is validated by checking that ``/v2.0/cluster`` returns the expected cluster UUID,
so a PC answering with its own (empty) data is never mistaken for the cluster's.
"""

from __future__ import annotations

from typing import Callable

from ..client import ApiError, PrismClient
from .common import attach_vm, new_snapshot, parse_time, record_error, to_int

V2 = "/PrismGateway/services/rest/v2.0"
Getter = Callable[..., dict]


def _norm(u: str | None) -> str:
    u = (u or "").lower()
    return u.split("::")[-1]  # PD vm_id can be "<cluster>::<uuid>" on some versions


def getter_for_cluster(client: PrismClient, cluster: dict, allow_direct: bool = False) -> tuple[Getter | None, str]:
    uuid = cluster.get("uuid", "")
    reasons = []
    try:
        c = client.get(f"{V2}/cluster/", params={"proxyClusterUuid": uuid})
        if _norm(c.get("uuid")) == _norm(uuid):
            return (lambda path, params=None: client.get(f"{V2}{path}", params={**(params or {}),
                                                                                "proxyClusterUuid": uuid})), "PC proxy"
        reasons.append("PC proxy answered for a different cluster")
    except ApiError as exc:
        reasons.append(f"PC proxy: {exc}")
    ip = cluster.get("external_ip")
    auth = client.session.auth
    if allow_direct and ip and auth and client.pin:
        from ..pins import get as stored_pin

        if not stored_pin(ip):
            reasons.append(f"direct {ip}: no trusted certificate stored for it (run 'hcitools trust -s {ip}')")
            ip = None
    if allow_direct and ip and auth:
        try:
            from ..pins import get as stored_pin

            pe = PrismClient(ip, auth[0], auth[1], None, verify_ssl=client.session.verify,
                             timeout=min(client.timeout, 30), retries=1, proxy=client.proxy,
                             pin=stored_pin(ip) if client.pin else None)
            c = pe.get(f"{V2}/cluster/")
            if _norm(c.get("uuid")) == _norm(uuid):
                return (lambda path, params=None: pe.get(f"{V2}{path}", params=params)), f"direct {ip}"
            reasons.append(f"{ip} is a different cluster")
        except ApiError as exc:
            reasons.append(f"direct {ip}: {exc}")
    elif allow_direct and not auth:
        reasons.append("API-key login cannot be used on Prism Element (needs user/password)")
    elif not allow_direct and ip:
        reasons.append("direct connection to the cluster not attempted (opt in with -PEDirect)")
    return None, "; ".join(reasons)


def collect_cluster(get: Getter, cluster: dict, inv: dict, vm_by_uuid: dict, vm_by_name: dict) -> None:
    cname = cluster.get("name", "")

    def find_vm(vm_id, vm_name):
        return vm_by_uuid.get(_norm(vm_id)) or vm_by_name.get((cname, vm_name or ""))

    # ------------------------------- host CPU threads (the v3 API doesn't report them)
    missing = [h for h in inv["hosts"] if h.get("cluster_uuid") == cluster.get("uuid") and not h.get("threads")]
    if missing:
        try:
            pe_hosts = {_norm(h.get("uuid")): h for h in get("/hosts/").get("entities") or []}
            for h in missing:
                t = to_int((pe_hosts.get(_norm(h["uuid"])) or {}).get("num_cpu_threads"))
                if t:
                    h["threads"] = t
        except ApiError as exc:
            record_error(inv, f"host CPU threads ({cname})", exc)

    # ---------------------------------------------------- protection domains
    try:
        pds = get("/protection_domains/").get("entities") or []
        for pd in pds:
            vms = pd.get("vms") or []
            us = pd.get("usage_stats") or {}
            inv["protection_domains"].append({
                "name": pd.get("name", ""), "cluster_name": cname, "active": pd.get("active"),
                "metro": bool(pd.get("metro_avail")), "marked_for_removal": bool(pd.get("marked_for_removal")),
                "vms": [v.get("vm_name", "") for v in vms],
                "remote_sites": pd.get("remote_site_names") or [],
                "schedules": len(pd.get("cron_schedules") or []),
                "exclusive_bytes": to_int(us.get("dr.exclusive_snapshot_usage_bytes")),
            })
            for v in vms:
                vm = find_vm(v.get("vm_id"), v.get("vm_name"))
                if vm is not None:
                    vm.setdefault("protection_domains", []).append(pd.get("name", ""))
                    if not vm.get("protection_policy"):
                        vm["protection_policy"] = f"PD: {pd.get('name', '')}"
                    if vm.get("protection_type") in ("", None, "UNPROTECTED"):
                        vm["protection_type"] = "PD_PROTECTED"
    except ApiError as exc:
        record_error(inv, f"protection domains ({cname})", exc)

    # ------------------------------------------------------- PD snapshots
    try:
        snaps = get("/protection_domains/dr_snapshots/").get("entities") or []
        for s in snaps:
            vms = s.get("vms") or [{}]
            sid = str(s.get("snapshot_id") or s.get("snapshot_uuid") or "")
            remote = s.get("located_remote_site_name") or ""
            for v in vms:
                vm = find_vm(v.get("vm_id"), v.get("vm_name"))
                row = new_snapshot(
                    uuid=s.get("snapshot_uuid") or sid, name=f"{s.get('protection_domain_name', '')} #{sid}",
                    kind="PD snapshot", group=s.get("protection_domain_name", ""),
                    vm_uuid=(vm or {}).get("uuid", _norm(v.get("vm_id"))), vm_name=v.get("vm_name", ""),
                    cluster_name=cname, created=parse_time(s.get("snapshot_create_time_usecs")),
                    expires=parse_time(s.get("snapshot_expiry_time_usecs")),
                    type="APPLICATION_CONSISTENT" if v.get("app_consistent_snapshots") else "CRASH_CONSISTENT",
                    status=s.get("state", ""),
                    location=f"remote: {remote}" if remote else "local",
                    reclaimable_bytes=to_int(s.get("exclusive_usage_in_bytes")),
                    size_bytes=to_int(s.get("size_in_bytes")),
                    snapshot_id=f"{cname}/{sid}", vms_in_snapshot=len(s.get("vms") or []),
                )
                inv["recovery_points"].append(attach_vm(row, vm))
    except ApiError as exc:
        record_error(inv, f"PD snapshots ({cname})", exc)

    # ----------------------------------------- vDisk -> container (authoritative)
    try:
        vds = get("/virtual_disks/").get("entities") or []
        for d in vds:
            vm_uuid = _norm(d.get("attached_vm_uuid"))
            ctr = (d.get("storage_container_uuid") or "").lower()
            if vm_uuid and ctr:
                inv["vdisk_map"].append((vm_uuid, ctr, to_int(d.get("disk_capacity_in_bytes"), 0)))
    except ApiError as exc:
        record_error(inv, f"virtual disks ({cname})", exc)


def collect_from_pc(client: PrismClient, inv: dict, allow_direct: bool = False) -> None:
    vm_by_uuid = {_norm(v["uuid"]): v for v in inv["vms"]}
    vm_by_name = {(v["cluster_name"], v["name"]): v for v in inv["vms"]}
    routes = []
    for cl in inv["clusters"]:
        client.progress(f"Prism Element data: {cl['name']}")
        get, how = getter_for_cluster(client, cl, allow_direct)
        if get is None:
            routes.append(f"{cl['name']}: not reachable")
            record_error(inv, f"Prism Element access ({cl['name']})",
                         Exception(f"PD snapshots / reclaimable space not collected: {how}"))
            continue
        routes.append(f"{cl['name']}: {how}")
        collect_cluster(get, cl, inv, vm_by_uuid, vm_by_name)
    inv["source"]["pe_access"] = "; ".join(routes)
