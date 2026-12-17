# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""vHealth: rule-based health checks over the normalized inventory.

Each finding has RVTools' vHealth columns (Name, Message, Message type) plus a
severity (Critical / Warning / Info), the object type and the cluster.
Thresholds come from preferences (see prefs.py).
"""

from __future__ import annotations

import datetime as dt
from collections import Counter, defaultdict

SEV_ORDER = {"Critical": 0, "Warning": 1, "Info": 2}
KIND_NAMES = {"Recovery point (EC)": ("EC recovery point", "EC recovery points"),
              "PD snapshot": ("PD snapshot", "PD snapshots"), "VM snapshot": ("VM snapshot", "VM snapshots")}


def _on(vm: dict) -> bool:
    return (vm.get("power_state") or "").upper() == "ON"


def run_checks(inv: dict, prefs: dict) -> list[dict]:
    out: list[dict] = []

    def add(name, message, mtype, severity, obj, cluster=""):
        out.append({"name": name, "message": message, "type": mtype, "severity": severity,
                    "object": obj, "cluster": cluster})

    now = inv["source"].get("collected_at") or dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    vms = inv["vms"]

    # ------------------------------------------------------------ snapshots
    # One finding per VM and snapshot type (not one per snapshot), naming each old snapshot by
    # name if it has one, else by creation time, plus its ID - policy-created recovery points are unnamed.
    limit = prefs["snapshot_age_days"]
    old = defaultdict(list)
    for r in inv["recovery_points"]:
        if r.get("created") and (now - r["created"]).days > limit and r.get("type") != "REPLICA":
            owner = r.get("vm_name") or (f"VM {r['vm_uuid'][:8]}" if r.get("vm_uuid") else "(unknown VM)")
            old[(owner, r.get("kind") or "Snapshot", r.get("cluster_name", ""))].append(r)
    for (owner, kind, cluster), items in sorted(old.items(), key=lambda kv: kv[0]):
        items.sort(key=lambda r: r["created"])
        seen, reclaim, labels = set(), 0, []
        for r in items:
            sid = r.get("snapshot_id") or r.get("uuid") or ""
            label = r.get("name") or f"{r['created']:%Y-%m-%d %H:%M}"
            labels.append(f"{label} (ID {sid})" if sid else label)
            if sid not in seen and r.get("reclaimable_bytes"):
                reclaim += r["reclaimable_bytes"]
                seen.add(sid)
        oldest = (now - items[0]["created"]).days
        one, many = KIND_NAMES.get(kind, (kind, kind + "s"))
        what = f"{len(items)} {many}" if len(items) > 1 else f"1 {one}"
        shown = ", ".join(labels[:5]) + (f" and {len(labels) - 5} more" if len(labels) > 5 else "")
        extra = f"; deleting frees ~{reclaim / 2**30:.1f} GiB" if reclaim else ""
        add(owner, f"{what} older than {limit} days (oldest {oldest} days): {shown}{extra}",
            "Old snapshot", "Warning", "VM", cluster)

    # ------------------------------------------------------------------ NGT
    if prefs["check_ngt"]:
        for v in vms:
            if not _on(v) or v["is_agent_vm"]:
                continue
            n = v["ngt"]
            if not n.get("installed"):
                add(v["name"], "Nutanix Guest Tools not installed", "NGT not installed", "Warning", "VM", v["cluster_name"])
            else:
                if n.get("available_version") and n.get("version") and n["available_version"] != n["version"]:
                    add(v["name"], f"NGT {n['version']} is outdated (available {n['available_version']})",
                        "NGT out of date", "Info", "VM", v["cluster_name"])
                if n.get("reachable") is False:
                    add(v["name"], "NGT installed but communication link to CVM is not active",
                        "NGT unreachable", "Warning", "VM", v["cluster_name"])

    # ---------------------------------------------------------------- CD-ROM
    if prefs["check_cdrom"]:
        for v in vms:
            for c in v["cdroms"]:
                if not c["empty"]:
                    what = c["image_name"] or c["iso_type"] or "an ISO"
                    add(v["name"], f"CD-ROM {str(c['bus']).lower()}.{c['index']} has {what} mounted",
                        "CD-ROM connected", "Info", "VM", v["cluster_name"])

    # ------------------------------------------------------- disconnected NIC
    if prefs["check_disconnected_nic"]:
        for v in vms:
            if not v["nics"] and _on(v) and not v["is_agent_vm"]:
                add(v["name"], "VM has no network adapter", "No NIC", "Info", "VM", v["cluster_name"])
            for i, n in enumerate(v["nics"], 1):
                if n.get("connected") is False:
                    add(v["name"], f"Network adapter {i} ({n['mac']}) is disconnected", "NIC disconnected",
                        "Info", "VM", v["cluster_name"])

    # ------------------------------------------------------------ protection
    if prefs["check_unprotected"]:
        has_rp = {r["vm_uuid"] for r in inv["recovery_points"]}
        for v in vms:
            if _on(v) and not v["is_agent_vm"] and not v["protection_policy"] \
                    and v["protection_type"] in ("", "UNPROTECTED") and v["uuid"] not in has_rp:
                add(v["name"], "VM is not protected by any protection policy and has no recovery points",
                    "Unprotected VM", "Warning", "VM", v["cluster_name"])

    # ------------------------------------------------------------- affinity
    if prefs["check_affinity"]:
        for v in vms:
            if v["hard_pinning"] or v["cpu_passthrough"]:
                why = "vCPU hard pinning" if v["hard_pinning"] else "CPU passthrough"
                add(v["name"], f"{why} enabled - VM cannot live migrate (blocks host maintenance / HA restart)",
                    "Not migratable", "Info", "VM", v["cluster_name"])
            if any((g.get("mode") or "").upper().startswith("PASSTHROUGH") for g in v["gpus"]):
                add(v["name"], "GPU passthrough - VM cannot live migrate", "Not migratable", "Info", "VM", v["cluster_name"])
            if v["mem_overcommit"]:
                add(v["name"], "Memory overcommit enabled", "Memory overcommit", "Info", "VM", v["cluster_name"])

    if prefs["check_legacy_bios"]:
        for v in vms:
            if v["boot_type"] == "LEGACY" and not v["is_agent_vm"]:
                add(v["name"], "Legacy BIOS boot (no UEFI / Secure Boot)", "Legacy BIOS", "Info", "VM", v["cluster_name"])

    # VM CPU usage
    for v in vms:
        p = (v["stats"] or {}).get("cpu_pct")
        if p is not None and p > prefs["vm_cpu_usage_pct"]:
            add(v["name"], f"VM CPU usage {p}% > {prefs['vm_cpu_usage_pct']}%", "VM CPU high", "Warning", "VM", v["cluster_name"])

    # ------------------------------------------------------- duplicate names
    if prefs["check_duplicate_names"]:
        cnt = Counter(v["name"] for v in vms if v["name"])
        for name, c in cnt.items():
            if c > 1:
                add(name, f"{c} VMs share this name", "Duplicate VM name", "Info", "VM")

    # ---------------------------------------------------------------- hosts
    host_vms = defaultdict(list)
    for v in vms:
        if _on(v) or prefs["include_powered_off_in_ratios"]:
            host_vms[v["host_uuid"]].append(v)
    for h in inv["hosts"]:
        m = str(h.get("maintenance") or "").upper()
        if m and m not in ("NORMAL", "NONE", "FALSE", "EXITED"):
            add(h["name"], f"Host maintenance state: {h['maintenance']}", "Host in maintenance", "Warning", "Host", h["cluster_name"])
        if h.get("degraded"):
            add(h["name"], "Host is marked degraded", "Host degraded", "Critical", "Host", h["cluster_name"])
        if h.get("cores"):
            ratio = sum(v["vcpus"] for v in host_vms.get(h["uuid"], [])) / h["cores"]
            if ratio > prefs["vcpu_per_core_max"]:
                add(h["name"], f"vCPU:pCore ratio {ratio:.2f} > {prefs['vcpu_per_core_max']}",
                    "vCPU overcommit", "Warning", "Host", h["cluster_name"])
        if h.get("cpu_usage_pct") is not None and h["cpu_usage_pct"] > prefs["host_cpu_usage_pct"]:
            add(h["name"], f"Host CPU usage {h['cpu_usage_pct']}% > {prefs['host_cpu_usage_pct']}%",
                "Host CPU high", "Warning", "Host", h["cluster_name"])
        if h.get("mem_usage_pct") is not None and h["mem_usage_pct"] > prefs["host_mem_usage_pct"]:
            add(h["name"], f"Host memory usage {h['mem_usage_pct']}% > {prefs['host_mem_usage_pct']}%",
                "Host memory high", "Warning", "Host", h["cluster_name"])

    note = (inv.get("source") or {}).get("threads_note")
    if note:
        add("Hosts", note, "CPU threads unknown", "Info", "Host", "")

    # --------------------------------------------------- controller VMs (-CVM)
    sizes = defaultdict(set)
    for c in inv.get("cvms") or []:
        where = c["host_name"] or c["cluster_name"]
        if c["power_state"] and c["power_state"] != "ON":
            add(c["name"], f"Controller VM is {c['power_state'].lower()} on {where} - the node serves no storage I/O",
                "CVM not running", "Critical", "CVM", c["cluster_name"])
        if c.get("cpu_pct") is not None and c["cpu_pct"] > prefs["cvm_cpu_usage_pct"]:
            add(c["name"], f"CVM CPU usage {c['cpu_pct']}% > {prefs['cvm_cpu_usage_pct']}% on {where}",
                "CVM CPU high", "Warning", "CVM", c["cluster_name"])
        if c.get("vcpus") and c.get("memory_bytes"):
            sizes[c["cluster_name"]].add((c["vcpus"], c["memory_bytes"]))
    for cl, sz in sizes.items():
        if len(sz) > 1:
            desc = ", ".join(f"{v} vCPU / {m / 2**30:.0f} GiB" for v, m in sorted(sz))
            add(cl, f"CVMs in this cluster have different sizes ({desc})", "CVM size mismatch", "Info", "Cluster", cl)

    # ------------------------------------------------------------- clusters
    cl_hosts = defaultdict(list)
    for h in inv["hosts"]:
        cl_hosts[h["cluster_uuid"]].append(h)
    cl_vms = defaultdict(list)
    for v in vms:
        if _on(v):
            cl_vms[v["cluster_uuid"]].append(v)

    for c in inv["clusters"]:
        hs = cl_hosts.get(c["uuid"], [])
        if prefs["check_n_plus_one"] and len(hs) > 1:
            total = sum(h["memory_bytes"] or 0 for h in hs)
            n1 = total - max(h["memory_bytes"] or 0 for h in hs)
            used = sum(v["memory_bytes"] for v in cl_vms.get(c["uuid"], []))
            if used > n1:
                add(c["name"], f"Powered-on VM memory {used / 2**30:.0f} GiB exceeds N+1 capacity "
                               f"{n1 / 2**30:.0f} GiB - VMs cannot all restart after a host failure",
                    "N+1 memory", "Critical", "Cluster", c["name"])
        if c.get("ft_current") is not None and c.get("ft_desired") is not None:
            try:
                if int(c["ft_current"]) < int(c["ft_desired"]):
                    add(c["name"], f"Fault tolerance {c['ft_current']} is below desired {c['ft_desired']}",
                        "Resiliency", "Critical", "Cluster", c["name"])
            except (TypeError, ValueError):
                pass
        if prefs["check_ntp_dns"]:
            if not c.get("ntp"):
                add(c["name"], "No NTP servers configured", "NTP", "Warning", "Cluster", c["name"])
            if not c.get("dns"):
                add(c["name"], "No DNS servers configured", "DNS", "Warning", "Cluster", c["name"])
        if prefs["check_versions"]:
            hv_versions = {h["hypervisor_version"] for h in hs if h["hypervisor_version"]}
            if len(hv_versions) > 1:
                add(c["name"], f"Mixed AHV versions in cluster: {', '.join(sorted(hv_versions))}",
                    "Version mismatch", "Warning", "Cluster", c["name"])

    if prefs["check_ntp_dns"] and len(inv["clusters"]) > 1:
        ntp_sets = {tuple(sorted(c.get("ntp") or [])) for c in inv["clusters"]}
        if len(ntp_sets) > 1:
            add("All clusters", "Clusters use different NTP server sets", "NTP inconsistent", "Info", "Cluster")
    if prefs["check_versions"] and len(inv["clusters"]) > 1:
        vers = {c["version"] for c in inv["clusters"] if c.get("version")}
        if len(vers) > 1:
            add("All clusters", f"Multiple AOS versions: {', '.join(sorted(vers))}", "Version mismatch", "Info", "Cluster")

    # ------------------------------------------------------------ containers
    for c in inv["containers"]:
        if c.get("internal"):
            continue
        cap, free = c.get("capacity_bytes"), c.get("free_bytes")
        if cap and free is not None:
            pct = 100.0 * free / cap
            if pct < prefs["container_free_pct"]:
                add(c["name"], f"Storage container free space {pct:.1f}% < {prefs['container_free_pct']}%",
                    "Container free space", "Critical" if pct < 10 else "Warning", "Container", c["cluster_name"])

    # ---------------------------------------------------- orphaned volume groups
    for vg in inv["volume_groups"]:
        if not vg.get("hidden") and vg.get("attachments") == [] and vg.get("disk_count"):
            add(vg["name"], "Volume group has disks but no VM / iSCSI attachments", "Orphaned volume group",
                "Info", "VolumeGroup", vg.get("cluster_name", ""))

    # -------------------------------------------------- collection warnings
    for e in inv["errors"]:
        add(inv["source"].get("server", ""), f"Collection step '{e['step']}' failed: {e['error'][:200]}",
            "Collection warning", "Info", "Source")

    out.sort(key=lambda r: (SEV_ORDER.get(r["severity"], 9), r["type"], r["name"].lower()))
    return out
