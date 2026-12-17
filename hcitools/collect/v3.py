# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Collector for Prism Central v3 REST APIs (fallback for PCs without v4 GA)."""

from __future__ import annotations

from ..client import PrismClient
from .common import attach_vm, empty_inventory, g, is_system_container, new_snapshot, new_vm, parse_time, record_error, to_int


def probe(client: PrismClient) -> bool:
    client.post("/api/nutanix/v3/clusters/list", {"kind": "cluster", "length": 1})
    return True


def _step(inv, name, fn):
    try:
        fn()
    except Exception as exc:  # noqa: BLE001
        record_error(inv, name, exc)


def collect(client: PrismClient) -> dict:
    inv = empty_inventory()
    inv["source"]["api"] = "v3"
    lk: dict[str, dict] = {"clusters": {}, "hosts": {}, "subnets": {}, "images": {}}

    def clusters():
        for c in client.v3_list("cluster", label="Clusters"):
            res = g(c, "status.resources", default={}) or {}
            services = g(res, "config.service_list", default=[]) or []
            uuid = g(c, "metadata.uuid", default="")
            if "PRISM_CENTRAL" in services:
                inv["source"]["pc_name"] = g(c, "status.name", default="")
                inv["source"]["pc_uuid"] = uuid
                inv["source"]["pc_version"] = g(res, "config.build.version", default="")
                continue
            hv = g(res, "nodes.hypervisor_server_list", default=[]) or []
            cl = {
                "uuid": uuid, "name": g(c, "status.name", "spec.name", default=""),
                "version": g(res, "config.build.version", default=""),
                "full_version": g(res, "config.build.full_version", default=""),
                "hypervisors": ", ".join(sorted({h.get("type", "") for h in hv if h.get("type")})),
                "num_nodes": len(hv) or None,
                "rf": g(res, "config.redundancy_factor"),
                "ft_current": g(res, "config.fault_tolerance_domain.current_max_fault_tolerance",
                                "config.domain_awareness_level"),
                "ft_desired": g(res, "config.fault_tolerance_domain.desired_max_fault_tolerance"),
                "domain_awareness": g(res, "config.domain_awareness_level", default=""),
                "timezone": g(res, "config.timezone", default=""),
                "is_lts": g(res, "config.build.is_long_term_support"),
                "arch": g(res, "config.cluster_arch", default=""),
                "external_ip": g(res, "network.external_ip", default=""),
                "dns": g(res, "network.name_server_ip_list", default=[]) or [],
                "ntp": g(res, "network.ntp_server_ip_list", default=[]) or [],
                "vm_count": None, "operation_mode": g(res, "config.operation_mode", default=""),
            }
            inv["clusters"].append(cl)
            lk["clusters"][uuid] = cl
    _step(inv, "clusters", clusters)

    def hosts():
        for h in client.v3_list("host", label="Hosts"):
            res = g(h, "status.resources", default={}) or {}
            if not res.get("hypervisor") and not res.get("controller_vm"):
                continue  # skip non-node entries
            cl_uuid = g(h, "status.cluster_reference.uuid", default="")
            host = {
                "uuid": g(h, "metadata.uuid", default=""),
                "name": g(h, "status.name", default=""),
                "cluster_uuid": cl_uuid,
                "cluster_name": g(h, "status.cluster_reference.name",
                                  default=lk["clusters"].get(cl_uuid, {}).get("name", "")),
                "host_type": res.get("host_type", ""),
                "hypervisor_ip": g(res, "hypervisor.ip", default=""),
                "cvm_ip": g(res, "controller_vm.ip", default=""),
                "ipmi_ip": g(res, "ipmi.ip", default=""),
                "hypervisor_version": g(res, "hypervisor.hypervisor_full_name", default=""),
                "hypervisor_type": "",
                "hypervisor_state": g(res, "hypervisor.state", default=""),
                "num_vms": g(res, "hypervisor.num_vms"),
                "block_model": g(res, "block.block_model", default=""),
                "block_serial": g(res, "block.block_serial_number", default=""),
                "node_serial": res.get("serial_number", ""),
                "cpu_model": res.get("cpu_model", ""),
                "sockets": to_int(res.get("num_cpu_sockets"), 0),
                "cores": to_int(res.get("num_cpu_cores"), 0),
                # v3 normally has no thread count; leave it unknown (filled from Prism Element later)
                # rather than guess, since a wrong count skews HT and every per-thread ratio
                "threads": to_int(res.get("num_cpu_threads")),
                "cpu_hz": to_int(res.get("cpu_frequency_hz"), 0)
                          or (to_int(res.get("cpu_capacity_hz"), 0) // max(to_int(res.get("num_cpu_cores"), 1), 1)),
                "cpu_capacity_hz": to_int(res.get("cpu_capacity_hz"), 0),
                "memory_bytes": (to_int(res.get("memory_capacity_mib"), 0) or 0) * 1024 * 1024,
                "maintenance": res.get("maintenance_state", ""),
                "node_status": res.get("state", ""), "degraded": None, "secure_booted": None,
                "boot_time": None, "bios_version": "", "bmc_version": "",
                "gpus": [x.get("name", "") for x in (res.get("gpu_list") or [])],
                "cpu_usage_pct": None, "mem_usage_pct": None,
            }
            inv["hosts"].append(host)
            lk["hosts"][host["uuid"]] = host
    _step(inv, "hosts", hosts)

    def containers():
        data = client.groups("storage_container", ["container_name", "cluster", "replication_factor",
                                                    "compression_enabled", "on_disk_dedup", "erasure_code"])
        for uuid, a in data.items():
            cl_uuid = a.get("cluster", "")
            inv["containers"].append({
                "uuid": uuid, "name": a.get("container_name", ""), "cluster_uuid": cl_uuid,
                "cluster_name": lk["clusters"].get(cl_uuid, {}).get("name", ""),
                "rf": to_int(a.get("replication_factor")), "compression": a.get("compression_enabled"),
                "compression_delay": None, "dedup_cache": "", "dedup_disk": a.get("on_disk_dedup", ""),
                "ec": a.get("erasure_code", ""), "encrypted": None,
                "internal": is_system_container(a.get("container_name", "")),
                "max_capacity": None, "reserved": None, "advertised": None,
                "capacity_bytes": None, "used_bytes": None, "free_bytes": None,
            })
    _step(inv, "storage containers", containers)

    def subnets():
        for s in client.v3_list("subnet", label="Subnets"):
            res = g(s, "spec.resources", "status.resources", default={}) or {}
            ipc = res.get("ip_config") or {}
            cl_uuid = g(s, "spec.cluster_reference.uuid", "status.cluster_reference.uuid", default="")
            sn = {
                "uuid": g(s, "metadata.uuid", default=""), "name": g(s, "spec.name", "status.name", default=""),
                "type": res.get("subnet_type", ""), "vlan": res.get("vlan_id"),
                "cluster_uuid": cl_uuid,
                "cluster_name": g(s, "spec.cluster_reference.name", "status.cluster_reference.name",
                                  default=lk["clusters"].get(cl_uuid, {}).get("name", "")),
                "vswitch": res.get("virtual_switch_name", "") or res.get("vswitch_name", ""),
                "vpc": g(res, "vpc_reference.name", default=""),
                "cidr": f"{ipc['subnet_ip']}/{ipc.get('prefix_length', '')}" if ipc.get("subnet_ip") else "",
                "gateway": ipc.get("default_gateway_ip", ""), "ipam": bool(ipc.get("subnet_ip")),
                "pools": ", ".join(p.get("range", "") for p in (ipc.get("pool_list") or [])),
                "dhcp_server": g(ipc, "dhcp_server_address.ip", default=""),
                "external": res.get("is_external"), "nat": res.get("enable_nat"),
                "advanced": (True if res.get("subnet_type") == "OVERLAY" or g(res, "vpc_reference.uuid")
                             else res.get("is_advanced_networking")),
            }
            inv["subnets"].append(sn)
            lk["subnets"][sn["uuid"]] = sn
    _step(inv, "subnets", subnets)

    def images():
        for i in client.v3_list("image", label="Images"):
            res = g(i, "status.resources", default={}) or {}
            img = {
                "uuid": g(i, "metadata.uuid", default=""), "name": g(i, "status.name", default=""),
                "type": res.get("image_type", ""), "size_bytes": to_int(res.get("size_bytes")),
                "description": g(i, "status.description", default="") or "",
                "created": parse_time(g(i, "metadata.creation_time")),
                "updated": parse_time(g(i, "metadata.last_update_time")),
                "source": res.get("source_uri", "") or "",
                "clusters": [c.get("name", c.get("uuid", "")) for c in
                             (g(res, "current_cluster_reference_list", default=[]) or [])],
            }
            inv["images"].append(img)
            lk["images"][img["uuid"]] = img
    _step(inv, "images", images)

    def policies():
        for p in client.v3_list("protection_rule", label="Protection policies"):
            res = g(p, "spec.resources", default={}) or {}
            cats = g(res, "category_filter.params", default={}) or {}
            rpos = sorted({g(r, "snapshot_schedule_list.0.recovery_point_objective_secs")
                           for r in (res.get("availability_zone_connectivity_list") or [])} - {None})
            inv["protection_policies"].append({
                "uuid": g(p, "metadata.uuid", default=""), "name": g(p, "spec.name", default=""),
                "description": g(p, "spec.description", default="") or "",
                "categories": [f"{k}:{v}" for k, vals in cats.items() for v in vals],
                "rpo_seconds": rpos,
                "locations": [g(a, "availability_zone_url", default="")
                              for a in (res.get("ordered_availability_zone_list") or [])],
            })
    _step(inv, "protection policies", policies)

    def vms():
        for e in client.v3_list("vm", length=250, label="VMs"):
            inv["vms"].append(_parse_vm(e, lk))
    _step(inv, "VMs", vms)

    def volume_groups():
        vm_names = {vm["uuid"]: vm["name"] for vm in inv["vms"]}
        for v in client.v3_list("volume_group", label="Volume groups"):
            res = g(v, "status.resources", "spec.resources", default={}) or {}
            disks = res.get("disk_list") or []
            inv["volume_groups"].append({
                "uuid": g(v, "metadata.uuid", default=""), "name": g(v, "status.name", "spec.name", default=""),
                "description": g(v, "status.description", default="") or "",
                "cluster_name": g(v, "status.cluster_reference.name", default=""),
                "sharing": "SHARED" if res.get("flash_mode") else "", "target": res.get("iscsi_target_prefix", ""),
                "usage_type": "", "hidden": False, "disk_count": len(disks),
                "size_bytes": sum((to_int(d.get("disk_size_mib"), 0) or 0) * 1024 * 1024 for d in disks),
                "attachments": [vm_names.get(a.get("vm_reference", {}).get("uuid"), "")
                                for a in (res.get("attachment_list") or [])],
            })
    _step(inv, "volume groups", volume_groups)

    def recovery_points():
        vm_lookup = {vm["uuid"]: vm for vm in inv["vms"]}
        for r in client.v3_list("vm_recovery_point", label="Recovery points"):
            inv["recovery_points"].append(parse_v3_vm_rp(r, vm_lookup))
    _step(inv, "recovery points", recovery_points)
    return inv


def parse_v3_vm_rp(r: dict, vm_lookup: dict) -> dict:
    """v3 vm_recovery_point: one row per VM, with the parent VM's name - used by v3 and as v4 fallback."""
    res = g(r, "status.resources", default={}) or {}
    vm_uuid = g(res, "parent_vm_reference.uuid", default="")
    row = new_snapshot(
        uuid=g(r, "metadata.uuid", default=""), name=g(r, "status.name", "spec.name", default=""),
        kind="Recovery point (EC)", vm_uuid=vm_uuid, vm_name=g(res, "parent_vm_reference.name", default=""),
        created=parse_time(res.get("creation_time")), expires=parse_time(res.get("expiration_time")),
        type=res.get("recovery_point_type", ""), status=g(r, "status.state", default=""),
        location=g(res, "source_availability_zone_reference.name", "source_availability_zone", default="") or "",
        snapshot_id=g(r, "metadata.uuid", default=""), vms_in_snapshot=1,
    )
    return attach_vm(row, vm_lookup.get(vm_uuid))


def _parse_vm(e: dict, lk: dict) -> dict:
    vm = new_vm()
    md = e.get("metadata") or {}
    st = e.get("status") or {}
    res = st.get("resources") or g(e, "spec.resources", default={}) or {}
    vm["uuid"] = md.get("uuid", "")
    vm["name"] = st.get("name") or g(e, "spec.name", default="")
    vm["description"] = st.get("description", "") or ""
    vm["power_state"] = res.get("power_state", "")
    vm["cluster_uuid"] = g(st, "cluster_reference.uuid", default="")
    vm["cluster_name"] = g(st, "cluster_reference.name", default="") or \
        lk["clusters"].get(vm["cluster_uuid"], {}).get("name", "")
    vm["host_uuid"] = g(res, "host_reference.uuid", default="")
    vm["host_name"] = g(res, "host_reference.name", default="") or \
        lk["hosts"].get(vm["host_uuid"], {}).get("name", "")
    vm["sockets"] = to_int(res.get("num_sockets"), 1)
    vm["cores_per_socket"] = to_int(res.get("num_vcpus_per_socket"), 1)
    vm["threads_per_core"] = to_int(res.get("num_threads_per_core"), 1) or 1
    vm["vcpus"] = vm["sockets"] * vm["cores_per_socket"] * vm["threads_per_core"]
    vm["memory_bytes"] = (to_int(res.get("memory_size_mib"), 0) or 0) * 1024 * 1024
    vm["machine_type"] = res.get("machine_type", "")
    vm["boot_type"] = g(res, "boot_config.boot_type", default="") or "LEGACY"
    vm["vtpm"] = bool(g(res, "vtpm_config.vtpm_enabled", default=False))
    vm["cpu_passthrough"] = bool(res.get("enable_cpu_passthrough", False))
    vm["hard_pinning"] = bool(res.get("is_vcpu_hard_pinned", False))
    vm["mem_overcommit"] = bool(res.get("memory_overcommit_enabled", False))
    vm["is_agent_vm"] = bool(res.get("is_agent_vm", False))
    vm["created"] = parse_time(md.get("creation_time"))
    vm["updated"] = parse_time(md.get("last_update_time"))
    vm["project"] = g(md, "project_reference.name", default="")
    vm["owner"] = g(md, "owner_reference.name", default="")
    cmap = md.get("categories_mapping") or {k: [v] for k, v in (md.get("categories") or {}).items()}
    vm["categories"] = {k: list(v) for k, v in cmap.items()}
    vm["protection_type"] = res.get("protection_type", "") or ""

    ngt = g(res, "guest_tools.nutanix_guest_tools", default={}) or {}
    vm["ngt"] = {
        "installed": bool(ngt.get("version")) or ngt.get("ngt_state") == "INSTALLED",
        "enabled": ngt.get("state") == "ENABLED",
        "version": ngt.get("version", "") or "",
        "available_version": ngt.get("available_version", "") or "",
        "reachable": ngt.get("is_reachable"),
        "iso_mounted": ngt.get("iso_mount_state") == "MOUNTED",
        "guest_os": ngt.get("guest_os_version", "") or "",
        "capabilities": ngt.get("enabled_capability_list") or [],
        "vss": ngt.get("vss_snapshot_capable"),
    }

    for d in res.get("disk_list") or []:
        dtype = g(d, "device_properties.device_type", default="DISK")
        bus = g(d, "device_properties.disk_address.adapter_type", default="")
        idx = g(d, "device_properties.disk_address.device_index")
        size = to_int(d.get("disk_size_bytes")) or (to_int(d.get("disk_size_mib"), 0) or 0) * 1024 * 1024
        img_uuid = g(d, "data_source_reference.uuid", default="")
        img_name = lk["images"].get(img_uuid, {}).get("name", "") if g(
            d, "data_source_reference.kind", default="") == "image" else ""
        if dtype == "CDROM":
            vm["cdroms"].append({"bus": bus, "index": idx, "size_bytes": size, "image_name": img_name,
                                 "iso_type": "", "empty": not size})
            continue
        vg_uuid = g(d, "volume_group_reference.uuid", default="")
        vm["disks"].append({
            "uuid": d.get("uuid", ""), "bus": bus, "index": idx, "size_bytes": size,
            "container_uuid": g(d, "storage_config.storage_container_reference.uuid", default=""),
            "container_name": g(d, "storage_config.storage_container_reference.name", default=""),
            "image_name": img_name, "vg_uuid": vg_uuid, "is_vg": bool(vg_uuid),
        })

    for n in res.get("nic_list") or []:
        sub_uuid = g(n, "subnet_reference.uuid", default="")
        sub = lk["subnets"].get(sub_uuid, {})
        ips = [ip.get("ip") for ip in (n.get("ip_endpoint_list") or []) if ip.get("ip")]
        vm["nics"].append({
            "uuid": n.get("uuid", ""), "mac": n.get("mac_address", ""), "model": n.get("model", "") or "VIRTIO",
            "connected": n.get("is_connected", True), "nic_type": n.get("nic_type", ""),
            "vlan_mode": n.get("vlan_mode", ""), "subnet_uuid": sub_uuid,
            "subnet_name": g(n, "subnet_reference.name", default="") or sub.get("name", ""),
            "vlan": sub.get("vlan"), "vswitch": sub.get("vswitch", ""), "ips": ips,
            "requested_ip": next((ip.get("ip") for ip in (n.get("ip_endpoint_list") or [])
                                  if ip.get("type") == "ASSIGNED"), ""),
        })

    for gp in res.get("gpu_list") or []:
        vm["gpus"].append({"mode": gp.get("mode", ""), "vendor": gp.get("vendor", ""),
                           "name": gp.get("name", ""), "device_id": gp.get("device_id", "")})
    return vm
