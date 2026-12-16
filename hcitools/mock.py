# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""A mock Prism Central / Prism Element for demos and tests.

    hcitools mock -api v4 -port 9440      # PC with v4 + v3 APIs
    hcitools mock -api v3                 # older PC: v3 only (v4 returns 404)
    hcitools mock -api v2                 # standalone Prism Element: v1/v2 only

Credentials: admin / nutanix/4u, or API key "demo-key". Serves HTTPS with a
throw-away self-signed certificate. Data is synthetic but shaped like the real
API responses, and seeded with deliberate problems so vHealth has something to report.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import random
import ssl
import tempfile
import uuid as uuidlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .tlsutil import self_signed_cert

GiB = 1024 ** 3
USER, PASSWORD, API_KEY = "admin", "nutanix/4u", "demo-key"


def _u(rnd: random.Random) -> str:
    return str(uuidlib.UUID(int=rnd.getrandbits(128), version=4))


def _iso(t: dt.datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _usecs(t: dt.datetime) -> int:
    return int(t.replace(tzinfo=dt.timezone.utc).timestamp() * 1e6)


# ===================================================================== data
def build_world(num_vms: int = 240, num_clusters: int = 3, seed: int = 42) -> dict:
    rnd = random.Random(seed)
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None, microsecond=0)
    names = ["NTNX-PROD-TLV", "NTNX-DR-HFA", "NTNX-DEV-LAB", "NTNX-VDI", "NTNX-EDGE"]
    w: dict = {"now": now, "pc": {"uuid": _u(rnd), "name": "pc-lab01", "version": "pc.2024.3.1"}}
    clusters, hosts, ctrs, subnets, vswitches, hnics = [], [], [], [], [], []
    for ci in range(num_clusters):
        cu = _u(rnd)
        nnodes = [4, 3, 3, 4, 2][ci % 5]
        mem_gib = [768, 512, 384, 1024, 256][ci % 5]
        c = {"uuid": cu, "name": names[ci % 5], "version": "7.0.1" if ci != 2 else "6.10.1",
             "full_version": "el8.5-release-fraser-7.0.1-stable" if ci != 2 else "el8.5-release-6.10.1",
             "rf": 2, "ft_current": 1, "ft_desired": 1, "tz": "Asia/Jerusalem",
             "ext_ip": f"10.{10 + ci}.0.10", "dns": ["10.0.0.53", "8.8.8.8"],
             "ntp": [] if ci == 2 else ["pool.ntp.org"] if ci == 1 else ["10.0.0.123", "10.0.0.124"],
             "nodes": nnodes}
        clusters.append(c)
        vs = {"uuid": _u(rnd), "name": "vs0", "cluster": cu, "bond": "ACTIVE_BACKUP", "mtu": 1500, "hosts": []}
        vswitches.append(vs)
        for hi in range(nnodes):
            hu = _u(rnd)
            h = {"uuid": hu, "name": f"{c['name'].lower()}-n{hi + 1}", "cluster": cu, "cluster_name": c["name"],
                 "model": "NX-3170-G9" if ci != 2 else "NX-1065-G8", "block_serial": f"23SM{rnd.randint(100000, 999999)}",
                 "serial": f"ZM{rnd.randint(10000000, 99999999)}", "cpu_model": "Intel(R) Xeon(R) Gold 6442Y" if ci != 2
                 else "Intel(R) Xeon(R) Silver 4314", "sockets": 2, "cores": 48 if ci != 2 else 32,
                 "threads": 96 if ci != 2 else 64, "hz": 2600000000 if ci != 2 else 2400000000,
                 "mem": mem_gib * GiB, "ahv": "AHV 10.0.1" if not (ci == 0 and hi == 3) else "AHV 9.1",
                 "hv_ip": f"10.{10 + ci}.1.{11 + hi}", "cvm_ip": f"10.{10 + ci}.1.{31 + hi}",
                 "ipmi_ip": f"10.{10 + ci}.9.{11 + hi}", "maint": "MAINTENANCE" if (ci == 1 and hi == 2) else "NORMAL",
                 "boot": now - dt.timedelta(days=rnd.randint(5, 200)), "bios": "PU31.002", "bmc": "8.0.3",
                 "cpu_ppm": rnd.randint(150000, 650000), "mem_ppm": rnd.randint(350000, 820000)}
            if ci == 0 and hi == 0:
                h["cpu_ppm"] = 910000
            hosts.append(h)
            nic_ids = []
            for ni in range(4):
                nu = _u(rnd)
                nic_ids.append(nu)
                hnics.append({"uuid": nu, "host": hu, "cluster": cu, "name": f"eth{ni}",
                              "mac": "0c:c4:7a:%02x:%02x:%02x" % (ci, hi, ni),
                              "speed": 25000000 if ni < 2 else 10000000,
                              "up": ni != 3, "driver": "ice 1.12.7", "fw": "4.40 0x8001af6c",
                              "switch": f"tor-{ci}-a" if ni % 2 == 0 else f"tor-{ci}-b", "port": f"Ethernet1/{hi * 2 + ni + 1}"})
            vs["hosts"].append({"host": hu, "nics": nic_ids[:2]})
        for cname, cap_tib, used_frac in (("default-container", 60, 0.45), ("prod-data", 40, 0.885 if ci == 0 else 0.6),
                                          ("SelfServiceContainer", 2, 0.05)):
            cap = int(cap_tib * 1024 * GiB)
            ctrs.append({"uuid": _u(rnd), "name": f"{cname}-{c['name'].split('-')[-1].lower()}" if cname != "SelfServiceContainer" else cname,
                         "cluster": cu, "cluster_name": c["name"], "cap": cap, "used": int(cap * used_frac),
                         "rf": 2, "comp": cname != "SelfServiceContainer", "dedup": "OFF", "ec": "OFF" if cname != "prod-data" else "ON"})
        for sname, vlan, cidr in (("mgmt", 0, f"10.{10 + ci}.1.0"), ("prod-web", 110, f"10.{10 + ci}.110.0"),
                                  ("prod-db", 120, f"10.{10 + ci}.120.0"), ("dev", 300, f"10.{10 + ci}.30.0")):
            subnets.append({"uuid": _u(rnd), "name": f"{sname}", "vlan": vlan, "cluster": cu, "cluster_name": c["name"],
                            "vs": vs["uuid"], "cidr": cidr, "ipam": sname != "mgmt", "gw": cidr[:-1] + "1",
                            "type": "VLAN", "advanced": False})
        if ci == 0:  # Flow Virtual Networking: an advanced VLAN subnet and an overlay subnet in a VPC
            subnets.append({"uuid": _u(rnd), "name": "fvn-external", "vlan": 500, "cluster": cu, "cluster_name": c["name"],
                            "vs": vs["uuid"], "cidr": "10.50.0.0", "ipam": True, "gw": "10.50.0.1",
                            "type": "VLAN", "advanced": True})
            subnets.append({"uuid": _u(rnd), "name": "vpc-tenant-a-app", "vlan": 7012345, "cluster": "", "cluster_name": "",
                            "vs": "", "cidr": "192.168.10.0", "ipam": True, "gw": "192.168.10.1",
                            "type": "OVERLAY", "advanced": True, "vpc": _u(rnd)})

    cats = []
    for k, vals in (("Environment", ["Production", "Dev", "Testing"]), ("AppTier", ["Web", "App", "DB"]),
                    ("AppType", ["Exchange", "SQL", "Kubernetes", "Default"]), ("Owner", ["infra", "dba", "devops"])):
        for v in vals:
            cats.append({"uuid": _u(rnd), "key": k, "value": v, "type": "USER"})
    cat_by = {(c["key"], c["value"]): c for c in cats}

    images = []
    for n, t, sz in (("Windows-Server-2022.iso", "ISO_IMAGE", 5.2), ("ubuntu-24.04-cloudimg", "DISK_IMAGE", 3.5),
                     ("rhel-9.4-x86_64.iso", "ISO_IMAGE", 10.5), ("virtio-win-1.9.43.iso", "ISO_IMAGE", 0.7),
                     ("rocky-9-golden", "DISK_IMAGE", 10.0), ("nkp-node-image-v2.15", "DISK_IMAGE", 20.0)):
        images.append({"uuid": _u(rnd), "name": n, "type": t, "size": int(sz * GiB),
                       "created": now - dt.timedelta(days=rnd.randint(10, 400)),
                       "clusters": [c["uuid"] for c in clusters]})

    policies = [{"uuid": _u(rnd), "name": "Gold-1h-Replicate", "cats": [cat_by[("Environment", "Production")]["uuid"]],
                 "rpo": 3600}, {"uuid": _u(rnd), "name": "Silver-Daily", "cats": [cat_by[("AppTier", "DB")]["uuid"]], "rpo": 86400}]

    roles = [("web", "Web", "Ubuntu 22.04", 2, 4, 1), ("app", "App", "Rocky Linux 9", 4, 8, 2),
             ("sql", "DB", "Windows Server 2022", 8, 32, 3), ("dc", "App", "Windows Server 2019", 2, 8, 1),
             ("k8s-worker", "App", "Ubuntu 22.04", 8, 32, 1), ("exch", "App", "Windows Server 2019", 8, 48, 3),
             ("vdi", "Web", "Windows 11", 2, 8, 1), ("jump", "Web", "Windows Server 2022", 2, 4, 1)]
    vms = []
    host_by_cluster: dict = {}
    for h in hosts:
        host_by_cluster.setdefault(h["cluster"], []).append(h)
    for i in range(num_vms):
        r = roles[i % len(roles)]
        c = clusters[0] if i % 5 < 3 else clusters[min(1 + (i % 2), len(clusters) - 1)]
        cl_hosts = [h for h in host_by_cluster[c["uuid"]] if h["maint"] == "NORMAL"]
        h = cl_hosts[i % len(cl_hosts)]
        env = "Production" if c is clusters[0] else ("Dev" if c["name"].endswith("LAB") else "Testing")
        on = rnd.random() < 0.86
        cl_ctrs = [x for x in ctrs if x["cluster"] == c["uuid"] and x["name"] != "SelfServiceContainer"]
        cl_subs = [s for s in subnets if s["cluster"] == c["uuid"]]
        ngt_inst = "Windows" in r[2] and rnd.random() < 0.8 or rnd.random() < 0.5
        disks = []
        for di in range(r[5] + (1 if rnd.random() < 0.3 else 0)):
            disks.append({"uuid": _u(rnd), "bus": "SCSI", "index": di, "size": (60 if di == 0 else rnd.choice([100, 200, 500, 1024])) * GiB,
                          "ctr": cl_ctrs[0 if di == 0 else 1]["uuid"],
                          "img": images[1]["uuid"] if di == 0 and "Ubuntu" in r[2] else ""})
        nics = []
        for ni in range(1 if rnd.random() < 0.8 else 2):
            sub = cl_subs[1 if r[1] == "Web" else 2 if r[1] == "DB" else 3] if ni == 0 else cl_subs[0]
            base = sub["cidr"].rsplit(".", 1)[0]
            nics.append({"uuid": _u(rnd), "mac": "50:6b:8d:%02x:%02x:%02x" % (i // 256, i % 256, ni),
                         "sub": sub["uuid"], "connected": not (i % 47 == 5),
                         "ip": f"{base}.{20 + (i % 200)}" if on else ""})
        vm = {
            "uuid": _u(rnd), "name": f"{r[0]}-{i // len(roles) + 1:02d}" if i != 17 else "web-01",
            "desc": f"{r[1]} tier server" if i % 3 else "", "on": on, "cluster": c["uuid"], "host": h["uuid"],
            "sockets": max(1, r[3] // 2) if r[3] > 2 else r[3], "cps": 2 if r[3] > 2 else 1, "mem": r[4] * GiB,
            "os": r[2], "boot": "LEGACY" if i % 6 == 0 else ("SECURE_BOOT" if "Windows 11" in r[2] else "UEFI"),
            "vtpm": "Windows 11" in r[2], "pin": i == 33, "overcommit": i % 40 == 7,
            "created": now - dt.timedelta(days=rnd.randint(1, 900)),
            "ngt": {"installed": ngt_inst, "version": "4.1" if i % 4 == 0 else "4.2", "avail": "4.2",
                    "reachable": ngt_inst and (i % 13 != 0)},
            "cd": images[0]["uuid"] if "Windows" in r[2] and i % 7 == 0 else (images[3]["uuid"] if i % 29 == 3 else ""),
            "disks": disks, "nics": nics,
            "cats": [cat_by[("Environment", env)]["uuid"], cat_by[("AppTier", r[1])]["uuid"]],
            "project": "default" if i % 3 else "infra-project", "owner": "admin" if i % 2 else "nir",
            "policy": policies[0]["uuid"] if env == "Production" and i % 4 else "",
            "gpu": [{"mode": "VIRTUAL", "vendor": "NVIDIA", "name": "NVIDIA L4-4Q", "deviceId": 10}] if r[0] == "vdi" and (i // 8) % 2 == 0 else [],
            "cpu_ppm": rnd.randint(20000, 600000) if on else 0, "mem_ppm": rnd.randint(200000, 900000) if on else 0,
            "iops": rnd.randint(5, 3000) if on else 0,
        }
        vm["used"] = int(sum(d["size"] for d in disks) * rnd.uniform(0.15, 0.8))
        vms.append(vm)

    vgs = []
    sqls = [v for v in vms if v["name"].startswith("sql")][:2]
    for i, att in enumerate([sqls, [], [vms[5]]]):
        vgs.append({"uuid": _u(rnd), "name": ["sql-cluster-shared", "old-oracle-vg", "nkp-pv-vg"][i],
                    "cluster": clusters[0]["uuid"], "disks": [200 * GiB, 200 * GiB] if i != 2 else [50 * GiB],
                    "att": [v["uuid"] for v in att], "shared": i == 0})

    rps = []
    for v in vms:
        if v["policy"] and rnd.random() < 0.6:
            for k in range(rnd.randint(1, 3)):
                age = rnd.choice([0, 1, 2, 3, 6, 20, 45, 120])
                # policy-created recovery points have no name on real systems; only manual ones do
                rps.append({"uuid": _u(rnd), "name": f"{v['name']}-manual" if k == 2 else "", "vm": v["uuid"],
                            "created": now - dt.timedelta(days=age, hours=rnd.randint(0, 23)),
                            "expires": now + dt.timedelta(days=7), "type": rnd.choice(["CRASH_CONSISTENT", "APPLICATION_CONSISTENT"])})
    pds, pd_snaps = [], []
    if len(clusters) > 1:
        legacy = [v for v in vms if v["cluster"] == clusters[1]["uuid"] and not v["policy"]][:10]
        for pi, members in enumerate((legacy[:6], legacy[6:10])):
            if not members:
                continue
            pd = {"name": ["pd-legacy-apps", "pd-sql-dr"][pi], "cluster": clusters[1]["uuid"], "vms": members,
                  "remote": ["NTNX-PROD-TLV"], "exclusive": 0}
            for k in range(4):
                age = [0, 1, 9, 40][k]
                excl = int(rnd.uniform(0.5, 60) * GiB)
                pd["exclusive"] += excl
                pd_snaps.append({"id": 9000 + pi * 10 + k, "uuid": _u(rnd), "pd": pd["name"], "cluster": pd["cluster"],
                                 "vms": members, "created": now - dt.timedelta(days=age, hours=2),
                                 "expires": now + dt.timedelta(days=30 - age), "exclusive": excl,
                                 "size": excl + int(rnd.uniform(5, 50) * GiB), "app": pi == 1})
            pds.append(pd)
    w.update(clusters=clusters, hosts=hosts, ctrs=ctrs, subnets=subnets, vswitches=vswitches, hnics=hnics,
             cats=cats, images=images, policies=policies, vms=vms, vgs=vgs, rps=rps, pds=pds, pd_snaps=pd_snaps)
    w["cvms"] = _cvms(w)
    return w


def _cvms(w: dict) -> list[dict]:
    """One controller VM per host; deterministic (no draws from the world's RNG, so other data is unchanged).
    Cluster 1 has one CVM sized differently, cluster 0's second CVM is busy, and the CVM of the host
    in maintenance is powered off - so every CVM health check has something to find."""
    out = []
    for ci, c in enumerate(w["clusters"]):
        hs = [h for h in w["hosts"] if h["cluster"] == c["uuid"]]
        for hi, h in enumerate(hs):
            vcpus, mem = (16, 48 * GiB) if ci != 2 else (12, 32 * GiB)
            if ci == 1 and hi == 0:
                vcpus, mem = 12, 40 * GiB
            seed = int(h["uuid"].replace("-", "")[:8], 16)
            out.append({"uuid": "%08x-cafe-4c0d-8000-%012x" % (seed, seed * 7919 % 2**48),
                        "name": f"NTNX-{h['block_serial']}-{'ABCD'[hi % 4]}-CVM", "host": h["uuid"],
                        "host_name": h["name"], "cluster": c["uuid"], "cluster_name": c["name"],
                        "ip": h["cvm_ip"], "vcpus": vcpus, "mem": mem,
                        "power": "OFF" if h["maint"] != "NORMAL" else "ON",
                        "cpu_ppm": 930000 if (ci == 0 and hi == 1) else 180000 + seed % 420000,
                        "mem_ppm": 600000 + seed % 300000})
    return out


# ============================================================ v4 renderers
def v4_cluster(c):
    return {"extId": c["uuid"], "name": c["name"],
            "config": {"buildInfo": {"version": c["version"], "fullVersion": c["full_version"]},
                       "hypervisorTypes": ["AHV"], "clusterFunction": ["AOS"], "redundancyFactor": c["rf"],
                       "faultToleranceState": {"currentMaxFaultTolerance": c["ft_current"],
                                               "desiredMaxFaultTolerance": c["ft_desired"],
                                               "domainAwarenessLevel": "NODE"},
                       "timezone": c["tz"], "isLts": True, "clusterArch": "X86_64", "operationMode": "NORMAL"},
            "network": {"externalAddress": {"ipv4": {"value": c["ext_ip"]}},
                        "nameServerIpList": [{"ipv4": {"value": d}} for d in c["dns"]],
                        "ntpServerIpList": [({"ipv4": {"value": n}} if n[0].isdigit() else {"fqdn": {"value": n}}) for n in c["ntp"]]},
            "nodes": {"numberOfNodes": c["nodes"]}, "vmCount": None}


def v4_host(h):
    return {"extId": h["uuid"], "hostName": h["name"], "hostType": "HYPER_CONVERGED",
            "cluster": {"uuid": h["cluster"], "name": h["cluster_name"]},
            "hypervisor": {"externalAddress": {"ipv4": {"value": h["hv_ip"]}}, "fullName": h["ahv"], "type": "AHV",
                           "state": "ACROPOLIS_NORMAL", "numberOfVms": None},
            "controllerVm": {"externalAddress": {"ipv4": {"value": h["cvm_ip"]}}},
            "ipmi": {"ip": {"ipv4": {"value": h["ipmi_ip"]}}}, "blockModel": h["model"], "blockSerial": h["block_serial"],
            "cpuModel": h["cpu_model"], "numberOfCpuSockets": h["sockets"], "numberOfCpuCores": h["cores"],
            "numberOfCpuThreads": h["threads"], "cpuFrequencyHz": h["hz"], "cpuCapacityHz": h["hz"] * h["cores"],
            "memorySizeBytes": h["mem"], "maintenanceState": h["maint"], "nodeStatus": "NORMAL",
            "isDegraded": False, "isSecureBooted": True, "bootTimeUsecs": _usecs(h["boot"])}


def v4_vm(v, w):
    sub = {s["uuid"]: s for s in w["subnets"]}
    boot = ({"$objectType": "vmm.v4.ahv.config.LegacyBoot"} if v["boot"] == "LEGACY" else
            {"$objectType": "vmm.v4.ahv.config.UefiBoot", "isSecureBootEnabled": v["boot"] == "SECURE_BOOT"})
    disks = [{"extId": d["uuid"], "diskAddress": {"busType": d["bus"], "index": d["index"]},
              "backingInfo": {"$objectType": "vmm.v4.ahv.config.VmDisk", "diskSizeBytes": d["size"],
                              "storageContainer": {"extId": d["ctr"]},
                              **({"dataSource": {"reference": {"$objectType": "vmm.v4.ahv.config.ImageReference",
                                                               "imageExtId": d["img"]}}} if d["img"] else {})}}
             for d in v["disks"]]
    for vg in w["vgs"]:
        if v["uuid"] in vg["att"]:
            disks.append({"extId": vg["uuid"], "diskAddress": {"busType": "SCSI", "index": len(disks)},
                          "backingInfo": {"$objectType": "vmm.v4.ahv.config.ADSFVolumeGroupReference",
                                          "volumeGroupExtId": vg["uuid"]}})
    cd = {"extId": "cd-" + v["uuid"][:8], "diskAddress": {"busType": "IDE", "index": 0}}
    if v["cd"]:
        img = next(i for i in w["images"] if i["uuid"] == v["cd"])
        cd["backingInfo"] = {"diskSizeBytes": img["size"], "dataSource": {"reference": {
            "$objectType": "vmm.v4.ahv.config.ImageReference", "imageExtId": v["cd"]}}}
    nics = [{"extId": n["uuid"],
             "backingInfo": {"model": "VIRTIO", "macAddress": n["mac"], "isConnected": n["connected"]},
             "networkInfo": {"nicType": "NORMAL_NIC", "subnet": {"extId": n["sub"]}, "vlanMode": "ACCESS",
                             **({"ipv4Config": {"ipAddress": {"value": n["ip"]}}} if n["ip"] and sub[n["sub"]]["ipam"] else {}),
                             **({"ipv4Info": {"learnedIpAddresses": [{"value": n["ip"]}]}} if n["ip"] and not sub[n["sub"]]["ipam"] else {})}}
            for n in v["nics"]]
    return {
        "extId": v["uuid"], "name": v["name"], "description": v["desc"], "createTime": _iso(v["created"]),
        "updateTime": _iso(w["now"]), "powerState": "ON" if v["on"] else "OFF",
        "numSockets": v["sockets"], "numCoresPerSocket": v["cps"], "numThreadsPerCore": 1,
        "memorySizeBytes": v["mem"], "machineType": "Q35" if v["boot"] == "SECURE_BOOT" else "PC",
        "isVcpuHardPinningEnabled": v["pin"], "isCpuPassthroughEnabled": False,
        "isMemoryOvercommitEnabled": v["overcommit"], "isAgentVm": False, "biosUuid": v["uuid"],
        "cluster": {"extId": v["cluster"]}, "host": {"extId": v["host"]} if v["on"] else None,
        "bootConfig": boot, "vtpmConfig": {"isVtpmEnabled": v["vtpm"]},
        "categories": [{"extId": c} for c in v["cats"]],
        "ownershipInfo": {"owner": {"extId": "00000000-0000-0000-0000-000000000000"}},
        "guestTools": ({"version": v["ngt"]["version"], "isInstalled": True, "isEnabled": True,
                        "availableVersion": v["ngt"]["avail"], "guestOsVersion": v["os"],
                        "isReachable": v["ngt"]["reachable"], "isIsoInserted": False, "isVssSnapshotCapable": "Windows" in v["os"],
                        "capabilities": ["SELF_SERVICE_RESTORE", "VSS_SNAPSHOT"] if "Windows" in v["os"] else []}
                       if v["ngt"]["installed"] else {"isInstalled": False, "isEnabled": False, "availableVersion": "4.2"}),
        "disks": disks, "cdRoms": [cd], "nics": nics, "gpus": v["gpu"],
        "protectionType": "RULE_PROTECTED" if v["policy"] else "UNPROTECTED",
        "protectionPolicyState": {"policy": {"extId": v["policy"]}} if v["policy"] else None,
    }


def v4_routes(w) -> dict:
    pc = {"extId": w["pc"]["uuid"], "name": w["pc"]["name"],
          "config": {"buildInfo": {"version": w["pc"]["version"]}, "clusterFunction": ["PRISM_CENTRAL"]}}
    r = {
        "/api/clustermgmt/v4.0/config/clusters": [pc] + [v4_cluster(c) for c in w["clusters"]],
        "/api/clustermgmt/v4.0/config/hosts": [v4_host(h) for h in w["hosts"]],
        "/api/clustermgmt/v4.0/config/storage-containers": [
            {"containerExtId": s["uuid"], "name": s["name"], "clusterExtId": s["cluster"], "clusterName": s["cluster_name"],
             "replicationFactor": s["rf"], "isCompressionEnabled": s["comp"], "compressionDelaySecs": 0,
             "cacheDeduplication": "OFF", "onDiskDedup": s["dedup"], "erasureCode": s["ec"], "isEncrypted": False,
             "maxCapacityBytes": s["cap"]} for s in w["ctrs"]],
        "/api/networking/v4.0/config/subnets": [
            {"extId": s["uuid"], "name": s["name"], "networkId": s["vlan"],
             "subnetType": s["type"], "isAdvancedNetworking": s["advanced"],
             **({"vpcReference": s["vpc"]} if s.get("vpc") else {}),
             "clusterReference": s["cluster"], "clusterName": s["cluster_name"], "virtualSwitchReference": s["vs"],
             "ipConfig": [{"ipv4": {"ipSubnet": {"ip": {"value": s["cidr"]}, "prefixLength": 24},
                                    "defaultGatewayIp": {"value": s["gw"]},
                                    "poolList": [{"startIp": {"value": s["cidr"][:-1] + "20"},
                                                  "endIp": {"value": s["cidr"][:-1] + "250"}}]}}] if s["ipam"] else [],
             "isExternal": False, "isNatEnabled": False} for s in w["subnets"]],
        "/api/networking/v4.0/config/virtual-switches": [
            {"extId": v["uuid"], "name": v["name"], "isDefault": True, "mtu": v["mtu"], "bondMode": v["bond"],
             "clusters": [{"extId": v["cluster"], "hosts": [{"extId": h["host"], "hostNics": h["nics"]} for h in v["hosts"]]}]}
            for v in w["vswitches"]],
        "/api/prism/v4.0/config/categories": [
            {"extId": c["uuid"], "key": c["key"], "value": c["value"], "type": c["type"]} for c in w["cats"]],
        "/api/vmm/v4.0/content/images": [
            {"extId": i["uuid"], "name": i["name"], "type": i["type"], "sizeBytes": i["size"],
             "createTime": _iso(i["created"]), "lastUpdateTime": _iso(i["created"]),
             "clusterLocationExtIds": i["clusters"]} for i in w["images"]],
        "/api/datapolicies/v4.0/config/protection-policies": [
            {"extId": p["uuid"], "name": p["name"], "categoryIds": p["cats"],
             "replicationConfigurations": [{"schedule": {"recoveryPointObjectiveTimeSeconds": p["rpo"]}}],
             "replicationLocations": [{"label": "pc-lab01"}, {"label": "pc-dr"}]} for p in w["policies"]],
        "/api/vmm/v4.0/ahv/config/vms": [v4_vm(v, w) for v in w["vms"]],
        "/api/volumes/v4.0/config/volume-groups": [
            {"extId": g["uuid"], "name": g["name"], "clusterReference": g["cluster"],
             "sharingStatus": "SHARED" if g["shared"] else "NOT_SHARED", "targetName": "iqn.2010-06.com.nutanix:" + g["name"],
             "usageType": "USER"} for g in w["vgs"]],
        "/api/dataprotection/v4.0/config/recovery-points": [
            {"extId": r["uuid"], "name": r["name"], "creationTime": _iso(r["created"]), "expirationTime": _iso(r["expires"]),
             "status": "COMPLETE", "recoveryPointType": r["type"]}   # no vmRecoveryPoints in list (seen on real PCs)
            for r in w["rps"]],
    }
    r["/api/networking/v4.0/config/vpcs"] = [{"extId": s["vpc"], "name": "tenant-a"} for s in w["subnets"] if s.get("vpc")]
    for rp in w["rps"]:
        r[f"/api/dataprotection/v4.0/config/recovery-points/{rp['uuid']}"] = {
            "extId": rp["uuid"], "name": rp["name"], "vmRecoveryPoints": [{"vmExtId": rp["vm"]}]}
    for g in w["vgs"]:
        r[f"/api/volumes/v4.0/config/volume-groups/{g['uuid']}/disks"] = [{"diskSizeBytes": s} for s in g["disks"]]
        r[f"/api/volumes/v4.0/config/volume-groups/{g['uuid']}/vm-attachments"] = [{"extId": a} for a in g["att"]]
    for h in w["hosts"]:
        r[f"/api/clustermgmt/v4.0/config/clusters/{h['cluster']}/hosts/{h['uuid']}/host-nics"] = [
            {"extId": n["uuid"], "name": n["name"], "macAddress": n["mac"], "linkSpeedInKbps": n["speed"],
             "interfaceStatus": "UP" if n["up"] else "DOWN", "driverVersion": n["driver"], "firmwareVersion": n["fw"],
             "switchDeviceId": n["switch"], "switchPortId": n["port"]}
            for n in w["hnics"] if n["host"] == h["uuid"]]
    return r


# ============================================================ v3 renderers
def v3_entities(kind: str, w) -> list[dict]:
    cl = {c["uuid"]: c for c in w["clusters"]}
    hs = {h["uuid"]: h for h in w["hosts"]}
    if kind == "cluster":
        out = [{"metadata": {"uuid": w["pc"]["uuid"]}, "status": {"name": w["pc"]["name"], "resources": {
            "config": {"service_list": ["PRISM_CENTRAL"], "build": {"version": w["pc"]["version"]}}}}}]
        for c in w["clusters"]:
            out.append({"metadata": {"uuid": c["uuid"]}, "status": {"name": c["name"], "resources": {
                "config": {"service_list": ["AOS"], "build": {"version": c["version"], "full_version": c["full_version"],
                                                              "is_long_term_support": True},
                           "redundancy_factor": c["rf"], "timezone": c["tz"], "domain_awareness_level": "NODE"},
                "network": {"external_ip": c["ext_ip"], "name_server_ip_list": c["dns"], "ntp_server_ip_list": c["ntp"]},
                "nodes": {"hypervisor_server_list": [{"ip": h["hv_ip"], "type": "AHV", "version": h["ahv"]}
                                                     for h in w["hosts"] if h["cluster"] == c["uuid"]]}}}})
        return out
    if kind == "host":
        return [{"metadata": {"uuid": h["uuid"]}, "status": {"name": h["name"],
                 "cluster_reference": {"kind": "cluster", "uuid": h["cluster"], "name": h["cluster_name"]},
                 "resources": {"serial_number": h["serial"], "block": {"block_serial_number": h["block_serial"], "block_model": h["model"]},
                               "cpu_model": h["cpu_model"], "num_cpu_sockets": h["sockets"], "num_cpu_cores": h["cores"],
                               "cpu_capacity_hz": h["hz"] * h["cores"], "memory_capacity_mib": h["mem"] // 2**20,
                               "hypervisor": {"ip": h["hv_ip"], "hypervisor_full_name": h["ahv"]},
                               "controller_vm": {"ip": h["cvm_ip"]}, "ipmi": {"ip": h["ipmi_ip"]},
                               "host_type": "HYPER_CONVERGED", "maintenance_state": h["maint"]}}} for h in w["hosts"]]
    if kind == "subnet":
        return [{"metadata": {"uuid": s["uuid"]}, "spec": {"name": s["name"], "cluster_reference": {"uuid": s["cluster"], "name": s["cluster_name"]},
                 "resources": {"subnet_type": s["type"], "vlan_id": s["vlan"], "virtual_switch_name": "vs0",
                               **({"vpc_reference": {"uuid": s["vpc"]}} if s.get("vpc") else {}),
                               "ip_config": {"subnet_ip": s["cidr"], "prefix_length": 24, "default_gateway_ip": s["gw"]} if s["ipam"] else {}}}}
                for s in w["subnets"]]
    if kind == "image":
        return [{"metadata": {"uuid": i["uuid"], "creation_time": _iso(i["created"])},
                 "status": {"name": i["name"], "resources": {"image_type": i["type"], "size_bytes": i["size"]}}} for i in w["images"]]
    if kind == "protection_rule":
        catmap = {c["uuid"]: c for c in w["cats"]}
        return [{"metadata": {"uuid": p["uuid"]}, "spec": {"name": p["name"], "resources": {
            "category_filter": {"params": {catmap[c]["key"]: [catmap[c]["value"]] for c in p["cats"]}},
            "availability_zone_connectivity_list": [{"snapshot_schedule_list": [{"recovery_point_objective_secs": p["rpo"]}]}]}}}
            for p in w["policies"]]
    if kind == "volume_group":
        return [{"metadata": {"uuid": g["uuid"]}, "status": {"name": g["name"], "cluster_reference": {"name": cl[g["cluster"]]["name"]},
                 "resources": {"disk_list": [{"disk_size_mib": s // 2**20} for s in g["disks"]],
                               "attachment_list": [{"vm_reference": {"uuid": a}} for a in g["att"]]}}} for g in w["vgs"]]
    if kind == "vm_recovery_point":
        return [{"metadata": {"uuid": r["uuid"]}, "status": {"name": r["name"], "state": "COMPLETE", "resources": {
            "parent_vm_reference": {"uuid": r["vm"], "name": next(v["name"] for v in w["vms"] if v["uuid"] == r["vm"])},
            "creation_time": _iso(r["created"]),
            "expiration_time": _iso(r["expires"]), "recovery_point_type": r["type"]}}} for r in w["rps"]]
    if kind == "vm":
        catmap = {c["uuid"]: c for c in w["cats"]}
        subs = {s["uuid"]: s for s in w["subnets"]}
        ctrs = {c["uuid"]: c for c in w["ctrs"]}
        out = []
        for v in w["vms"]:
            disks = [{"uuid": d["uuid"], "device_properties": {"device_type": "DISK", "disk_address": {"adapter_type": d["bus"], "device_index": d["index"]}},
                      "disk_size_bytes": d["size"], "storage_config": {"storage_container_reference": {"uuid": d["ctr"], "name": ctrs[d["ctr"]]["name"]}},
                      **({"data_source_reference": {"kind": "image", "uuid": d["img"]}} if d["img"] else {})} for d in v["disks"]]
            disks.append({"device_properties": {"device_type": "CDROM", "disk_address": {"adapter_type": "IDE", "device_index": 0}},
                          "disk_size_bytes": next((i["size"] for i in w["images"] if i["uuid"] == v["cd"]), 0),
                          **({"data_source_reference": {"kind": "image", "uuid": v["cd"]}} if v["cd"] else {})})
            cmap: dict = {}
            for c in v["cats"]:
                cmap.setdefault(catmap[c]["key"], []).append(catmap[c]["value"])
            out.append({
                "metadata": {"uuid": v["uuid"], "creation_time": _iso(v["created"]), "last_update_time": _iso(w["now"]),
                             "categories_mapping": cmap, "project_reference": {"name": v["project"]},
                             "owner_reference": {"name": v["owner"]}},
                "status": {"name": v["name"], "description": v["desc"],
                           "cluster_reference": {"uuid": v["cluster"], "name": cl[v["cluster"]]["name"]},
                           "resources": {
                               "power_state": "ON" if v["on"] else "OFF", "num_sockets": v["sockets"],
                               "num_vcpus_per_socket": v["cps"], "num_threads_per_core": 1,
                               "memory_size_mib": v["mem"] // 2**20, "machine_type": "PC",
                               "host_reference": {"uuid": v["host"], "name": hs[v["host"]]["name"]} if v["on"] else {},
                               "boot_config": {"boot_type": v["boot"]}, "is_vcpu_hard_pinned": v["pin"],
                               "memory_overcommit_enabled": v["overcommit"], "vtpm_config": {"vtpm_enabled": v["vtpm"]},
                               "disk_list": disks,
                               "nic_list": [{"uuid": n["uuid"], "mac_address": n["mac"], "is_connected": n["connected"],
                                             "nic_type": "NORMAL_NIC", "model": "VIRTIO",
                                             "subnet_reference": {"uuid": n["sub"], "name": subs[n["sub"]]["name"]},
                                             "ip_endpoint_list": [{"ip": n["ip"], "type": "ASSIGNED" if subs[n["sub"]]["ipam"] else "LEARNED"}] if n["ip"] else []}
                                            for n in v["nics"]],
                               "guest_tools": {"nutanix_guest_tools": {
                                   "state": "ENABLED", "version": v["ngt"]["version"], "available_version": v["ngt"]["avail"],
                                   "is_reachable": v["ngt"]["reachable"], "guest_os_version": v["os"],
                                   "iso_mount_state": "UNMOUNTED"} if v["ngt"]["installed"] else {"state": "DISABLED", "available_version": "4.2"}},
                               "gpu_list": [{"mode": g["mode"], "vendor": g["vendor"], "name": g["name"]} for g in v["gpu"]],
                           }},
            })
        return out
    return []


def groups_response(body: dict, w) -> dict:
    et = body.get("entity_type")
    attrs = [a["attribute"] for a in body.get("group_member_attributes") or []]
    rows: list[tuple[str, dict]] = []
    if et == "mh_vm" and "is_cvm==1" in str(body.get("filter_criteria") or ""):
        rows = [(x["uuid"], {"vm_name": x["name"], "num_vcpus": x["vcpus"], "memory_size_bytes": x["mem"],
                             "power_state": x["power"].lower(), "hypervisor_cpu_usage_ppm": x["cpu_ppm"],
                             "memory_usage_ppm": x["mem_ppm"], "node_uuid": x["host"], "host_name": x["host_name"],
                             "cluster": x["cluster"], "cluster_name": x["cluster_name"], "ip_addresses": x["ip"]})
                for x in w["cvms"]]
    elif et == "mh_vm":
        for v in w["vms"]:
            rows.append((v["uuid"], {"vm_name": v["name"], "hypervisor_cpu_usage_ppm": v["cpu_ppm"],
                                     "memory_usage_ppm": v["mem_ppm"], "controller_user_bytes": v["used"],
                                     "controller_num_iops": v["iops"], "controller_io_bandwidth_kBps": v["iops"] * 16,
                                     "controller_avg_io_latency_usecs": 900}))
    elif et == "host":
        rows = [(h["uuid"], {"host_name": h["name"], "hypervisor_cpu_usage_ppm": h["cpu_ppm"],
                             "hypervisor_memory_usage_ppm": h["mem_ppm"]}) for h in w["hosts"]]
    elif et == "storage_container":
        rows = [(s["uuid"], {"container_name": s["name"], "cluster": s["cluster"], "replication_factor": s["rf"],
                             "storage.user_capacity_bytes": s["cap"], "storage.user_usage_bytes": s["used"],
                             "storage.user_free_bytes": s["cap"] - s["used"]}) for s in w["ctrs"]]
    elif et == "cluster":
        for c in w["clusters"]:
            cs = [s for s in w["ctrs"] if s["cluster"] == c["uuid"]]
            rows.append((c["uuid"], {"cluster_name": c["name"], "storage.capacity_bytes": sum(s["cap"] for s in cs),
                                     "storage.usage_bytes": sum(s["used"] for s in cs),
                                     "hypervisor_cpu_usage_ppm": 300000, "hypervisor_memory_usage_ppm": 600000}))
    off = int(body.get("group_member_offset", 0))
    cnt = int(body.get("group_member_count", 500))
    page = rows[off: off + cnt]
    return {"filtered_entity_count": len(rows), "total_entity_count": len(rows), "group_results": [{
        "entity_results": [{"entity_id": eid, "data": [
            {"name": a, "values": [{"values": [str(d[a])], "time": 0}] if a in d else []} for a in attrs]}
            for eid, d in page]}]}


# ============================================================ v2 renderers
def v2_routes(w, ci: int = 0) -> dict:
    c = w["clusters"][ci]
    hosts = [h for h in w["hosts"] if h["cluster"] == c["uuid"]]
    vms = [v for v in w["vms"] if v["cluster"] == c["uuid"]]
    ctrs = [s for s in w["ctrs"] if s["cluster"] == c["uuid"]]
    subs = [s for s in w["subnets"] if s["cluster"] == c["uuid"]]
    img_disk = {i["uuid"]: "vd-" + i["uuid"] for i in w["images"]}
    r = {
        "cluster": {"uuid": c["uuid"], "name": c["name"], "version": c["version"], "full_version": c["full_version"],
                    "hypervisor_types": ["kKvm"], "num_nodes": c["nodes"], "timezone": c["tz"],
                    "cluster_external_ipaddress": c["ext_ip"], "name_servers": c["dns"], "ntp_servers": c["ntp"],
                    "cluster_redundancy_state": {"current_redundancy_factor": 2},
                    "usage_stats": {"storage.capacity_bytes": str(sum(s["cap"] for s in ctrs)),
                                    "storage.usage_bytes": str(sum(s["used"] for s in ctrs))},
                    "stats": {"hypervisor_cpu_usage_ppm": "300000", "hypervisor_memory_usage_ppm": "600000"}},
        "hosts": [{"uuid": h["uuid"], "name": h["name"], "serial": h["serial"], "block_serial": h["block_serial"],
                   "block_model_name": h["model"], "cpu_model": h["cpu_model"], "num_cpu_sockets": h["sockets"],
                   "num_cpu_cores": h["cores"], "num_cpu_threads": h["threads"], "cpu_frequency_in_hz": h["hz"],
                   "memory_capacity_in_bytes": h["mem"], "hypervisor_address": h["hv_ip"],
                   "service_vmexternal_ip": h["cvm_ip"], "ipmi_address": h["ipmi_ip"], "hypervisor_full_name": h["ahv"],
                   "host_maintenance_mode_reached": h["maint"] != "NORMAL", "state": "NORMAL",
                   "boot_time_in_usecs": _usecs(h["boot"]),
                   "stats": {"hypervisor_cpu_usage_ppm": str(h["cpu_ppm"]), "hypervisor_memory_usage_ppm": str(h["mem_ppm"])}}
                  for h in hosts],
        "storage_containers": [{"storage_container_uuid": s["uuid"], "name": s["name"], "replication_factor": s["rf"],
                                "compression_enabled": s["comp"], "on_disk_dedup": s["dedup"], "erasure_code": s["ec"],
                                "max_capacity": s["cap"], "usage_stats": {"storage.user_capacity_bytes": str(s["cap"]),
                                                                          "storage.user_usage_bytes": str(s["used"]),
                                                                          "storage.user_free_bytes": str(s["cap"] - s["used"])}}
                               for s in ctrs],
        "networks": [{"uuid": s["uuid"], "name": s["name"], "vlan_id": s["vlan"], "vswitch_name": "br0",
                      "ip_config": {"network_address": s["cidr"], "prefix_length": 24, "default_gateway": s["gw"]} if s["ipam"] else {}}
                     for s in subs],
        "images": [{"uuid": i["uuid"], "name": i["name"], "image_type": i["type"], "vm_disk_size": i["size"],
                    "vm_disk_id": img_disk[i["uuid"]], "created_time_in_usecs": _usecs(i["created"])} for i in w["images"]],
        "vms": [{"uuid": v["uuid"], "name": v["name"], "description": v["desc"], "power_state": "on" if v["on"] else "off",
                 "num_vcpus": v["sockets"], "num_cores_per_vcpu": v["cps"], "memory_mb": v["mem"] // 2**20,
                 "host_uuid": v["host"] if v["on"] else None, "machine_type": "pc",
                 "boot": {"uefi_boot": v["boot"] != "LEGACY", "secure_boot": v["boot"] == "SECURE_BOOT"},
                 "vm_disk_info": [{"disk_address": {"device_bus": "scsi", "device_index": d["index"], "vmdisk_uuid": d["uuid"]},
                                   "is_cdrom": False, "size": d["size"], "storage_container_uuid": d["ctr"],
                                   **({"source_disk_address": {"vmdisk_uuid": img_disk[d["img"]]}} if d["img"] else {})}
                                  for d in v["disks"]] + [{"disk_address": {"device_bus": "ide", "device_index": 0}, "is_cdrom": True,
                                                           "is_empty": not v["cd"], "size": 0 if not v["cd"] else 1,
                                                           **({"source_disk_address": {"vmdisk_uuid": img_disk[v["cd"]]}} if v["cd"] else {})}],
                 "vm_nics": [{"mac_address": n["mac"], "network_uuid": n["sub"], "ip_address": n["ip"] or None,
                              "is_connected": n["connected"], "model": "virtio", "nic_uuid": n["uuid"]} for n in v["nics"]]}
                for v in vms],
        "volume_groups": [{"uuid": g["uuid"], "name": g["name"], "is_shared": g["shared"],
                           "disk_list": [{"vmdisk_size_bytes": s} for s in g["disks"]],
                           "attachment_list": [{"vm_uuid": a} for a in g["att"]]} for g in w["vgs"]],
        "snapshots": [{"uuid": r["uuid"], "snapshot_name": r["name"], "vm_uuid": r["vm"], "created_time": _usecs(r["created"])}
                      for r in w["rps"] if any(v["uuid"] == r["vm"] for v in vms)],
        "protection_domains": [{"name": p["name"], "active": True, "metro_avail": None,
                                "vms": [{"vm_id": v["uuid"], "vm_name": v["name"]} for v in p["vms"]],
                                "remote_site_names": p["remote"], "cron_schedules": [{"type": "DAILY"}],
                                "usage_stats": {"dr.exclusive_snapshot_usage_bytes": str(p["exclusive"])}}
                               for p in w["pds"] if p["cluster"] == c["uuid"]],
        "protection_domains/dr_snapshots": [
            {"snapshot_id": s["id"], "snapshot_uuid": s["uuid"], "protection_domain_name": s["pd"], "state": "AVAILABLE",
             "snapshot_create_time_usecs": _usecs(s["created"]), "snapshot_expiry_time_usecs": _usecs(s["expires"]),
             "exclusive_usage_in_bytes": s["exclusive"], "size_in_bytes": s["size"], "located_remote_site_name": None,
             "vms": [{"vm_id": v["uuid"], "vm_name": v["name"], "app_consistent_snapshots": s["app"]} for v in s["vms"]]}
            for s in w["pd_snaps"] if s["cluster"] == c["uuid"]],
        "virtual_disks": [{"uuid": d["uuid"], "attached_vm_uuid": v["uuid"], "storage_container_uuid": d["ctr"],
                           "disk_capacity_in_bytes": d["size"]} for v in vms for d in v["disks"]],
        "v1vms": [{"uuid": v["uuid"], "stats": {"hypervisor_cpu_usage_ppm": str(v["cpu_ppm"]), "memory_usage_ppm": str(v["mem_ppm"]),
                                                "controller_user_bytes": str(v["used"]), "controller_num_iops": str(v["iops"])},
                   "nutanixGuestTools": ({"enabled": True, "installedVersion": v["ngt"]["version"], "availableVersion": "4.2",
                                          "communicationLinkActive": v["ngt"]["reachable"], "guestOsVersion": v["os"]}
                                         if v["ngt"]["installed"] else {}), "guestOperatingSystem": v["os"]} for v in vms] + [
            {"uuid": x["uuid"], "vmName": x["name"], "controllerVm": True, "powerState": x["power"].lower(),
             "numVCpus": x["vcpus"], "memoryCapacityInBytes": x["mem"], "hostUuid": x["host"],
             "hostName": x["host_name"], "ipAddresses": [x["ip"]],
             "stats": {"hypervisor_cpu_usage_ppm": str(x["cpu_ppm"]), "memory_usage_ppm": str(x["mem_ppm"])}}
            for x in w["cvms"] if x["cluster"] == c["uuid"]],
    }
    for h in hosts:
        r[f"hostnics/{h['uuid']}"] = [{"name": n["name"], "mac_address": n["mac"], "link_speed_in_kbps": n["speed"],
                                       "link_detected": n["up"]} for n in w["hnics"] if n["host"] == h["uuid"]]
    return r


# ================================================================== server
def make_handler(api: str, w: dict):
    v4 = v4_routes(w) if api == "v4" else {}
    v2 = v2_routes(w) if api == "v2" else {}
    # Prism Central forwards PrismGateway calls to a cluster when ?proxyClusterUuid=<cluster> is given
    pe_by_cluster = {c["uuid"]: v2_routes(w, i) for i, c in enumerate(w["clusters"])} if api in ("v4", "v3") else {}
    v3_kinds = {"cluster", "host", "subnet", "image", "protection_rule", "volume_group", "vm_recovery_point", "vm"}

    v2_default = v2

    class H(BaseHTTPRequestHandler):
        server_version = "MockPrism/1.0"

        def log_message(self, *a):  # quiet
            pass

        def _auth(self) -> bool:
            if self.headers.get("X-ntnx-api-key") == API_KEY:
                return True
            h = self.headers.get("Authorization", "")
            if h.startswith("Basic "):
                try:
                    u, _, p = base64.b64decode(h[6:]).decode().partition(":")
                    return u == USER and p == PASSWORD
                except Exception:  # noqa: BLE001
                    return False
            return False

        def _send(self, code: int, obj) -> None:
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            if not self._auth():
                return self._send(401, {"message": "Authentication required"})
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            path = u.path.rstrip("/")
            if path in v4 and isinstance(v4[path], dict):  # single-object GET
                return self._send(200, {"data": v4[path]})
            if path in v4:
                items = v4[path]
                page, limit = int(q.get("$page", 0)), int(q.get("$limit", 50))
                return self._send(200, {"data": items[page * limit:(page + 1) * limit],
                                        "metadata": {"totalAvailableResults": len(items)}})
            if path.startswith("/PrismGateway/services/rest/") and (api == "v2" or q.get("proxyClusterUuid") in pe_by_cluster):
                v2 = pe_by_cluster.get(q.get("proxyClusterUuid")) or v2_default
                tail = path.split("/rest/", 1)[1]
                if tail == "v2.0/cluster":
                    return self._send(200, v2["cluster"])
                if tail == "v1/vms":
                    return self._send(200, {"entities": v2["v1vms"]})
                if tail.startswith("v2.0/hosts/") and tail.endswith("/host_nics"):
                    return self._send(200, v2.get("hostnics/" + tail.split("/")[2], []))
                key = tail.replace("v2.0/", "")
                if key in v2:
                    items = v2[key]
                    page, count = int(q.get("page", 1)), int(q.get("count", 100))
                    return self._send(200, {"entities": items[(page - 1) * count: page * count],
                                            "metadata": {"grand_total_entities": len(items)}})
            return self._send(404, {"message": f"no route {path}"})

        def do_POST(self):  # noqa: N802
            if not self._auth():
                return self._send(401, {"message": "Authentication required"})
            n = int(self.headers.get("Content-Length", 0) or 0)
            body = json.loads(self.rfile.read(n) or b"{}")
            path = urlparse(self.path).path.rstrip("/")
            if api in ("v4", "v3") and path == "/api/nutanix/v3/groups":
                return self._send(200, groups_response(body, w))
            if api in ("v4", "v3") and path.startswith("/api/nutanix/v3/") and path.endswith("s/list"):
                kind = path[len("/api/nutanix/v3/"):-len("s/list")]
                if kind in v3_kinds:
                    items = v3_entities(kind, w)
                    off, length = int(body.get("offset", 0)), int(body.get("length", 20))
                    return self._send(200, {"entities": items[off: off + length],
                                            "metadata": {"total_matches": len(items), "kind": kind}})
            return self._send(404, {"message": f"no route {path}"})

    return H


def make_server(port: int = 9440, api: str = "v4", num_vms: int = 240, num_clusters: int = 3,
                tls: bool = True, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    w = build_world(num_vms, num_clusters)
    srv = ThreadingHTTPServer((host, port), make_handler(api, w))
    if tls:
        tmp = tempfile.mkdtemp(prefix="hcimock")
        cp, kp = self_signed_cert(tmp, "mock-prism.local")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cp, kp)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


def run_mock(port: int = 9440, api: str = "v4", num_vms: int = 240, num_clusters: int = 3) -> None:
    srv = make_server(port, api, num_vms, num_clusters)
    print(f"Mock Prism ({api}) on https://127.0.0.1:{srv.server_address[1]}  "
          f"user={USER} password={PASSWORD} api-key={API_KEY}   Ctrl+C to stop", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
