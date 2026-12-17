# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Collection entry point: picks the API (auto: v4 -> v3 -> v2) and returns a normalized inventory."""

from __future__ import annotations

import datetime as dt
import time

from .. import TOOL_NAME, __version__
from ..client import ApiError, PrismClient
from . import cvm, pe, stats, v2, v3, v4
from .linking import derive_policy_membership, link_disks_to_containers


def detect_api(client: PrismClient) -> str:
    errors = []
    for name, mod in (("v4", v4), ("v3", v3), ("v2", v2)):
        try:
            mod.probe(client)
            return name
        except ApiError as exc:
            if exc.status in (401, 403) or exc.status is None:
                raise  # auth / network problems: no point trying other APIs
            errors.append(f"{name}: {exc}")
    raise ApiError("No supported Nutanix API found on server. " + " | ".join(errors))


def collect(client: PrismClient, api: str = "auto", with_stats: bool = True, pe_data: bool = True,
            pe_direct: bool = False, with_cvms: bool = False) -> dict:
    t0 = time.time()
    client.progress(f"Connecting to {client.base}")
    if api == "auto":
        api = detect_api(client)
        client.progress(f"Using {api} API")
    if api == "v4":
        inv = v4.collect(client)
        if with_stats:
            stats.attach_stats(client, inv)
        stats.enrich_from_v3(client, inv)
    elif api == "v3":
        inv = v3.collect(client)
        if with_stats:
            stats.attach_stats(client, inv)
    elif api == "v2":
        inv = v2.collect(client)
    else:
        raise ValueError(f"unknown api {api!r}")
    if api in ("v4", "v3") and pe_data:
        # protection domains, PD snapshots (reclaimable space) and vDisk->container map live on each cluster
        pe.collect_from_pc(client, inv, allow_direct=pe_direct)

    unknown = [h["name"] for h in inv["hosts"] if not h.get("threads")]
    if unknown:
        inv["source"]["threads_note"] = (
            f"CPU thread count unknown for {len(unknown)} host(s): the v3 API doesn't report it and Prism Element "
            "data wasn't collected (-NoPE) or reachable. '# Threads', 'HT Active' and per-thread ratios are left empty for them.")
    if with_cvms:
        cvm.collect_cvms(client, inv, api, with_stats)

    link_disks_to_containers(inv)
    derive_policy_membership(inv)
    src = inv["source"]
    src.update({
        "server": client.server,
        "base_url": client.base,
        "user": (client.session.auth or ("api-key",))[0] if client.session.auth else "api-key",
        "collected_at": dt.datetime.now(dt.timezone.utc).replace(tzinfo=None, microsecond=0),
        "duration_s": round(time.time() - t0, 1),
        "api_calls": client.calls,
        "tls": client.tls_mode,
        "tool": f"{TOOL_NAME} {__version__}",
    })
    src.setdefault("pc_name", client.server)
    client.progress(f"Done: {len(inv['vms'])} VMs, {len(inv['hosts'])} hosts, "
                    f"{len(inv['clusters'])} clusters in {src['duration_s']}s ({len(inv['errors'])} warnings)")
    return inv
