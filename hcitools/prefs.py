# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""User preferences (health-check thresholds and switches), like RVTools' Preferences dialog."""

from __future__ import annotations

import json
import os
from pathlib import Path

DEFAULTS: dict = {
    # vHealth thresholds
    "snapshot_age_days": 14,          # recovery points/snapshots older than this are flagged
    "container_free_pct": 20,         # storage container free space below this %
    "vcpu_per_core_max": 4.0,         # vCPU : physical core ratio per host / cluster
    "host_cpu_usage_pct": 85,         # live CPU usage above this %
    "host_mem_usage_pct": 90,         # live memory usage above this %
    "vm_cpu_usage_pct": 90,           # VM live CPU usage above this %
    "cvm_cpu_usage_pct": 85,          # controller VM live CPU usage above this % (only with -CVM)
    # vHealth switches
    "check_ngt": True,                # NGT missing / outdated / unreachable on powered-on VMs
    "check_cdrom": True,              # ISO left mounted
    "check_disconnected_nic": True,
    "check_unprotected": True,        # powered-on VMs without a protection policy or recovery point
    "check_n_plus_one": True,         # cluster memory cannot survive one host failure
    "check_legacy_bios": False,       # informational: VMs still on legacy BIOS
    "check_ntp_dns": True,
    "check_versions": True,           # mixed AOS / AHV versions
    "check_duplicate_names": True,
    "check_affinity": True,           # hard pinning / CPU passthrough block live migration
    # collection / display
    "include_powered_off_in_ratios": False,
}


def config_dir() -> Path:
    base = os.environ.get("HCITOOLS_HOME")
    if base:
        return Path(base)
    if os.name == "nt":
        return Path(os.environ.get("APPDATA", Path.home())) / "HCITools"
    return Path.home() / ".hcitools"


def prefs_path() -> Path:
    return config_dir() / "preferences.json"


def load(path: str | os.PathLike | None = None) -> dict:
    p = Path(path) if path else prefs_path()
    prefs = dict(DEFAULTS)
    if p.exists():
        try:
            prefs.update({k: v for k, v in json.loads(p.read_text()).items() if k in DEFAULTS})
        except (OSError, ValueError):
            pass
    return prefs


def save(prefs: dict, path: str | os.PathLike | None = None) -> Path:
    p = Path(path) if path else prefs_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    clean = {k: prefs.get(k, v) for k, v in DEFAULTS.items()}
    p.write_text(json.dumps(clean, indent=2))
    return p
