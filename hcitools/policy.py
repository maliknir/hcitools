# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Machine-wide policy: lets an administrator switch off every optional outbound feature.

HCITools only ever talks to the Prism server the user names. Everything that could send data
anywhere else is opt-in per run *and* can be forbidden for all users of a machine with a policy
file that ordinary users cannot edit:

    Windows : %ProgramData%\\HCITools\\policy.json
    Linux   : /etc/hcitools/policy.json
    macOS   : /Library/Application Support/HCITools/policy.json
    HCITOOLS_POLICY=<file> can add further restrictions for one run, but can never lift the machine policy.

    {
      "allow_email": false,          # 'hcitools sendmail'
      "allow_remote_gui": false,     # 'hcitools gui -AllowRemote' (serving the GUI to other machines)
      "allow_pe_direct": false,      # direct connections to cluster IPs reported by Prism Central
      "allow_insecure_tls": false,   # -NoVerifySSL / unticking certificate verification
      "allow_proxy": false           # -Proxy
    }

Anything missing from the file is allowed (so the flags still need an explicit opt-in per run).
A policy file that exists but cannot be parsed denies everything - fail closed. On Linux/macOS the
machine policy must be owned by root and not writable by group/others, or everything is denied.
On Windows, create the HCITools folder as an administrator so that ordinary users cannot change it
(see docs/SECURITY-REVIEW.md).
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

KEYS = ("allow_email", "allow_remote_gui", "allow_pe_direct", "allow_insecure_tls", "allow_proxy")
HUMAN = {
    "allow_email": "sending exports by e-mail",
    "allow_remote_gui": "serving the GUI to other machines",
    "allow_pe_direct": "direct connections to cluster IP addresses",
    "allow_insecure_tls": "disabling TLS certificate verification",
    "allow_proxy": "using an HTTP proxy",
}


class PolicyError(Exception):
    pass


_MACHINE_PATH_OVERRIDE: Path | None = None  # tests only - never set from the environment


def _program_data() -> Path:
    """%ProgramData% from the OS itself - the environment variable can be changed by any user."""
    try:
        import ctypes

        buf = ctypes.create_unicode_buffer(260)
        if ctypes.windll.shell32.SHGetFolderPathW(None, 0x23, None, 0, buf) == 0:  # CSIDL_COMMON_APPDATA
            return Path(buf.value)
    except Exception:  # noqa: BLE001
        pass
    return Path(r"C:\ProgramData")


def machine_policy_path() -> Path:
    if _MACHINE_PATH_OVERRIDE is not None:
        return _MACHINE_PATH_OVERRIDE
    if os.name == "nt":
        return _program_data() / "HCITools" / "policy.json"
    if sys.platform == "darwin":
        return Path("/Library/Application Support/HCITools/policy.json")
    return Path("/etc/hcitools/policy.json")


def policy_path() -> Path:  # kept for messages
    return machine_policy_path()


def _read(p: Path, machine: bool) -> dict | None:
    """None = no file. A file that is unreadable, malformed or (machine policy on Linux/macOS)
    writable by someone other than root denies everything - fail closed."""
    if not p.exists():
        return None
    deny = {k: False for k in KEYS}
    if machine and os.name != "nt":
        st = p.stat()
        if st.st_uid != 0 or st.st_mode & 0o022:
            return deny | {"_error": f"{p} must be owned by root and not group/world-writable - all optional "
                                     f"features denied"}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("not a JSON object")
    except (OSError, ValueError):
        return deny | {"_error": f"unreadable policy file {p} - all optional features denied"}
    return {k: bool(data.get(k, True)) for k in KEYS} | {"_path": str(p)}


def load() -> dict:
    """The machine policy always applies. HCITOOLS_POLICY can only add restrictions on top of it
    (useful for a single job or for testing) - it can never re-enable what the machine policy denies."""
    result = {k: True for k in KEYS}
    sources = []
    for p, machine in ((machine_policy_path(), True),
                       (Path(os.environ["HCITOOLS_POLICY"]) if os.environ.get("HCITOOLS_POLICY") else None, False)):
        if p is None:
            continue
        pol = _read(p, machine)
        if pol is None:
            continue
        for k in KEYS:
            result[k] = result[k] and pol[k]
        sources.append(pol.get("_error") or pol["_path"])
        if pol.get("_error"):
            result["_error"] = pol["_error"]
    if sources:
        result["_path"] = " + ".join(sources)
    return result


def require(key: str) -> None:
    pol = load()
    if not pol.get(key, False):
        where = pol.get("_error") or f"policy {pol.get('_path', machine_policy_path())}"
        raise PolicyError(f"{HUMAN[key].capitalize()} is disabled by the administrator ({where}).")


def describe() -> str:
    pol = load()
    if "_path" not in pol:
        return "no policy (optional features need an explicit flag per run)"
    state = ", ".join(f"{HUMAN[k]}: {'allowed' if pol[k] else 'DENIED'}" for k in KEYS)
    return pol.get("_error") or f"{pol['_path']}: {state}"
