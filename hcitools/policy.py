# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Machine-wide policy: lets an administrator switch off every optional outbound feature.

HCITools only ever talks to the Prism server the user names. Everything that could send data
anywhere else is opt-in per run *and* can be forbidden for all users of a machine with a policy
file that ordinary users cannot edit:

    Windows : %ProgramData%\\HCITools\\policy.json
    Linux   : /etc/hcitools/policy.json
    macOS   : /Library/Application Support/HCITools/policy.json
    (or the path in HCITOOLS_POLICY - useful for testing)

    {
      "allow_email": false,          # 'hcitools sendmail'
      "allow_remote_gui": false,     # 'hcitools gui -AllowRemote' (serving the GUI to other machines)
      "allow_pe_direct": false,      # direct connections to cluster IPs reported by Prism Central
      "allow_insecure_tls": false,   # -NoVerifySSL / unticking certificate verification
      "allow_proxy": false           # -Proxy
    }

Anything missing from the file is allowed (so the flags still need an explicit opt-in per run).
A policy file that exists but cannot be parsed denies everything - fail closed.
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


def policy_path() -> Path:
    if os.environ.get("HCITOOLS_POLICY"):
        return Path(os.environ["HCITOOLS_POLICY"])
    if os.name == "nt":
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "HCITools" / "policy.json"
    if sys.platform == "darwin":
        return Path("/Library/Application Support/HCITools/policy.json")
    return Path("/etc/hcitools/policy.json")


def load() -> dict:
    p = policy_path()
    if not p.exists():
        return {k: True for k in KEYS}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("not a JSON object")
    except (OSError, ValueError):
        return {k: False for k in KEYS} | {"_error": f"unreadable policy file {p} - all optional features denied"}
    return {k: bool(data.get(k, True)) for k in KEYS} | {"_path": str(p)}


def require(key: str) -> None:
    pol = load()
    if not pol.get(key, False):
        where = pol.get("_error") or f"policy file {pol.get('_path', policy_path())}"
        raise PolicyError(f"{HUMAN[key].capitalize()} is disabled by the administrator ({where}).")


def describe() -> str:
    pol = load()
    if "_path" not in pol and "_error" not in pol:
        return "no machine policy (optional features need an explicit flag per run)"
    state = ", ".join(f"{HUMAN[k]}: {'allowed' if pol[k] else 'DENIED'}" for k in KEYS)
    return pol.get("_error") or f"{pol['_path']}: {state}"
