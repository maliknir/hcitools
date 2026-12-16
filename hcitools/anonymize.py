# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Anonymized exports: share a sizing/health picture without the customer's identifiers.

What is replaced, consistently across every tab (the same VM is vm-0007 everywhere):
  * names of VMs, hosts, clusters, Prism Central, containers, subnets, VPCs, switches, images,
    volume groups, snapshots, protection policies, projects, users, categories and their values
  * IPv4 addresses (each /24 is mapped to its own 10.x.y.0/24 and the host part is kept, so
    "these are on the same subnet" still reads correctly), CIDRs and IP ranges
  * MAC addresses (vendor OUI kept), UUIDs, serial numbers, iSCSI IQNs, hostnames/FQDNs
  * the Prism server address and URL, and the default file name
Removed: annotations and descriptions (free text can contain anything).
Kept: sizes, counts, versions, models, states, dates, policies' RPOs - the data the export is for.

After the per-column pass, every string cell is scanned again for any original value that was
replaced anywhere (so a VM name inside a vHealth message is replaced too), then for IPv4, MAC,
UUID and FQDN patterns. The mapping is random per run and is never written anywhere unless the
user asks for it (-AnonymizeMap), so the export alone cannot be reversed.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import uuid as _uuid
from pathlib import Path
from typing import Any

from .tabs import Tab

# (tab or "*", column) -> kind. A kind is a pseudonym family; "list:" means comma/semicolon separated.
_COLUMNS: dict[tuple[str, str], str] = {}


def _cols(kind: str, *pairs: str) -> None:
    for p in pairs:
        tab, _, col = p.rpartition("|")
        _COLUMNS[(tab or "*", col)] = kind


_cols("vm", "VM", "vVolumeGroup|Attached to")
_cols("host", "Host")
_cols("cvm", "CVM")
_cols("cluster", "Cluster", "vCluster|Name")
_cols("list:cluster", "Cluster(s)", "Clusters")
_cols("pc", "Datacenter", "Prism name")
_cols("list:pc", "Remote sites / locations")
_cols("container", "Storage container", "vContainer|Name")
_cols("subnet", "Network #1", "Network #2", "Network #3", "Network #4", "vNetwork|Network", "vSubnet|Subnet")
_cols("vpc", "VPC")
_cols("switch", "Switch", "Virtual switch")
_cols("tor", "Physical switch")
_cols("image", "Source image", "ISO / Image", "vImage|Name")
_cols("vg", "Volume group", "vVolumeGroup|Name")
_cols("snapshot", "vSnapshot|Name")
_cols("policy", "Protection policy", "Protection domain / policy", "vProtection|Name")
_cols("project", "Project")
_cols("user", "Owner", "User")
_cols("serial", "Serial number", "Block serial")
_cols("iqn", "iSCSI target")
_cols("server", "VI SDK Server", "vSource|Name")
_cols("cat", "Category")
_cols("catvals", "Categories")
_cols("catval", "vCategory|Value")
_cols("drop", "Annotation", "Description")
_cols("list:dns", "DNS Servers", "NTP Server(s)", "DHCP server")

# kinds whose values are left alone when they are well-known, non-identifying defaults
_KEEP = {"project": {"default", "_internal"}, "switch": {"vs0"}, "user": set()}

_PREFIX = {"vm": ("vm", 4), "host": ("host", 3), "cvm": ("cvm", 3), "cluster": ("cluster", 2), "pc": ("prism", 2),
           "container": ("container", 2), "subnet": ("subnet", 3), "vpc": ("vpc", 2), "switch": ("vs", 2),
           "tor": ("tor", 2), "image": ("image", 3), "vg": ("vg", 3), "snapshot": ("snapshot", 4),
           "policy": ("policy", 2), "project": ("project", 2), "user": ("user", 2), "serial": ("serial", 3),
           "iqn": ("iqn.2000-01.com.example:target", 3), "server": ("prism-central", 0), "cat": ("category", 2),
           "dns": ("server", 2), "name": ("name", 3)}

# columns never rewritten by the pattern pass (versions such as 1.2.3.4 are not IP addresses)
_NO_PATTERNS = re.compile(r"version|firmware|driver|bios|bmc|model|time zone|arch|hypervisor$|os |guest os|"
                          r"collected|created|updated|date", re.I)

_IPV4 = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.]*\d)")
_MAC = re.compile(r"(?<![0-9A-Fa-f:])([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})(?![0-9A-Fa-f:])")
_UUID = re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b")
_FQDN = re.compile(r"\b(?=[A-Za-z0-9-]*[A-Za-z])[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})"
                   r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*\.(?:[A-Za-z]{2,24})\b")
# FQDN-looking strings that are not hostnames
_NOT_HOST = re.compile(r"^(?:pc\.\d|el\d|\d)|\.(?:py|json|xlsx|csv|html|iso|qcow2|img|vmdk|raw|ova)$", re.I)


class Anonymizer:
    def __init__(self) -> None:
        self._key = secrets.token_bytes(32)
        self.maps: dict[str, dict[str, str]] = {}
        self._ip_nets: dict[str, str] = {}
        self._macs: dict[str, str] = {}
        self._uuids: dict[str, str] = {}
        self._global: dict[str, str] = {}    # original (lowercase) -> pseudonym, whatever column it came from
        self._literal: dict[str, str] = {}   # same, minus very short values, for the free-text pass
        self._literal_re: re.Pattern | None = None

    # ------------------------------------------------------------ pseudonyms
    def name(self, kind: str, value: Any) -> Any:
        if value is None or not isinstance(value, str) or not value.strip():
            return value
        v = value.strip()
        if v.lower() in _KEEP.get(kind, set()):
            return value
        m = self.maps.setdefault(kind, {})
        if v not in m and v.lower() in self._global:  # e.g. a cluster listed as a remote site
            return self._global[v.lower()]
        if v not in m:
            prefix, width = _PREFIX.get(kind, ("value", 2) if kind.startswith("catval:") else (kind, 3))
            m[v] = prefix if width == 0 and not m else f"{prefix}-{len(m) + 1:0{max(width, 1)}d}"
            self._remember(v, m[v])
        return m[v]

    def _remember(self, original: str, pseudo: str) -> None:
        self._global.setdefault(original.lower(), pseudo)
        if len(original) >= 3 and original.lower() not in self._literal:
            self._literal[original.lower()] = pseudo
            self._literal_re = None

    def ip(self, addr: str) -> str:
        try:
            ip = ipaddress.IPv4Address(addr)
        except ValueError:
            return addr
        if ip.is_unspecified:
            return addr
        o = addr.split(".")
        net = ".".join(o[:3])
        if net not in self._ip_nets:
            n = len(self._ip_nets)
            self._ip_nets[net] = f"10.{(n // 250) % 250 + 1}.{n % 250 + 1}"
        return f"{self._ip_nets[net]}.{o[3]}"

    def mac(self, m: str) -> str:
        k = m.lower()
        if k not in self._macs:
            n = len(self._macs) + 1
            self._macs[k] = f"{k[:8]}:{(n >> 16) & 255:02x}:{(n >> 8) & 255:02x}:{n & 255:02x}"
        return self._macs[k]

    def uuid(self, u: str) -> str:
        k = u.lower()
        if k not in self._uuids:
            digest = hmac.new(self._key, k.encode(), hashlib.sha256).digest()[:16]
            self._uuids[k] = str(_uuid.UUID(bytes=digest, version=4))
        return self._uuids[k]

    # ------------------------------------------------------------ cells
    def _column_value(self, kind: str, v: Any) -> Any:
        if kind == "drop":
            return "" if v not in (None, "") else v
        if not isinstance(v, str) or not v:
            return v
        if kind.startswith("list:"):
            sub = kind[5:]
            parts = re.split(r"(\s*[,;]\s*)", v)
            return "".join(p if i % 2 else self._list_item(sub, p) for i, p in enumerate(parts))
        if kind == "catvals":  # "Key:Value; Key2:Value2"
            out = []
            for item in re.split(r"\s*;\s*", v):
                k, _, val = item.partition(":")
                out.append(f"{self.name('cat', k)}:{self._catval(k, val)}" if _ else self.name("cat", k))
            return "; ".join(out)
        if kind == "catval":
            return v  # handled per row (needs the category column)
        if kind == "server":
            return self.name("server", v)
        return self.name(kind, v)

    def _list_item(self, kind: str, item: str) -> str:
        if kind == "dns":
            return self._patterns(item) if _IPV4.fullmatch(item.strip()) else self.name("dns", item)
        return self.name(kind, item)

    def _catval(self, key: str, val: str) -> str:
        return self.name(f"catval:{key}", val) if val else val

    def _patterns(self, s: str, ids_only: bool = False) -> str:
        s = _UUID.sub(lambda m: self.uuid(m.group(0)), s)
        s = _MAC.sub(lambda m: self.mac(m.group(1)), s)
        if ids_only:
            return s
        s = _IPV4.sub(lambda m: self.ip(m.group(1)), s)
        return _FQDN.sub(lambda m: m.group(0) if _NOT_HOST.search(m.group(0)) else self.name("name", m.group(0)), s)

    def _literals(self, s: str) -> str:
        if not self._literal:
            return s
        if self._literal_re is None:
            alts = sorted(self._literal, key=len, reverse=True)
            self._literal_re = re.compile(
                r"(?<![A-Za-z0-9_-])(" + "|".join(re.escape(a) for a in alts) + r")(?![A-Za-z0-9_-])", re.I)
        return self._literal_re.sub(lambda m: self._literal[m.group(1).lower()], s)

    # ------------------------------------------------------------ tabs / source
    def seed(self, inv: dict) -> None:
        """Register identifiers the tabs might only mention in free text (e.g. the server's host name)."""
        src = inv.get("source", {})
        server = str(src.get("server") or "")
        if server:
            self.name("server", server)
            host = server.rsplit(":", 1)[0].strip("[]")
            if host and host != server:
                self._remember(host, self.maps["server"][server])
        if src.get("pc_name"):
            self.name("pc", src["pc_name"])
        for c in inv.get("clusters", []):
            self.name("cluster", c.get("name"))
        for h in inv.get("hosts", []):
            self.name("host", h.get("name"))
        for v in inv.get("vms", []):
            self.name("vm", v.get("name"))
        for c in inv.get("cvms") or []:
            self.name("cvm", c.get("name"))

    def tabs(self, tabs: dict[str, Tab]) -> dict[str, Tab]:
        out: dict[str, Tab] = {}
        for name, tab in tabs.items():
            kinds = [_COLUMNS.get((name, c)) or _COLUMNS.get(("*", c)) for c in tab.columns]
            cat_idx = tab.columns.index("Category") if "Category" in tab.columns else None
            rows = []
            for r in tab.rows:
                row = list(r)
                for i, k in enumerate(kinds):
                    if k and k.startswith("list:dns"):
                        continue  # mixed IPs and names: handled by the pattern pass below
                    if k == "catval" and cat_idx is not None:
                        row[i] = self._catval(r[cat_idx], row[i]) if isinstance(row[i], str) else row[i]
                    elif k:
                        row[i] = self._column_value(k, row[i])
                rows.append(row)
            out[name] = Tab(name, list(tab.columns), rows)
        # second pass: originals that leaked into other columns / free text, then patterns
        for name, tab in out.items():
            done = [bool(_COLUMNS.get((name, c)) or _COLUMNS.get(("*", c))) and "dns" not in
                    (_COLUMNS.get((name, c)) or _COLUMNS.get(("*", c)) or "") for c in tab.columns]
            ids_only = [bool(_NO_PATTERNS.search(c)) for c in tab.columns]
            for row in tab.rows:
                for i, v in enumerate(row):
                    if isinstance(v, str) and v and not done[i]:
                        row[i] = self._patterns(self._literals(v), ids_only[i])
        return out

    def source(self, src: dict) -> dict:
        s = dict(src)
        server = str(src.get("server") or "")
        s["server"] = self.name("server", server) if server else server
        s["base_url"] = f"https://{s['server']}"
        if src.get("pc_name"):
            s["pc_name"] = self.name("pc", src["pc_name"])
        for k in ("pc_uuid", "instance_uuid"):
            if src.get(k):
                s[k] = self.uuid(str(src[k]))
        if src.get("user"):
            s["user"] = self.name("user", src["user"])
        for k in ("pe_access", "disk_container_links"):
            if isinstance(src.get(k), str):
                s[k] = self._patterns(self._literals(src[k]))
        s["anonymized"] = "yes - names, addresses and IDs replaced; mapping not included"
        return s

    def errors(self, errs: list[dict] | None) -> list[dict]:
        out = []
        for e in errs or []:
            out.append({k: (self._patterns(self._literals(v)) if isinstance(v, str) else v) for k, v in e.items()})
        return out

    def mapping(self) -> dict:
        m = {k: {v: o for o, v in d.items()} for k, d in self.maps.items()}
        m["ipv4 /24"] = {f"{v}.0/24": f"{o}.0/24" for o, v in self._ip_nets.items()}
        m["mac"] = {v: o for o, v in self._macs.items()}
        m["uuid"] = {v: o for o, v in self._uuids.items()}
        return m

    def write_mapping(self, path: str | os.PathLike) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"warning": "This file REVERSES the anonymization. Keep it private; never share it "
                                  "together with the export.", "pseudonym_to_original": self.mapping()}, f, indent=1)
        return p


def anonymize(inv: dict, tabs: dict[str, Tab]) -> tuple[dict[str, Tab], dict, list[dict], Anonymizer]:
    """Return anonymized copies of (tabs, source, errors); the inputs are not modified."""
    a = Anonymizer()
    a.seed(inv)
    new_tabs = a.tabs(tabs)
    return new_tabs, a.source(copy.deepcopy(inv.get("source", {}))), a.errors(inv.get("errors")), a
