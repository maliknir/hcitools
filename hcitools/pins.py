# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Certificate pinning: trust exactly one certificate instead of turning verification off.

Most Prism Central / Prism Element certificates are self-signed, which pushes people towards
-NoVerifySSL (no protection against interception). Pinning keeps the protection: the SHA-256
fingerprint of the server's certificate is compared *during the TLS handshake*, before any
credentials or API keys are sent, and anything else is refused.

Typical flow (trust on first use, confirmed by a person):
    hcitools trust -s pc.lab        # shows the certificate + fingerprint, asks to confirm, stores it
    hcitools -s pc.lab -u viewer    # later runs use the stored pin automatically
or pass a fingerprint obtained out of band:  -PinCert AB:CD:...
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import socket
import ssl
from pathlib import Path

from requests.adapters import HTTPAdapter

HEX64 = re.compile(r"^[0-9a-f]{64}$")


class PinError(Exception):
    pass


def normalize(fp: str) -> str:
    """'AB:CD:..' / 'ab cd ..' / 'sha256/abcd..' -> 64 lowercase hex chars."""
    s = re.sub(r"[^0-9a-fA-F]", "", (fp or "").split("sha256", 1)[-1]).lower()
    if not HEX64.match(s):
        raise PinError("a certificate pin must be a SHA-256 fingerprint (64 hex characters, colons optional)")
    return s


def pretty(fp: str) -> str:
    s = normalize(fp).upper()
    return ":".join(s[i:i + 2] for i in range(0, 64, 2))


def host_port(server: str) -> tuple[str, int]:
    s = server.strip()
    for p in ("https://", "http://"):
        if s.lower().startswith(p):
            s = s[len(p):]
    s = s.split("/")[0]
    if s.startswith("["):  # [ipv6]:port
        host, _, rest = s[1:].partition("]")
        return host, int(rest.lstrip(":") or 9440)
    if s.count(":") == 1:
        host, port = s.split(":")
        return host, int(port)
    return s, 9440


def key(server: str) -> str:
    h, p = host_port(server)
    return f"{h.lower()}:{p}"


# ------------------------------------------------------------ fetch / show
def fetch(server: str, timeout: int = 15) -> dict:
    """Read the certificate the server presents. Only a TLS handshake - nothing is sent."""
    host, port = host_port(server)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we want to *see* the certificate, verification happens via the pin
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw, \
                ctx.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    except OSError as exc:
        raise PinError(f"cannot read the certificate of {host}:{port}: {exc}") from exc
    info = {"server": f"{host}:{port}", "sha256": hashlib.sha256(der).hexdigest()}
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID

        cert = x509.load_der_x509_certificate(der)

        def cn(name):
            v = name.get_attributes_for_oid(NameOID.COMMON_NAME)
            return v[0].value if v else name.rfc4514_string()

        try:
            sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            alt = [str(x) for x in sans.get_values_for_type(x509.DNSName)] + \
                  [str(x) for x in sans.get_values_for_type(x509.IPAddress)]
        except x509.ExtensionNotFound:
            alt = []
        not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
        info.update(subject=cn(cert.subject), issuer=cn(cert.issuer), self_signed=cert.subject == cert.issuer,
                    not_after=not_after.strftime("%Y-%m-%d"), names=alt)
    except Exception:  # noqa: BLE001 - details are informational only
        pass
    return info


def describe(info: dict) -> str:
    lines = [f"Server:       {info['server']}",
             f"Subject:      {info.get('subject', '?')}",
             f"Issuer:       {info.get('issuer', '?')}{'  (self-signed)' if info.get('self_signed') else ''}",
             f"Valid until:  {info.get('not_after', '?')}"]
    if info.get("names"):
        lines.append(f"Names:        {', '.join(info['names'][:6])}")
    lines.append(f"SHA-256:      {pretty(info['sha256'])}")
    return "\n".join(lines)


# ------------------------------------------------------------------ store
def _path() -> Path:
    from .prefs import config_dir

    return config_dir() / "pins.json"


def _load() -> dict:
    try:
        return json.loads(_path().read_text())
    except (OSError, ValueError):
        return {}


def get(server: str) -> str | None:
    return _load().get(key(server), {}).get("sha256")


def store(server: str, fp: str, subject: str = "") -> None:
    data = _load()
    data[key(server)] = {"sha256": normalize(fp), "subject": subject,
                         "trusted_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M")}
    p = _path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2, sort_keys=True))


def remove(server: str) -> bool:
    data = _load()
    if data.pop(key(server), None) is None:
        return False
    _path().write_text(json.dumps(data, indent=2, sort_keys=True))
    return True


def all_pins() -> dict:
    return _load()


# ----------------------------------------------------------- enforcement
class PinnedAdapter(HTTPAdapter):
    """urllib3 compares the peer certificate with the pin inside the TLS handshake, i.e. before the
    HTTP request (and therefore any Authorization / API-key header) is written to the socket."""

    def __init__(self, fingerprint: str, **kw):
        self.fingerprint = normalize(fingerprint)
        super().__init__(**kw)

    def init_poolmanager(self, *args, **kwargs):
        kwargs["assert_fingerprint"] = self.fingerprint
        return super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, proxy, **kwargs):
        kwargs["assert_fingerprint"] = self.fingerprint
        return super().proxy_manager_for(proxy, **kwargs)
