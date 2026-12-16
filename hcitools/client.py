# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Thin REST client for Prism Central / Prism Element.

Handles authentication (basic or API key), TLS options, retries, and the three
paging styles used by the Nutanix APIs:
  * v4  - GET with $page / $limit, metadata.totalAvailableResults
  * v3  - POST <kind>/list with offset / length, metadata.total_matches
  * v2  - GET with page / count, metadata.grand_total_entities
plus the v3 "groups" API, which is the only stable way to get live usage stats.
"""

from __future__ import annotations

import logging
import time
import warnings
from typing import Any, Callable, Iterator

import requests

log = logging.getLogger("hcitools")


class ApiError(Exception):
    def __init__(self, message: str, status: int | None = None, url: str = "", cert_error: bool = False):
        super().__init__(message)
        self.status = status
        self.url = url
        self.cert_error = cert_error


class PrismClient:
    def __init__(
        self,
        server: str,
        username: str | None = None,
        password: str | None = None,
        api_key: str | None = None,
        verify_ssl: bool | str = True,
        timeout: int = 60,
        retries: int = 3,
        progress: Callable[[str], None] | None = None,
        proxy: str | None = None,
        pin: str | None = None,
    ):
        server = server.strip().rstrip("/")
        if server.startswith("http://") or server.startswith("https://"):
            base = server
        else:
            base = "https://" + server
        host_part = base.split("://", 1)[1]
        if ":" not in host_part.split("/")[0]:
            base = base + ":9440"
        self.base = base
        self.server = server
        self.timeout = timeout
        self.retries = retries
        self.progress = progress or (lambda msg: None)
        self.session = requests.Session()
        # Never pick up network settings implicitly: HTTP(S)_PROXY / ALL_PROXY variables, .netrc
        # credentials and CA-bundle variables are ignored. Traffic goes straight to the server the
        # user named, or through a proxy only when one is given explicitly (-Proxy).
        self.session.trust_env = False
        self.session.proxies = {"http": proxy, "https": proxy} if proxy else {}
        self.proxy = proxy
        self.session.headers.update({"Accept": "application/json", "Content-Type": "application/json"})
        if api_key:
            self.session.headers["X-ntnx-api-key"] = api_key
        elif username is not None:
            self.session.auth = (username, password or "")
        self.pin = None
        if pin:
            # Pinned: the CA chain is irrelevant (usually self-signed); the exact certificate is checked
            # by fingerprint inside the TLS handshake instead - see pins.PinnedAdapter.
            from .pins import PinnedAdapter, normalize

            self.pin = normalize(pin)
            self.session.mount("https://", PinnedAdapter(self.pin))
            verify_ssl = False
        self.session.verify = verify_ssl
        if self.pin:
            self.tls_mode = f"pinned certificate SHA-256 {self.pin[:16]}…"
        elif verify_ssl is False:
            self.tls_mode = "NOT verified (-NoVerifySSL)"
        else:
            self.tls_mode = "verified (CA bundle)" if isinstance(verify_ssl, str) else "verified (system CAs)"
        if verify_ssl is False:
            try:
                import urllib3

                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            except Exception:  # pragma: no cover
                warnings.filterwarnings("ignore")
        self.calls = 0
        self.samples: dict[str, Any] = {}  # first response per endpoint, for redacted diagnostics

    # ------------------------------------------------------------------ raw
    def request(self, method: str, path: str, *, params=None, json=None) -> Any:
        url = self.base + path
        last_exc: Exception | None = None
        for attempt in range(1, self.retries + 1):
            try:
                self.calls += 1
                # pass verify explicitly: requests lets REQUESTS_CA_BUNDLE override session.verify otherwise
                # allow_redirects=False: a redirect could otherwise carry the API-key header or the
                # Basic-auth credentials (on same-host redirects) somewhere the user never named.
                resp = self.session.request(method, url, params=params, json=json, timeout=self.timeout,
                                            verify=self.session.verify, allow_redirects=False)
            except requests.exceptions.SSLError as exc:
                if self.pin:
                    raise ApiError(
                        f"CERTIFICATE MISMATCH for {self.base}: the server presented a different certificate than "
                        f"the pinned one, so nothing was sent. If the certificate was replaced legitimately, "
                        f"re-check it and run 'hcitools trust -s {self.server}' again. Details: {exc}",
                        None, url, cert_error=True) from exc
                raise ApiError(
                    f"TLS certificate of {self.base} could not be verified (self-signed?). Check and trust it "
                    f"with 'hcitools trust -s {self.server}' (or -PinCert <SHA-256>), or pass its CA with "
                    f"-CACert <pem>. Details: {exc}", None, url, cert_error=True
                ) from exc
            except requests.exceptions.RequestException as exc:
                last_exc = exc
                log.debug("request error %s %s attempt %d: %s", method, url, attempt, exc)
                time.sleep(min(2 ** attempt, 10))
                continue
            if resp.status_code in (429, 502, 503, 504) and attempt < self.retries:
                wait = int(resp.headers.get("Retry-After", 2 ** attempt))
                log.debug("HTTP %s on %s, retrying in %ss", resp.status_code, url, wait)
                time.sleep(min(wait, 30))
                continue
            if 300 <= resp.status_code < 400:
                raise ApiError(f"Server answered with a redirect (HTTP {resp.status_code}) to "
                               f"{resp.headers.get('Location', '?')!r} - not followed, so credentials are never "
                               f"sent to a server you did not name. Point -s at the final address instead.",
                               resp.status_code, url)
            if resp.status_code == 401:
                raise ApiError("Authentication failed (HTTP 401) - check user/password or API key", 401, url)
            if resp.status_code == 403:
                raise ApiError("Access denied (HTTP 403) - the account needs at least the Prism Viewer role", 403, url)
            if resp.status_code >= 400:
                snippet = resp.text[:300].replace("\n", " ")
                raise ApiError(f"HTTP {resp.status_code} for {method} {path}: {snippet}", resp.status_code, url)
            if not resp.content:
                return {}
            try:
                data = resp.json()
            except ValueError as exc:
                raise ApiError(f"Non-JSON response from {path}", resp.status_code, url) from exc
            self._sample(method, path, params, json, data)
            return data
        raise ApiError(f"Cannot reach {url}: {last_exc}", None, url)

    def _sample(self, method, path, params, body, data) -> None:
        import re

        key = re.sub(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", "{id}", path)
        if isinstance(body, dict) and body.get("entity_type"):
            key += f" [{body['entity_type']}]"
        if isinstance(params, dict) and params.get("proxyClusterUuid"):
            key += " [via PC proxy]"
        key = f"{method} {key}"
        if key not in self.samples and len(self.samples) < 200:
            self.samples[key] = data

    def get(self, path: str, params=None) -> Any:
        return self.request("GET", path, params=params)

    def post(self, path: str, body=None) -> Any:
        return self.request("POST", path, json=body or {})

    # ---------------------------------------------------------------- paging
    def v4_list(self, path: str, limit: int = 100, params: dict | None = None, label: str = "") -> list[dict]:
        out: list[dict] = []
        page = 0
        while True:
            p = {"$page": page, "$limit": limit}
            if params:
                p.update(params)
            data = self.get(path, params=p)
            items = data.get("data") or []
            if isinstance(items, dict):
                items = [items]
            out.extend(items)
            total = (data.get("metadata") or {}).get("totalAvailableResults")
            if label:
                self.progress(f"{label}: {len(out)}" + (f"/{total}" if total else ""))
            if not items or len(items) < limit or (total is not None and len(out) >= total):
                break
            page += 1
            if page > 10000:  # safety net
                break
        return out

    def v3_list(self, kind: str, length: int = 250, label: str = "", extra: dict | None = None) -> list[dict]:
        out: list[dict] = []
        offset = 0
        while True:
            body = {"kind": kind, "length": length, "offset": offset}
            if extra:
                body.update(extra)
            data = self.post(f"/api/nutanix/v3/{kind}s/list", body)
            items = data.get("entities") or []
            out.extend(items)
            total = (data.get("metadata") or {}).get("total_matches")
            if label:
                self.progress(f"{label}: {len(out)}" + (f"/{total}" if total else ""))
            if not items or (total is not None and len(out) >= total) or len(items) < length:
                break
            offset += len(items)
        return out

    def v2_list(self, path: str, params: dict | None = None, count: int = 500, label: str = "") -> list[dict]:
        out: list[dict] = []
        page = 1
        while True:
            p = {"page": page, "count": count}
            if params:
                p.update(params)
            data = self.get("/PrismGateway/services/rest/v2.0" + path, params=p)
            items = data.get("entities") or []
            out.extend(items)
            meta = data.get("metadata") or {}
            total = meta.get("grand_total_entities") or meta.get("total_entities")
            if label:
                self.progress(f"{label}: {len(out)}" + (f"/{total}" if total else ""))
            if not items or (total is not None and len(out) >= total) or len(items) < count:
                break
            page += 1
        return out

    def groups(self, entity_type: str, attributes: list[str], page: int = 500,
               filter_criteria: str | None = None) -> dict[str, dict[str, Any]]:
        """Return {entity_id: {attribute: latest value}} from the v3 groups API."""
        result: dict[str, dict[str, Any]] = {}
        offset = 0
        while True:
            body = {
                "entity_type": entity_type,
                "group_member_attributes": [{"attribute": a} for a in attributes],
                "group_member_count": page,
                "group_member_offset": offset,
            }
            if filter_criteria:
                body["filter_criteria"] = filter_criteria
            data = self.post("/api/nutanix/v3/groups", body)
            got = 0
            for grp in data.get("group_results") or []:
                for ent in grp.get("entity_results") or []:
                    got += 1
                    row: dict[str, Any] = {}
                    for col in ent.get("data") or []:
                        vals = col.get("values") or []
                        if vals and vals[0].get("values"):
                            row[col.get("name")] = vals[0]["values"][0]
                    result[ent.get("entity_id")] = row
            total = data.get("filtered_entity_count") or data.get("total_entity_count") or 0
            offset += got
            if got == 0 or offset >= total:
                break
        return result

    def iter_progress(self, items: list, label: str) -> Iterator:
        n = len(items)
        for i, item in enumerate(items, 1):
            if i == 1 or i == n or i % 25 == 0:
                self.progress(f"{label}: {i}/{n}")
            yield item
