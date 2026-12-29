<!--
SPDX-FileCopyrightText: 2026 Nir (maliknir)
SPDX-License-Identifier: Apache-2.0
-->

# HCITools: security review and data-handling statement

**Version reviewed:** 2.3.2 · **Date:** 2026-12-10 · **Audience:** security teams evaluating HCITools for sensitive environments

> HCITools is an unofficial community tool, provided "as is" without warranty (Apache License 2.0). This document describes how it is designed and tested. It is **not** an independent penetration test or a certification.

## 1. Summary

* HCITools **only reads** from Prism (GET requests, plus read-only v3 `list`/`groups` queries). It never creates, changes or deletes anything.
* By default it opens network connections **only to the Prism server the user names** (`-s`, or the GUI's *Server* field). An automated test proves this at the socket level on every code change (section 4).
* Every feature that could send data anywhere else is **off by default**, needs an **explicit per-run choice**, and can be **disabled for all users of a machine** by an administrator (section 5).
* There is **no telemetry, update check, crash reporting or any other "phone home"** code. The executables contain no call to any address other than the ones described here.

## 2. What HCITools reads and writes

| | Details |
|---|---|
| **Reads** | Inventory and configuration from Prism Central (v4/v3 APIs) or Prism Element (v2): VMs, disks, NICs, hosts, clusters, storage containers, networks, images, volume groups, recovery points, protection policies/domains, and point-in-time usage stats. |
| **Writes** | Only files the user asks for, in the folder the user chooses: `.xlsx`, `.csv`, `.html`, `.json` exports and the optional redacted diagnostics file. Plus a settings folder (`~/.hcitools` or `%APPDATA%\HCITools`) holding health-check thresholds and the *names* (never the secrets) of stored credentials. |
| **Secrets** | Kept only in memory, or in the OS credential store (Windows Credential Manager / macOS Keychain / Linux Secret Service) when the user runs `hcitools cred add` or ticks *Remember* in the GUI. Optional `hcitools encrypt` tokens use DPAPI on Windows. |
| **File permissions** | On Linux/macOS every file HCITools creates is readable by the current user only (umask 077). On Windows, files inherit the target folder's ACL, so keep exports in a private folder. |

## 3. Every outbound connection

| Destination | When | Consent |
|---|---|---|
| The Prism server given with `-s` / *Server* | Every collection | The user names it explicitly |
| Each registered cluster, **through that same Prism Central** (`proxyClusterUuid`) | When collecting protection domains, PD snapshots and vDisk placement | Same server as above. Disable with `-NoPE` or the GUI checkbox |
| Each cluster's own IP address, as reported by Prism Central | **Only** with `-PEDirect` (CLI) or *Allow direct cluster connections* (GUI), and only if the proxy route fails | Off by default; explicit per run; can be forbidden by policy (`allow_pe_direct`) |
| An HTTP(S) proxy | **Only** with `-Proxy <url>` | Proxy environment variables (`HTTPS_PROXY`, etc.) and `.netrc` are **ignored**; can be forbidden by policy (`allow_proxy`) |
| An SMTP server | **Only** `hcitools sendmail` | Shows the files, sizes, recipients and server, then asks the user to type `send` (`-Yes` for scheduled jobs). TLS with certificate verification by default, and refuses to fall back to plaintext. Can be forbidden by policy (`allow_email`) |
| Other machines connecting **to** the GUI | **Only** `hcitools gui -host <addr> -AllowRemote` | Off by default (GUI binds to 127.0.0.1). Remote mode is HTTPS-only with a session token; can be forbidden by policy (`allow_remote_gui`) |

There is nothing else. In particular:
* **HTTP redirects are never followed.** A redirect is reported as an error, so credentials or API keys can't be carried to a server the user didn't name.
* **The GUI page and the HTML report cannot load anything from the network.** A Content-Security-Policy (`default-src 'none'`, `connect-src 'self'`) is embedded in the page itself and also sent as an HTTP header by the GUI. DNS prefetching is off, and no fonts, scripts, styles or images come from other hosts. The only external link is "report a problem" in the help text, which opens only if the user clicks it.
* **The diagnostics file is never sent anywhere.** It is written locally, and the user decides whether to attach it to a bug report. Names, IPs and MACs are removed from it, and IDs are replaced by hashes.

## 4. How the guarantees are enforced (automated, on every change)

| Guarantee | Test (in `tests/`) |
|---|---|
| A full export, including diagnostics and cluster data, connects **only** to the named server (every socket connect is recorded; anything else is refused) | `test_egress.py::test_full_export_talks_only_to_the_named_server` |
| Cluster IPs are never contacted without `-PEDirect`, and are contacted with it | `test_cluster_ips_are_never_contacted_without_pedirect`, `test_pedirect_is_what_enables_cluster_connections` |
| Proxy environment variables and `.netrc` are ignored | `test_proxy_environment_variables_are_ignored`, `test_netrc_is_ignored` |
| Redirects are not followed, and the API key never reaches the redirect target | `test_redirects_are_not_followed` |
| `sendmail` sends nothing without confirmation, and refuses plaintext SMTP | `test_sendmail_needs_confirmation`, `test_sendmail_refuses_plaintext_when_starttls_missing` |
| Admin policy blocks e-mail, insecure TLS, direct cluster connections, proxies and remote GUI; an unreadable policy file blocks everything | `test_policy_*`, `test_unreadable_policy_fails_closed` |
| Users can't lift the machine policy through environment variables, and a tampered (writable) policy file denies everything | `test_user_cannot_lift_the_machine_policy`, `test_writable_machine_policy_denies_everything` |
| The HTML report contains the no-network policy and no external resources | `test_html_report_cannot_load_anything_external` |
| Export files are private (Linux/macOS) | `test_exports_are_private_files` |
| Untrusted workbooks given to `merge` can't trigger XML bombs or XXE (defusedxml) | `test_merge_rejects_xml_entity_bombs` |
| GUI: per-session token, Host-header check against DNS rebinding, JSON-only POSTs, strict security headers | `test_credentials.py::test_gui_*`, `test_security.py::test_gui_export_leaves_no_temp_files` |
| Excel/CSV formula injection is neutralised | `test_security.py::test_xlsx_never_contains_formulas`, `test_csv_values_are_neutralised` |
| TLS certificates are verified by default | `test_security.py::test_tls_verification_is_on_by_default` |

The tests run on Linux and Windows in CI, along with:
* **CodeQL** static analysis of the Python code and workflows
* **bandit** security lint (no medium or high findings)
* **pip-audit** against the exact, hash-pinned dependency versions (no known vulnerabilities at review time)
* **OpenSSF Scorecard**
* **REUSE** license compliance

The review also included a manual browser test: opening an HTML report and navigating it produced exactly one request (the file itself), and a deliberately injected `fetch()` to an external host was blocked by the content policy.

## 5. Locking it down: machine policy

An administrator can forbid optional features for every user of a machine by creating a policy file that ordinary users cannot edit:

| OS | Location |
|---|---|
| Windows | `%ProgramData%\HCITools\policy.json` |
| Linux | `/etc/hcitools/policy.json` |
| macOS | `/Library/Application Support/HCITools/policy.json` |

```json
{
  "allow_email": false,
  "allow_remote_gui": false,
  "allow_pe_direct": false,
  "allow_insecure_tls": false,
  "allow_proxy": false
}
```

With this file in place, HCITools can only read from the Prism server the user names, over verified TLS, and write files locally.

**The policy can't be switched off by the user:**
* The location comes from the OS, not from environment variables (on Windows, `%ProgramData%` is resolved through the Windows API).
* The `HCITOOLS_POLICY` variable can only **add** restrictions for one run; it can never re-enable something the machine policy denies.
* **Fail closed:** if the file exists but can't be parsed, every optional feature is denied. On Linux/macOS everything is also denied unless the file is owned by root and not writable by group or others.
* **Windows:** create the folder as an administrator and remove write access for ordinary users. Otherwise a user could pre-create the folder and keep control over it:

  ```bat
  mkdir "%ProgramData%\HCITools"
  icacls "%ProgramData%\HCITools" /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "Users:(OI)(CI)RX"
  ```

`hcitools -h` lists the flags these settings control.

## 6. Recommended setup for sensitive customers

1. **Verify the download.** Run `gh attestation verify HCITools-windows-x64.exe --repo maliknir/hcitools`, or check `SHA256SUMS`. The SBOM (`HCITools-sbom.cdx.json`) lists every bundled component.
2. **Deploy the policy file** from section 5 with all features set to `false`.
3. **Use a dedicated read-only account:** a Prism *Viewer* role, or a Prism Central service account with a read-only API key, stored with `hcitools cred add`.
4. **Use proper TLS:** pass the internal CA with `-CACert`. For self-signed Prism certificates, pin them with `hcitools trust -s <pc>` (comparing the fingerprint with one obtained out of band), then forbid `-NoVerifySSL` with `allow_insecure_tls: false`. A pinned connection is aborted during the TLS handshake if the certificate changes, so no credential reaches an impostor.
5. **Treat exports as confidential.** Keep them in a folder with restricted ACLs and delete them when no longer needed.
6. **Share only anonymized exports** outside the organisation (`-Anonymize`). Names, IPs, MACs, UUIDs, serials and hostnames are replaced, and annotations removed. Keep any `-AnonymizeMap` file separate from the export.

## 7. Known limitations and residual risks

* **No third-party audit.** This review was done by the project itself. The CodeQL findings are published in the repository's *Security → Code scanning* tab.
* **The executables are not Authenticode/Apple code-signed.** Their integrity is proven by Sigstore build provenance and checksums instead.
* **Trust in the named Prism server.** Prism data is treated as untrusted input (formula-injection and XSS protections, no redirects), but a compromised Prism Central could still return misleading inventory data.
* **`-NoVerifySSL` exists** for lab systems. On production networks, forbid it with `allow_insecure_tls: false` and use `-CACert` or certificate pinning.
* **Trust on first use.** `hcitools trust` pins whatever certificate the server presents at that moment. Compare the fingerprint with one obtained out of band (for example from the Prism UI on a trusted machine), or pass it with `-fingerprint` so that only that certificate is accepted.
* **Anonymization is pattern-based.** Identifiers in known columns are always replaced, and free text is scanned for every replaced value and for IP/MAC/UUID/hostname patterns. Unusual free-text content (for example a person's name typed into a field HCITools doesn't treat as a name) could remain, so review an anonymized export before sharing it widely.
* **Old `_HCIPWD1` strings.** Strings from older versions only obfuscate the password: another user on the same machine can recover it. They're still accepted, with a warning on every run. New ones aren't made: since 2.3.2 `hcitools encrypt` works on Windows only (DPAPI). Use the OS credential store instead.
* **Windows file permissions** are inherited from the folder (see section 2).
* **The built-in mock server** (`hcitools mock`) is a test tool. It binds to 127.0.0.1 only and contains no real data or credentials.
* **Runtime privileges.** HCITools runs with the privileges of the user who starts it and needs no administrator rights.
