# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.3.2] - 2026-12-29

### Security
- **No more recoverable password strings on Linux and macOS.** There, a string from `hcitools encrypt` could be turned back into the password by another user of the same computer. `hcitools encrypt` now refuses on Linux and macOS and points to `hcitools cred add` (the OS password vault). Windows is unchanged: its strings are bound to the Windows account (DPAPI). Old `_HCIPWD1` strings still work, with a warning asking you to move to the password vault.
- **The GUI session key no longer appears in links.** Downloads send the key in a request header, so it isn't kept in the browser's download history, and the server refuses a key in a link. The key is also removed from the address bar after the page loads, so it doesn't stay in browser history. Refreshing still works.

## [2.3.1] - 2026-12-17

### Fixed
- **Host CPU thread counts with the v3 API.** The v3 hosts API doesn't report threads, and HCITools used the core count instead. That halved *# Threads* in vHost and *NumCpuThreads* in vCluster, showed *HT Active* as False, and doubled *vCPUs % of host threads* in vCVM.
  - The real count is now read from Prism Element (one `/hosts` call per cluster through Prism Central, made only when the count is missing).
  - If Prism Element isn't available (`-NoPE`, or the cluster can't be reached), these values are left empty rather than guessed. vSource *Notes* and a vHealth Info entry explain why.

## [2.3.0] - 2026-12-16

### Added
- **CVM consumption, as an option** (`-CVM`; GUI: *Include CVM consumption*, remembered between sessions). Off by default.
  - New **vCVM** tab, one row per Controller VM: vCPUs, memory, live CPU and memory usage, memory consumed, the CVM's share of its host's threads and memory, and the host memory left for VMs.
  - **vCluster** gains *CVM vCPUs*, *CVM memory GiB* and *Memory for VMs GiB* (cluster memory minus CVM memory).
  - **vHealth** gains three checks: CVM not running (Critical), CVM CPU usage above a threshold (new preference `cvm_cpu_usage_pct`, default 85%), and CVMs of different sizes in one cluster (Info).
  - Data comes from the Prism Central groups API (`mh_vm`, `is_cvm==1`) or, on Prism Element, the v1 VM list. No new connections. `-NoStats` keeps the sizes and skips the usage figures.
  - `-Anonymize` replaces CVM names (`cvm-001`), since they contain block serial numbers.

## [2.2.0] - 2026-12-10

### Added
- **Certificate pinning**, a safer alternative to `-NoVerifySSL` for self-signed Prism certificates:
  - `hcitools trust -s <server>` shows the certificate (TLS handshake only; nothing is sent) and pins its SHA-256 fingerprint after you type `trust`. `-fingerprint` pins non-interactively, and only if the certificate matches. `-list` and `-remove` manage pins.
  - Stored pins are used automatically. `-PinCert <sha256>` pins for a single run.
  - If the certificate doesn't match, the connection is aborted during the TLS handshake, before the request or any credential is sent.
  - The GUI offers to show and trust the certificate when it can't be verified. It stores the pin only if the server still presents exactly the certificate you confirmed.
  - With pinning, direct cluster connections (`-PEDirect`) go only to clusters whose certificate is also pinned.
  - The vSource tab records how TLS was checked (verified, pinned or not verified).
- **Anonymized exports** (`-Anonymize`; GUI: *Export → Anonymize exports*):
  - Names, IPv4 addresses, MACs, UUIDs, serials, IQNs and hostnames become consistent pseudonyms across all tabs. Each /24 keeps its own pseudo-subnet, and MACs keep their vendor prefix.
  - Annotations and descriptions are removed. Sizes, counts, versions and states are kept.
  - Anonymized JSON exports never include the raw API inventory.
  - The mapping is random per run and written only with `-AnonymizeMap <file>` (owner-readable only).
  - A test checks every export format for any original identifier from the test environment.

## [2.1.1] - 2026-12-10

### Security
- **Fixed: users could bypass the machine policy.** Setting `HCITOOLS_POLICY` (or changing `%ProgramData%` on Windows) pointed HCITools at a different, permissive file. Now the machine policy always applies, its location comes from the OS, and `HCITOOLS_POLICY` can only add restrictions.
- On Linux/macOS, a machine policy file that isn't root-owned, or is group/world-writable, now denies all optional features.

## [2.1.0] - 2026-12-10

### Security
- **No outbound connection without an explicit choice.** By default HCITools connects only to the Prism server the user names:
  - **Direct connections to cluster IPs are now opt-in** (`-PEDirect` / GUI checkbox). Previously they were attempted automatically when the Prism Central proxy failed, sending the same credentials to IPs reported by Prism Central.
  - **HTTP redirects are no longer followed.** A redirect could otherwise carry the API-key header to another host.
  - **Proxy environment variables and `.netrc` are ignored.** Use `-Proxy` to set a proxy explicitly.
- **`sendmail`:** lists files, sizes, recipients and server, and requires typing `send` (`-Yes` for scheduled jobs). It uses STARTTLS with a verified certificate by default (new `-SMTPssl`, `-SMTPNoTLS`, `-SMTPinsecure`) and refuses to fall back to plaintext.
- **Machine-wide policy file** (`policy.json`) lets administrators forbid e-mail, the remote GUI, direct cluster connections, insecure TLS and proxies. It fails closed if unreadable.
- **The GUI and HTML report can load nothing from the network:** a strict Content-Security-Policy is embedded in the page and sent as a header, and DNS prefetching is off.
- **`merge` parses untrusted workbooks with defusedxml**, which blocks XML bombs and XXE. It fails closed if defusedxml is missing.
- **Exports, diagnostics and settings are created owner-readable only** on Linux/macOS.
- **The GUI download filename is sanitised**, and `ioreg` is called by absolute path.
- **Socket-level egress tests** prove that a full export connects only to the named server. bandit and pip-audit now run in CI.
- `docs/SECURITY-REVIEW.md`: a data-handling statement for security teams.

### Removed
- `-PEProxyOnly` (now the default behaviour; the flag is still accepted and ignored).

## [2.0.0] - 2026-12-04

### Changed
- **Breaking:** new names for the command (`hcitools`), executables (`HCITools-*`), export files (`HCITools_*`), environment variables (`HCITOOLS_*`), settings folder (`~/.hcitools`, `%APPDATA%\HCITools`), credential-store entries and password tokens (`_HCIPWD`). Settings, saved credentials and tokens from 1.x are not carried over: re-run `hcitools cred add` / `hcitools encrypt` and update scripts.

## [1.2.2] - 2026-12-04

### Added
- Prominent "unofficial, not supported by Nutanix, as is / use at your own risk" notice in the README, CLI help and `--version`, the GUI (connect dialog, help, status bar), the HTML report, and the Excel `vMetaData` sheet.
- Community files: `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), pull-request template, this changelog.
- CI on every push and pull request: tests on Linux and Windows, pyflakes, REUSE compliance.
- CycloneDX SBOM (`HCITools-sbom.cdx.json`) attached to every release.
- OpenSSF Scorecard workflow and badge; CodeQL static analysis (Python and workflows).
- Releases include the signed Sigstore provenance bundle of each executable (`*.sigstore.json`) for offline verification.
- SPDX license headers on all source files; the repository is REUSE 3.x compliant.

## [1.2.1] - 2026-12-03

### Fixed
- vHealth "Old snapshot" findings showed `Recovery point ''` for unnamed (policy-created) recovery points. Findings are now grouped per VM and list each snapshot by name or creation time, plus its full ID.

## [1.2.0] - 2026-12-03

### Added
- vSnapshot: snapshot type (EC recovery point / PD snapshot / VM snapshot), protection domain or policy, **reclaimable space** and size for PD snapshots, and VMs per snapshot.
- vProtection lists protection domains with their snapshot exclusive usage.
- vSubnet: *Networking* column (Basic / Advanced - Flow Virtual Networking), with VPC names resolved.
- Prism Element data collected from Prism Central, through the PC proxy or the cluster VIP: `-NoPE`, `-PEProxyOnly`.
- Redacted diagnostics for bug reports (`-Diagnostics`, GUI export).

### Fixed
- vSnapshot VM name empty when v4 list responses omit `vmRecoveryPoints`.
- vContainer showed 0 VMs when VM payloads lack container IDs.
- PD-protected and category-protected VMs were reported as unprotected.

## [1.1.0] - 2026-12-03

### Added
- OS credential store (`hcitools cred`), DPAPI-protected `encrypt` tokens on Windows.
- GUI: remember credentials, HTTPS-only remote mode (`-AllowRemote`), security headers, DNS-rebinding guard.
- Build pipeline: SHA-pinned actions, hash-locked dependencies, build provenance attestations, `SHA256SUMS`, Dependabot.

### Changed
- Warnings for plain-text `-p` / `-apikey`.

### Security
- Excel/CSV exports neutralise formula injection; `merge` never re-creates formulas.
- GUI export temp files are always deleted.
- TLS certificates are verified by default (`-NoVerifySSL` to opt out, `-CACert` for internal CAs).

## 1.0.0 - 2026-12-03 (not published as a release)

### Added
- First release: RVTools-style tabs for Nutanix AHV via Prism Central v4 (v3 fallback) or Prism Element v2. Includes a GUI, an RVTools-compatible CLI, xlsx/csv/html/json exports, vHealth, merge, encrypt, sendmail, and a mock Prism Central.

[Unreleased]: https://github.com/maliknir/hcitools/compare/v2.3.2...HEAD
[2.3.2]: https://github.com/maliknir/hcitools/compare/v2.3.1...v2.3.2
[2.3.1]: https://github.com/maliknir/hcitools/compare/v2.3.0...v2.3.1
[2.3.0]: https://github.com/maliknir/hcitools/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/maliknir/hcitools/compare/v2.1.1...v2.2.0
[2.1.1]: https://github.com/maliknir/hcitools/compare/v2.1.0...v2.1.1
[2.1.0]: https://github.com/maliknir/hcitools/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/maliknir/hcitools/compare/v1.2.2...v2.0.0
[1.2.2]: https://github.com/maliknir/hcitools/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/maliknir/hcitools/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/maliknir/hcitools/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/maliknir/hcitools/releases/tag/v1.1.0
