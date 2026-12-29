# HCITools

RVTools-style inventory, export and health checks for **Nutanix AHV** clusters.


[![CI](https://github.com/maliknir/hcitools/actions/workflows/ci.yml/badge.svg)](https://github.com/maliknir/hcitools/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/maliknir/hcitools/badge)](https://scorecard.dev/viewer/?uri=github.com/maliknir/hcitools)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

> [!IMPORTANT]
> **Unofficial community tool.** HCITools is not developed, endorsed or supported by Nutanix, so don't open Nutanix support cases for it; use [GitHub issues](https://github.com/maliknir/hcitools/issues/new/choose) instead.
> It is provided **"as is", without warranty of any kind, and you use it at your own risk** (see [LICENSE](LICENSE), sections 7–8).
> HCITools only *reads* from Prism, but its exports contain sensitive infrastructure data (names, IPs, MACs, serial numbers), so handle them accordingly.

HCITools connects read-only to **Prism Central** (v4 REST APIs, with v3 fallback) or to a standalone **Prism Element** (v2). It collects VMs, disks, NICs, hosts, clusters, storage containers, networks, images, volume groups, recovery points and protection policies. You can browse the results in a tabbed grid or export them to Excel, CSV, HTML or JSON. The tabs, command-line switches and helper utilities deliberately mirror RVTools, so VMware admins feel at home and existing scheduled scripts port with small edits.

```
hcitools                                   # opens the GUI (like double-clicking RVTools.exe)
hcitools -s pc.lab.local -u admin -p *** -c ExportAll2xlsx -d C:\Exports
```

---

## Install

```bash
pip install .                 # Python 3.9+; installs the `hcitools` command
python build_exe.py           # optional: single-file HCITools.exe / binary (needs pip install .[build])
```

**Prebuilt executables:** the *build-executables* workflow (Actions tab, or push a tag such as `v1.1.0`) runs the tests on Windows, Linux and macOS and builds `HCITools-windows-x64.exe`, `HCITools-linux-x64` and `HCITools-macos-arm64` from hash-locked dependencies (`requirements/ci.lock`). Tagged builds are published as a GitHub Release with a `SHA256SUMS` file. The executable needs no Python. Double-click it to open the GUI, or run it with arguments to use the CLI.

**Verifying a download.** Every executable carries a signed build-provenance attestation, which proves it was built by this repository's workflow from a specific commit:

```bash
gh attestation verify HCITools-windows-x64.exe --repo maliknir/hcitools
gh attestation verify HCITools-windows-x64.exe --repo maliknir/hcitools --bundle HCITools-windows-x64.exe.sigstore.json   # offline
sha256sum -c SHA256SUMS            # PowerShell: Get-FileHash HCITools-windows-x64.exe
```

The .exe is not Authenticode-signed, so Windows SmartScreen warns on first run (*More info → Run anyway*). To remove the warning, the workflow can sign with a code-signing certificate (e.g. Azure Trusted Signing or SignPath, which is free for open source); add the certificate as a repository secret and a signing step before *Attest build provenance*.

Dependencies: `requests`, `openpyxl`, `cryptography`.

**Permissions:** a **Prism Viewer** account is enough, since the tool only reads. On pc.2024.3+ you can use a service account with an **API key** instead of a password (stored with `hcitools cred add -s <pc> -apikey`, used with `-passthroughAuth`).

---

## Tabs (RVTools → HCITools)

| HCITools | RVTools equivalent | Content |
|---|---|---|
| **vInfo** | vInfo | One row per VM: power state, vCPU/memory, provisioned and in-use storage, IPs, networks, firmware/Secure Boot/vTPM, project, owner, categories, protection, cluster/host, OS |
| **vCPU** | vCPU | Sockets × cores × threads, live CPU %, vNUMA, hard pinning, CPU passthrough |
| **vMemory** | vMemory | Size, memory overcommit, live memory %, consumed |
| **vDisk** | vDisk | One row per vDisk: capacity, bus/index, storage container, source image, volume group |
| **vPartition** | vPartition | Capacity vs. consumed per VM (*storage layer*, see notes) |
| **vNetwork** | vNetwork | One row per vNIC: subnet, VLAN, virtual switch, MAC, IPs, connected |
| **vCD** | vCD | CD-ROM devices and mounted ISOs |
| **vGPU** | – | vGPU / passthrough GPUs per VM |
| **vSnapshot** | vSnapshot | Every snapshot with its **type** (EC recovery point, PD snapshot or VM snapshot), owning VM, protection domain or policy, age, and **reclaimable space** (PD snapshots) |
| **vNGT** | vTools | Nutanix Guest Tools: installed, version, upgradeable, comms link, VSS |
| **vCategory** | (tags) | Category key:value per VM |
| **vCluster** | vCluster | Hosts, cores, memory, vCPU:core, N+1 memory headroom, storage, RF/FT, AOS/AHV versions, NTP/DNS |
| **vHost** | vHost | Hardware, CPU/memory, live usage, VM density, vCPUs per core, AHV version, CVM/IPMI IPs, serials |
| **vCVM** | – | *Optional (`-CVM` / GUI "Include CVM consumption")*: one row per Controller VM: vCPUs, memory, live CPU/memory usage, share of the host's threads and memory, host memory left for VMs. Also adds CVM vCPU/memory totals and "Memory for VMs" to vCluster |
| **vNIC** | vNIC | Physical host NICs: speed, link, driver/firmware, upstream switch/port |
| **vSwitch** | vSwitch / dvSwitch | AHV virtual switches: bond mode, MTU, uplinks |
| **vSubnet** | vPort / dvPort | Subnets: **basic vs. advanced** (Flow Virtual Networking), VLAN/VNI, CIDR, IPAM pools, VPC, number of VM NICs |
| **vContainer** | vDatastore | Capacity, provisioned, in use, free %, number of VMs and vDisks, RF, compression/dedup/EC |
| **vVolumeGroup** | vMultiPath / RDM | Volume groups, size, attachments |
| **vImage** | vFileInfo | Image library and how many disks/CD-ROMs use each image |
| **vProtection** | – | EC protection policies (RPO, categories) **and** protection domains (schedules, remote sites, snapshot exclusive usage), each with its number of VMs |
| **vHealth** | vHealth | Health-check findings (see below) |
| **vSource** | vSource | Connection and collection metadata |
| **vMetaData** (xlsx) | vMetaData | Tool version, timestamps, collection warnings |

**Compatibility by design:** wherever a concept maps, columns keep RVTools' exact names (`VM`, `Powerstate`, `Template`, `CPUs`, `Memory`, `Provisioned MiB`, `In Use MiB`, `OS according to the configuration file`, `VM UUID`, `Capacity MiB`, `Consumed MiB`, `Size MiB`, `Reservation`, `Datacenter`, `Cluster`, `Host`, `# Cores`, `vCPUs per Core` …). That means tools that already import RVTools workbooks (sizing tools, Azure Migrate's RVTools import, rvcrunch, in-house scripts) can usually read HCITools exports unchanged. `Datacenter` holds the Prism Central name (override it with `-dc`).

---

## vHealth checks

| Check | Default |
|---|---|
| Recovery points / snapshots older than N days | 14 days |
| Storage container free space below X % | 20 % (critical below 10 %) |
| vCPU : physical core ratio per host above X | 4.0 |
| Host CPU / memory usage above X % | 85 % / 90 % |
| VM CPU usage above X % | 90 % |
| With `-CVM`: CVM not running, CVM CPU usage above X %, different CVM sizes in one cluster | 85 % |
| **N+1 memory**: powered-on VM memory larger than cluster memory minus the biggest host | on |
| Fault tolerance current < desired | on |
| NGT not installed / outdated / comms link down (powered-on VMs) | on |
| ISO left mounted in a CD-ROM | on |
| Disconnected or missing vNIC | on |
| Powered-on VM with no protection policy and no recovery points | on |
| Non-migratable VMs (vCPU hard pinning, CPU or GPU passthrough), memory overcommit | on |
| Hosts in maintenance / degraded | on |
| Mixed AHV versions in a cluster, mixed AOS versions across clusters | on |
| Missing NTP/DNS, NTP inconsistent across clusters | on |
| Duplicate VM names, orphaned volume groups | on |
| Legacy BIOS VMs | off |
| Any collection step that failed (shown as Info, so gaps are visible) | always |

Thresholds live in `~/.hcitools/preferences.json` (`%APPDATA%\HCITools\` on Windows). Edit them in the GUI under **Preferences**, or pass a file with `-prefs`.

---

## GUI

`hcitools` (no arguments) or `hcitools gui` starts a local web UI on `127.0.0.1` and opens your browser. It provides:

* Connect dialog (server, user/password **or** API key, API selection, TLS verification (on by default), exclude annotations/categories, skip stats)
* A tab strip like RVTools, with row counts and a critical-findings badge on vHealth
* Sortable columns, a global filter, optional per-column filters (`>8`, `<50`, `=value`, `!text`), *Powered on only*, *Hide empty columns*
* Summary tiles on vInfo / vHost / vContainer / vHealth
* **Export** menu: all tabs → xlsx / csv (zip) / html / json; active tab → xlsx / csv; filtered view → csv; DB column names
* **Preferences** for health thresholds; vHealth is recalculated immediately
* **Refresh** to re-collect with the same settings

Each session gets a random token, so other local users or web pages can't drive the GUI. Tick **Remember in OS credential store** to save the password or API key (only after a successful login). Next time, leave the password empty.

Remote access is off by default: `-host 0.0.0.0` is refused unless you add `-AllowRemote`. The GUI is then served over **HTTPS**, with an auto-generated certificate whose SHA-256 fingerprint is printed so you can check it in the browser, or with your own `-cert` / `-key`.

The **HTML export** is a self-contained offline copy of the same viewer. You can email it or open it from a share, with no install needed.

---

## Command line (RVTools-compatible)

```
hcitools -s <server[:port]> [-u <user>] [-p <token>] [-passthroughAuth]
         [-c <command>] [-d <dir>] [-f <file>] [options]
```

| Switch | Meaning | RVTools |
|---|---|---|
| `-s` | Prism Central / Prism Element FQDN or IP (port 9440 assumed) | same |
| `-u` | user name. Can be omitted if exactly one user (or an API key) is stored for the server | same |
| `-p` | on Windows, a string from `hcitools encrypt` (a plain password works but prints a warning). If omitted: `HCITOOLS_PASSWORD`, then the OS credential store, then a prompt | same |
| `-passthroughAuth` | API key from `HCITOOLS_API_KEY` or the OS credential store, with no secret on the command line | Windows SSO |
| `-apikey` | PC service-account API key given on the command line (prints a warning; prefer `cred add -apikey`) | – |
| `-c` | `ExportAll2xlsx` (default), `ExportAll2csv`, `ExportAll2html`, `ExportAll2json`, `Export<Tab>2xlsx`, `Export<Tab>2csv`, … | same pattern |
| `-d` `-f` | output directory / file name (csv: one `HCITools_tab<Tab>.csv` per tab) | same |
| `-ExcludeCustomAnnotations` | drop VM descriptions (Annotation columns) | same |
| `-ExcludeTags` | drop categories (Categories column, vCategory tab) | same |
| `-DBColumnNames` | `vm_uuid` instead of `VM UUID`, for database loads | same |
| `-GetFileInfo` | accepted for compatibility (vImage is always filled) | same |
| `-api auto\|v4\|v3\|v2` | force an API generation | – |
| `-NoStats` | skip live usage stats (faster on very large estates) | – |
| `-CVM` | also collect the Controller VMs: size and live CPU/memory usage (vCVM tab, CVM totals in vCluster, CVM checks in vHealth) | – |
| `-CACert <pem>` | CA that signed the Prism certificate (certificates are **verified by default**) | – |
| `-PinCert <sha256>` | accept exactly this certificate (SHA-256 fingerprint). For self-signed Prism certificates; safer than `-NoVerifySSL`. Pins stored with `hcitools trust` are used automatically | – |
| `-NoVerifySSL` | skip certificate verification. For lab PCs only, because credentials could then be intercepted; prints a warning. Prefer `hcitools trust` | – |
| `-Anonymize` | replace names, IPs, MACs, UUIDs and serials with consistent pseudonyms (`vm-0001`, `host-001`, `10.1.1.x`) and drop annotations, for sharing sizing/health data outside your organisation | – |
| `-AnonymizeMap <file>` | with `-Anonymize`: also write the pseudonym → original mapping to a private file (never share it with the export) | – |
| `-PEDirect` | if Prism Central can't proxy to the clusters, connect directly to each cluster's IP (same user/password); off by default | – |
| `-Proxy <url>` | send Prism traffic through this proxy (proxy environment variables are never used implicitly) | – |
| `-prefs <json>` | health-check thresholds | – |
| `-dc <name>` | value for the Datacenter column | – |
| `-timeout`, `-quiet`, `-debug` | | – |

Switches are case-insensitive, and an en dash pasted from documentation (`–u`) is accepted. Exit codes: `0` OK, `1` connection/auth error, `2` usage error.

### Helper utilities (equivalents of the RVTools helper programs)

```bash
hcitools cred add -s pc.lab -u svc_hcitools           # store a password in the OS credential store (prompted)
hcitools cred add -s pc.lab -apikey                   # store an API key;  cred list | remove | check
hcitools trust -s pc.lab                              # pin a self-signed Prism certificate (shows it, asks to confirm)
hcitools trust -s pc.lab -fingerprint AB:CD:...       # pin non-interactively, only if it matches;  trust -list | -remove
hcitools encrypt                                      # Windows only: password string bound to your Windows account (DPAPI)
hcitools merge -input "a.xlsx;b.xlsx" -output all.xlsx   # RVToolsMergeExcelFiles (adds a 'Source file' column)
hcitools sendmail -SMTPserver smtp.corp -Mailto ops@corp -Mailfrom hcitools@corp -Attachment all.xlsx   # RVToolsSendMail: shows what will be sent, asks to confirm; TLS by default
hcitools mock -api v4 -port 9440                      # demo Prism (admin / nutanix/4u, or API key demo-key)
```

### Scheduling

Windows (PowerShell + Task Scheduler), several Prism Centrals merged into one file and mailed:

```powershell
# one-time, logged on as the account the scheduled task runs as:
#   hcitools cred add -s pc-tlv.corp -u svc_hcitools
#   hcitools cred add -s pc-hfa.corp -u svc_hcitools
$out  = "D:\Exports\$(Get-Date -f yyyyMMdd)"
foreach ($pc in "pc-tlv.corp","pc-hfa.corp") {
  hcitools -s $pc -u svc_hcitools -c ExportAll2xlsx -d $out -f "$pc.xlsx" -quiet   # no secret in the script
}
hcitools merge -input ((Get-ChildItem $out\*.xlsx).FullName -join ';') -output "$out\all.xlsx"
hcitools sendmail -SMTPserver smtp.corp -Mailto "infra@corp" -Mailfrom "hcitools@corp" -Attachment "$out\all.xlsx" -Yes   # -Yes: no prompt in a scheduled task
```

Linux cron:

```cron
# headless servers usually have no Secret Service: keep the key in a file only the cron user can read (chmod 600)
15 6 * * 1-5  . $HOME/.hcitools/env && /usr/local/bin/hcitools -s pc.lab -passthroughAuth -c ExportAll2xlsx -d /srv/exports -quiet
```

---

## How the data is collected

| Data | Prism Central v4 (default) | PC v3 fallback | Prism Element v2 |
|---|---|---|---|
| Clusters, hosts, storage containers | `clustermgmt/v4.0` | `v3 clusters/hosts`, groups API | `v2.0 cluster/hosts/storage_containers` |
| VMs (disks, NICs, CD-ROMs, GPUs, NGT, boot, vTPM) | `vmm/v4.0/ahv/config/vms` | `v3 vms/list` | `v2.0 vms` + `v1 vms` (NGT/stats) |
| Subnets, virtual switches | `networking/v4.0` | `v3 subnets` (no vSwitch) | `v2.0 networks` |
| Host NICs | `clustermgmt …/hosts/{id}/host-nics` | – | `v2.0 hosts/{id}/host_nics` |
| Protection domains, PD snapshots (reclaimable space), vDisk → container | per cluster: `v2.0 protection_domains`, `protection_domains/dr_snapshots`, `virtual_disks`, through Prism Central's proxy or directly on the cluster VIP (same user/password) | same | `v2.0` directly |
| Categories, images, VGs | `prism/v4.0`, `vmm/v4.0/content`, `volumes/v4.0` | v3 | v2.0 (no categories) |
| Recovery points, protection policies | `dataprotection/v4.0`, `datapolicies/v4.0` | `v3 vm_recovery_points`, `protection_rules` | `v2.0 snapshots` |
| Live usage (CPU %, memory %, used bytes, IOPS) | v3 **groups** API | groups API | stats in v2/v1 payloads |
| Project / owner | v3 VM metadata (enrichment) | v3 | – |

`-api auto` probes v4, then v3, then v2. All requests are GETs except v3 list/groups POSTs, which are read-only queries. If one endpoint fails (for example a permission or version gap), the rest of the export continues, and the failure is shown in vHealth and vMetaData.

---

## Security

> **For security teams:** [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md) lists every outbound connection, the automated tests that enforce each guarantee, the machine-wide policy file, and the known limitations.

* **No data leaves the machine without an explicit choice.** By default HCITools connects only to the Prism server you name. Email (`sendmail`, with a typed confirmation), direct cluster connections (`-PEDirect`), proxies (`-Proxy`) and the remote GUI (`-AllowRemote`) are all opt-in per run. Administrators can forbid each of them machine-wide with a policy file. Redirects are never followed; proxy environment variables and `.netrc` are ignored; there is no telemetry.
* **Read-only.** Only GETs and read-only v3 list/groups queries are sent. Use a Prism Viewer account or a read-only API key.
* **TLS is verified by default.** If your PC uses an internal CA, pass it with `-CACert`. For a self-signed Prism certificate, **pin it** instead of turning verification off: `hcitools trust -s pc.lab` shows the certificate (a TLS handshake only, nothing is sent) and stores its SHA-256 fingerprint after you type `trust`; later runs accept only that certificate. The GUI offers the same when a certificate can't be verified. If the certificate ever changes, the connection is aborted during the TLS handshake, before the request or any credential is sent. `-NoVerifySSL` (GUI: untick *Verify TLS certificate*) still exists for labs and prints a warning.
* **Anonymized exports.** `-Anonymize` (GUI: *Export → Anonymize exports*) replaces every name, IP, MAC, UUID, serial and hostname with a consistent pseudonym and removes annotations, so an export can be shared with a partner or vendor for sizing without identifying the customer. Each /24 keeps its own pseudo-subnet, so "same subnet" still reads correctly. The mapping is random per run and is written only if you ask for it (`-AnonymizeMap`). A test checks every export format for any original identifier from the test environment.
* **No formula injection.** VM names, descriptions and categories can be set by anyone who can edit a VM. In .xlsx exports (including `merge` output) no cell is ever written as a formula, so text such as `=HYPERLINK(...)` stays inert text. In CSV exports, values starting with `= + - @` are prefixed with `'` (OWASP guidance).
* **Credentials, strongest first:**
  1. **OS credential store** (`hcitools cred add`): Windows Credential Manager, macOS Keychain or Linux Secret Service. Scripts then contain no secret at all.
  2. **`hcitools encrypt` on Windows:** a `_HCIPWD2:` token protected by **DPAPI** and bound to the Windows account that created it.
  3. `HCITOOLS_PASSWORD` / `HCITOOLS_API_KEY` from a file only the job's user can read.
  4. `_HCIPWD1:` strings made by older versions: still accepted, with a warning, because another user on the same machine can turn them back into the password. Since 2.3.2 `hcitools encrypt` refuses on Linux and macOS and points to `hcitools cred add`.
  5. Plain `-p` / `-apikey`: still works for compatibility, but prints a warning because it lands in shell history and the process list.
* **GUI:**
  * Listens on 127.0.0.1 only. A non-loopback bind needs `-AllowRemote` and is HTTPS-only.
  * Every API call needs a random session token. The Host header is checked against DNS rebinding, and only JSON POSTs are accepted.
  * Strict CSP, `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`.
  * Passwords are kept only in the OS credential store, and only when you ask for it after a successful login.
  * Export files are built in a private temp folder that is deleted right after the download.
* **Supply chain:**
  * Dependencies are installed from a hash-locked file.
  * GitHub Actions are pinned to commit SHAs and kept current by Dependabot.
  * Jobs run with read-only permissions, except the release job.
  * Each binary gets a Sigstore build-provenance attestation, and releases include `SHA256SUMS`.
* **Exports are sensitive:** they contain IPs, MACs, serial numbers and network layout.

## Notes and limits

* **vPartition** shows *storage-layer* consumption (bytes the VM has written, `controller_user_bytes`), not in-guest file-system usage. AHV doesn't expose guest partitions through its APIs. For sizing this is usually the number you want anyway.
* **Guest OS** comes from NGT. VMs without NGT have an empty OS column, because AHV has no "configured OS" field like vSphere.
* **Template** is always `False`: PC VM templates are a separate object type and aren't listed as VMs.
* Live stats are point-in-time, the same kind of "quick stats" RVTools shows, not averages or peaks over time.
* v4 field names differ slightly across PC minor versions. The collector reads them defensively and has been tested against the built-in mock, not yet against every PC release.

### Snapshots and reclaimable space

* **EC recovery points** (Leap / protection policies) come from Prism Central. Nutanix's APIs don't report their reclaimable space, so that column stays empty for them.
* **PD snapshots** come from each cluster. *Reclaimable MiB* is Nutanix's `exclusive_usage_in_bytes`, which is the space freed if **only that snapshot** is deleted. Data shared between snapshots isn't counted for any one of them, so a protection domain's total exclusive usage (shown in vProtection) can be larger than the sum of its snapshots.
* To read PD data, HCITools asks Prism Central to proxy the request to each cluster, so it only ever talks to the server you named. If your Prism Central doesn't proxy, you can allow direct connections to each cluster's IP with the same user/password (`-PEDirect`, or the GUI checkbox; off by default). Use `-NoPE` to skip PD data entirely. How each cluster was reached is shown in vSource.

## Feedback and bug reports

Please open an issue at https://github.com/maliknir/hcitools/issues/new/choose. The bug form asks for the HCITools version, Prism Central / AOS version, the API used and the **Collection warning** rows from the vHealth tab, which is usually everything needed to fix a field mapping. If a column is empty or wrong, also attach the **redacted diagnostics file** (`-Diagnostics` on the CLI, or *Export → Diagnostics for a bug report* in the GUI). It contains only the structure of the API responses: names, IPs and MACs are removed and IDs are replaced by hashes. **Don't attach full exports**, because they contain IPs, MACs and serial numbers. Report security problems privately as described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).

HCITools is an independent community project and is not affiliated with, endorsed by or supported by Nutanix, Dell or Robware. Nutanix, AHV and Prism are trademarks of Nutanix, Inc., and RVTools is a trademark of its owner. These names are used only to describe compatibility.

## Development

```bash
pip install .[test]
pytest -q                      # runs v4, v3 and v2 collectors end-to-end against the mock Prism
hcitools mock &                # then: hcitools -s 127.0.0.1 -u admin -p nutanix/4u
```
