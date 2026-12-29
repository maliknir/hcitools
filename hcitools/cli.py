# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Command line interface.

Two styles are supported:

1. RVTools-compatible switches, so existing scheduled scripts port with minimal edits:
     hcitools -s pc.lab.local -u admin -p _HCIPWD2:... -c ExportAll2xlsx -d C:\\Exports -f inv.xlsx
     hcitools -s pc.lab.local -passthroughAuth -c ExportvInfo2csv -d /tmp

2. Utility subcommands (equivalents of the helper .exe files shipped with RVTools):
     hcitools gui                        (RVTools.exe without arguments)
     hcitools merge -input a.xlsx;b.xlsx -output all.xlsx   (RVToolsMergeExcelFiles.exe)
     hcitools encrypt                    (RVToolsPasswordEncryption.exe; DPAPI on Windows)
     hcitools cred add|list|remove       (OS credential store: Credential Manager / Keychain / Secret Service)
     hcitools sendmail ...               (RVToolsSendMail.exe)
     hcitools mock                       (demo Prism Central, for trying the tool without a lab)
"""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import re
import sys
from pathlib import Path

from . import DISCLAIMER, DISCLAIMER_SHORT, TOOL_NAME, __version__
from .policy import PolicyError, require

EXIT_OK, EXIT_ERROR, EXIT_USAGE = 0, 1, 2

# canonical spelling for case-insensitive single-dash switches (RVTools is case-insensitive)
SWITCHES = ["-s", "-u", "-p", "-c", "-d", "-f", "-passthroughAuth", "-apikey", "-ExcludeCustomAnnotations",
            "-ExcludeTags", "-DBColumnNames", "-GetFileInfo", "-api", "-NoStats", "-CVM", "-NoPE", "-PEProxyOnly", "-PEDirect", "-PinCert", "-Anonymize", "-AnonymizeMap", "-fingerprint", "-list", "-remove", "-Proxy", "-Yes", "-SMTPssl", "-SMTPNoTLS", "-SMTPinsecure", "-Diagnostics", "-VerifySSL", "-NoVerifySSL", "-CACert",
            "-prefs", "-timeout", "-quiet", "-debug", "-dc", "-input", "-output", "-NoSourceColumn",
            "-SMTPserver", "-SMTPport", "-SMTPuser", "-SMTPpassword", "-SMTPtls", "-Mailto", "-Mailfrom",
            "-Mailsubject", "-Attachment", "-port", "-vms", "-clusters", "-noBrowser", "-host", "-stdin",
            "-AllowRemote", "-cert", "-key"]
_CANON = {s.lower(): s for s in SWITCHES}


def _normalize(argv: list[str]) -> list[str]:
    out = []
    for a in argv:
        if a[:1] in ("\u2013", "\u2014"):  # en/em dash pasted from documentation
            a = "-" + a[1:]
        if a.startswith("-") and not a.startswith("--") and a.lower() in _CANON:
            a = _CANON[a.lower()]
        out.append(a)
    return out


def _say(quiet: bool):
    def p(msg: str):
        if not quiet:
            print(msg, flush=True)
    return p


# ---------------------------------------------------------------- export
def export_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="hcitools", add_help=False,
        description=f"{TOOL_NAME} {__version__} - RVTools-style inventory export for Nutanix AHV\n\n{DISCLAIMER}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""commands (-c):
  ExportAll2xlsx | ExportAll2csv | ExportAll2html | ExportAll2json
  Export<Tab>2xlsx | Export<Tab>2csv | ...   e.g. ExportvInfo2xlsx, ExportvHealth2csv
tabs: vInfo vCPU vMemory vDisk vPartition vNetwork vCD vGPU vSnapshot vNGT vCategory vCluster
      vHost vNIC vSwitch vSubnet vContainer vVolumeGroup vImage vProtection vHealth vSource

credentials (most secure first):
  hcitools cred add -s <pc> -u <user>   then run with just -s/-u (OS credential store)
  hcitools cred add -s <pc> -apikey     then run with -passthroughAuth
  -p <token from 'hcitools encrypt'>    DPAPI-protected on Windows
  HCITOOLS_PASSWORD / HCITOOLS_API_KEY  environment variables
  -p <plain password>                   discouraged: visible in history / process list

other commands: hcitools gui | merge | encrypt | cred | trust | sendmail | mock   (hcitools <command> -h)
environment: HCITOOLS_USER, HCITOOLS_PASSWORD, HCITOOLS_API_KEY, HCITOOLS_HOME""")
    ap.add_argument("-s", dest="server", required=True, help="Prism Central (or Prism Element) FQDN/IP[:port]")
    ap.add_argument("-u", dest="user", help="user name (Prism Viewer role is enough)")
    ap.add_argument("-p", dest="password",
                    help="token from 'hcitools encrypt' (or a plain password - discouraged); omit to use the "
                         "OS credential store / HCITOOLS_PASSWORD / a prompt")
    ap.add_argument("-passthroughAuth", dest="passthrough", action="store_true",
                    help="authenticate with an API key from HCITOOLS_API_KEY or the OS credential store")
    ap.add_argument("-apikey", dest="apikey", help="Prism Central service-account API key (X-ntnx-api-key)")
    ap.add_argument("-c", dest="command", default="ExportAll2xlsx", help="export command (default ExportAll2xlsx)")
    ap.add_argument("-d", dest="directory", default=".", help="output directory (default: current)")
    ap.add_argument("-f", dest="filename", help="output file name (xlsx/html/json); csv uses a file per tab")
    ap.add_argument("-ExcludeCustomAnnotations", dest="ex_annot", action="store_true",
                    help="do not export VM descriptions (Annotation columns)")
    ap.add_argument("-ExcludeTags", dest="ex_tags", action="store_true",
                    help="do not export categories (Categories column, vCategory tab)")
    ap.add_argument("-Anonymize", dest="anon", action="store_true",
                    help="replace names, IPs, MACs, UUIDs and serials with consistent pseudonyms and drop "
                         "annotations - for sharing sizing/health data outside your organisation")
    ap.add_argument("-AnonymizeMap", dest="anon_map", metavar="FILE",
                    help="with -Anonymize: also write the pseudonym-to-original mapping to FILE (keep it private)")
    ap.add_argument("-DBColumnNames", dest="dbcols", action="store_true",
                    help="use database-friendly column names (vm_uuid instead of 'VM UUID')")
    ap.add_argument("-GetFileInfo", dest="fileinfo", action="store_true",
                    help="accepted for RVTools compatibility; the vImage tab is always populated")
    ap.add_argument("-api", dest="api", default="auto", choices=["auto", "v4", "v3", "v2"],
                    help="API to use (default auto: v4, then v3, then Prism Element v2)")
    ap.add_argument("-NoStats", dest="nostats", action="store_true", help="skip live usage stats (faster)")
    ap.add_argument("-CVM", dest="cvm", action="store_true",
                    help="also collect the Controller VMs: size and live CPU/memory consumption per CVM "
                         "(vCVM tab, CVM totals in vCluster, CVM checks in vHealth)")
    ap.add_argument("-NoPE", dest="nope", action="store_true",
                    help="do not contact the clusters (Prism Element) for protection domains, PD snapshots and "
                         "reclaimable space")
    ap.add_argument("-PEDirect", dest="pedirect", action="store_true",
                    help="if Prism Central's proxy is unavailable, also connect directly to each cluster's IP "
                         "(as reported by Prism Central) with the same user/password. Off by default.")
    ap.add_argument("-PEProxyOnly", dest="peproxyonly", action="store_true", help=argparse.SUPPRESS)  # now default
    ap.add_argument("-Proxy", dest="proxy", metavar="URL",
                    help="send Prism traffic through this HTTP(S) proxy. Proxy environment variables are never "
                         "used implicitly.")
    ap.add_argument("-Diagnostics", dest="diag", action="store_true",
                    help="also write a redacted HCITools_diagnostics_*.json (API response shapes, no names/IPs) "
                         "to attach to bug reports")
    ap.add_argument("-CACert", dest="cacert", help="CA bundle (PEM) that signed the Prism certificate")
    ap.add_argument("-PinCert", dest="pincert", metavar="SHA256",
                    help="trust exactly this certificate (SHA-256 fingerprint, e.g. from 'hcitools trust'). "
                         "Pins saved with 'hcitools trust' are used automatically.")
    ap.add_argument("-NoVerifySSL", dest="noverify", action="store_true",
                    help="do NOT verify the TLS certificate (self-signed lab certs; exposes credentials to MITM)")
    ap.add_argument("-VerifySSL", dest="verify_compat", action="store_true",
                    help=argparse.SUPPRESS)  # verification is the default now; kept so old scripts still run
    ap.add_argument("-prefs", dest="prefs", help="preferences JSON with health-check thresholds")
    ap.add_argument("-timeout", dest="timeout", type=int, default=60, help="HTTP timeout in seconds")
    ap.add_argument("-dc", dest="dc", help="value for the Datacenter column (default: Prism Central name)")
    ap.add_argument("-quiet", dest="quiet", action="store_true")
    ap.add_argument("-debug", dest="debug", action="store_true")
    ap.add_argument("-h", "-help", "--help", action="help", help="show this help")
    ap.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}\n{DISCLAIMER_SHORT}")
    return ap


def resolve_credentials(server, user, password, apikey, passthrough, interactive=True, warn=True):
    """Work out how to authenticate. Order (first match wins):

    API key:  -apikey  >  -passthroughAuth (HCITOOLS_API_KEY, then OS credential store)
              >  stored API key for this server (when no -u given)
    Password: -p (token or plain)  >  HCITOOLS_PASSWORD  >  OS credential store  >  interactive prompt
    """
    from .secret import cred_get, decrypt, is_token, users_for
    from .secret import warn as _warn

    if apikey and warn:
        _warn("-apikey puts the key in shell history and the process list; prefer "
              "'hcitools cred add -s <server> -apikey' and -passthroughAuth")
    if passthrough and not apikey:
        apikey = os.environ.get("HCITOOLS_API_KEY") or cred_get(server, None, apikey=True)
        if not apikey:
            raise ValueError("-passthroughAuth found no API key: set HCITOOLS_API_KEY or run "
                             f"'hcitools cred add -s {server} -apikey'")
    if apikey:
        return None, None, apikey
    if not user:
        user = os.environ.get("HCITOOLS_USER")
    if not user:
        stored_key = cred_get(server, None, apikey=True)
        if stored_key:
            return None, None, stored_key
        stored_users = users_for(server)
        if len(stored_users) == 1:
            user = stored_users[0]
    if not user:
        raise ValueError("give -u (password from -p, HCITOOLS_PASSWORD, the OS credential store or a prompt), "
                         "-apikey, or -passthroughAuth")
    if password is not None and not is_token(password) and warn:
        _warn("plain-text -p is visible in shell history and the process list; prefer "
              f"'hcitools cred add -s {server} -u {user}' (then omit -p) or an 'hcitools encrypt' token")
    if password is None:
        password = os.environ.get("HCITOOLS_PASSWORD")
    if password is None:
        password = cred_get(server, user)
    if password is None and interactive and sys.stdin.isatty():
        password = getpass.getpass(f"Password for {user}@{server}: ")
    return user, decrypt(password or ""), None


def run_export(args) -> int:
    from .client import ApiError, PrismClient
    from .collect import collect
    from .export import default_filename, write_csv, write_html, write_json, write_xlsx
    from .health import run_checks
    from .prefs import load as load_prefs
    from .secret import SecretError
    from .tabs import build_tabs, tab_key

    say = _say(args.quiet)
    m = re.fullmatch(r"(?i)export(.+?)2(xlsx|xls|csv|html|json)", args.command or "")
    if not m:
        print(f"Unknown command '{args.command}'. Use ExportAll2xlsx, ExportAll2csv, Export<Tab>2xlsx ...",
              file=sys.stderr)
        return EXIT_USAGE
    what, fmt = m.group(1), m.group(2).lower()
    fmt = "xlsx" if fmt.startswith("xls") else fmt
    only = None
    if what.lower() != "all":
        only = tab_key(what)
        if not only:
            print(f"Unknown tab '{what}'", file=sys.stderr)
            return EXIT_USAGE

    try:
        user, pwd, key = resolve_credentials(args.server, args.user, args.password, args.apikey, args.passthrough,
                                             warn=not args.quiet)
    except (ValueError, SecretError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    if sum(bool(x) for x in (args.noverify, args.cacert, args.pincert)) > 1:
        print("Error: use only one of -CACert, -PinCert and -NoVerifySSL", file=sys.stderr)
        return EXIT_USAGE
    pin = None
    if not args.noverify and not args.cacert:
        from .pins import PinError, get as stored_pin, normalize

        try:
            pin = normalize(args.pincert) if args.pincert else stored_pin(args.server)
        except PinError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return EXIT_USAGE
    try:
        if args.noverify:
            require("allow_insecure_tls")
        if args.pedirect:
            require("allow_pe_direct")
        if args.proxy:
            require("allow_proxy")
    except PolicyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    verify = args.cacert or (not args.noverify)
    if not verify:
        print("WARNING: TLS certificate verification is disabled (-NoVerifySSL). Credentials can be "
              "intercepted by anyone able to intercept traffic to this Prism instance.", file=sys.stderr)
    client = PrismClient(args.server, user, pwd, key, verify_ssl=verify, timeout=args.timeout, progress=say,
                         proxy=args.proxy, pin=pin)
    try:
        inv = collect(client, api=args.api, with_stats=not args.nostats, pe_data=not args.nope,
                      pe_direct=args.pedirect, with_cvms=args.cvm)
    except ApiError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    prefs = load_prefs(args.prefs)
    health = run_checks(inv, prefs)
    tabs = build_tabs(inv, health, exclude_annotations=args.ex_annot, exclude_tags=args.ex_tags, dc_name=args.dc)
    if only:
        tabs = {only: tabs[only]} if only in tabs else {}

    out_dir = Path(args.directory)
    src, errs, raw = inv["source"], inv["errors"], inv
    if args.anon_map and not args.anon:
        print("Error: -AnonymizeMap needs -Anonymize", file=sys.stderr)
        return EXIT_USAGE
    if args.anon:
        from .anonymize import anonymize
        tabs, src, errs, anon = anonymize(inv, tabs)
        raw = None  # the raw API inventory is never written to an anonymized JSON export
        say("Anonymized: names, addresses and IDs replaced with pseudonyms")
        if args.anon_map:
            say(f"Wrote the de-anonymization map {anon.write_mapping(args.anon_map).resolve()} - keep it private")
    if fmt == "csv":
        files = write_csv(tabs, out_dir, db_columns=args.dbcols)
        say(f"Wrote {len(files)} csv file(s) to {out_dir.resolve()}")
    else:
        name = args.filename or default_filename(src, fmt)
        if not name.lower().endswith("." + fmt):
            name += "." + fmt
        path = out_dir / name
        if fmt == "xlsx":
            write_xlsx(tabs, path, src, db_columns=args.dbcols, errors=errs)
        elif fmt == "html":
            write_html(tabs, path, src, errors=errs)
        else:
            write_json(tabs, path, src, inventory=raw, errors=errs)
        say(f"Wrote {path.resolve()}")
    if args.diag:
        from .diagnostics import write as write_diag
        p = write_diag(client, inv, out_dir / default_filename(src, "json").replace("HCITools_", "HCITools_diagnostics_"))
        say(f"Wrote redacted diagnostics {p.resolve()} - safe to attach to a GitHub issue")
    crit = sum(1 for h in health if h["severity"] == "Critical")
    say(f"vHealth: {len(health)} findings ({crit} critical)")
    return EXIT_OK


# ------------------------------------------------------------- subcommands
def cmd_merge(argv) -> int:
    from .merge import merge_xlsx

    ap = argparse.ArgumentParser(prog="hcitools merge", description="Merge xlsx exports (like RVToolsMergeExcelFiles)")
    ap.add_argument("-input", required=True, help="input files separated by ';' (or several -input)", action="append")
    ap.add_argument("-output", required=True)
    ap.add_argument("-NoSourceColumn", action="store_true", help="do not add the 'Source file' column")
    a = ap.parse_args(argv)
    files = [f for chunk in a.input for f in chunk.split(";") if f.strip()]
    try:
        merge_xlsx(files, a.output, add_source_column=not a.NoSourceColumn)
    except Exception as exc:  # noqa: BLE001 - untrusted input: report, never crash with a traceback
        chain, e = [], exc
        while e is not None:
            chain.append(type(e).__name__)
            e = e.__cause__ or e.__context__
        why = ("it contains XML entity declarations (possible XML bomb / XXE) - refused"
               if any("Forbidden" in n for n in chain) else str(exc))
        print(f"Error: cannot merge: {why}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_OK


def cmd_encrypt(argv) -> int:
    from .secret import encrypt, warn, WEAK_TOKEN_ADVICE

    ap = argparse.ArgumentParser(
        prog="hcitools encrypt",
        description="Windows only: turn a password into a string for -p that only your Windows account can "
                    "use (DPAPI). On Linux/macOS use 'hcitools cred add' instead.")
    ap.add_argument("password", nargs="?", help="password (prompted if omitted - safer)")
    a = ap.parse_args(argv)
    if os.name != "nt":
        print("Error: 'hcitools encrypt' is Windows-only. On Linux and macOS a password string could be turned "
              "back into the password by other users of this computer.\nInstead, " + WEAK_TOKEN_ADVICE + ".",
              file=sys.stderr)
        return EXIT_USAGE
    if a.password:
        warn("passing the password as an argument leaves it in shell history; run 'hcitools encrypt' "
             "without arguments to be prompted")
    pwd = a.password or getpass.getpass("Password to encrypt: ")
    print(encrypt(pwd))
    return EXIT_OK


def cmd_trust(argv) -> int:
    """Show a server's certificate and, after confirmation, pin it (trust on first use)."""
    from . import pins

    ap = argparse.ArgumentParser(
        prog="hcitools trust",
        description="Pin a Prism certificate instead of disabling verification. Shows the certificate the server "
                    "presents (only a TLS handshake - no credentials are sent), asks you to confirm, and stores "
                    "its SHA-256 fingerprint. Later connections to that server accept only this certificate.",
        epilog="Compare the fingerprint with one obtained out of band (e.g. from the Prism UI on a trusted "
               "machine, or from your administrator) before typing 'trust'.\n\n"
               "  hcitools trust -s pc.lab\n  hcitools trust -s pc.lab -fingerprint AB:CD:...   (non-interactive)\n"
               "  hcitools trust -list\n  hcitools trust -s pc.lab -remove",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-s", dest="server")
    ap.add_argument("-fingerprint", help="expected SHA-256: store the pin only if the server presents exactly this")
    ap.add_argument("-list", action="store_true", help="show stored pins")
    ap.add_argument("-remove", action="store_true", help="forget the pin for -s")
    a = ap.parse_args(_normalize(argv))
    if a.list:
        items = pins.all_pins()
        if not items:
            print("No pinned certificates.")
        for k, v in sorted(items.items()):
            print(f"{k:32s} {pins.pretty(v['sha256'])}  (trusted {v.get('trusted_utc', '?')})")
        return EXIT_OK
    if not a.server:
        ap.error("-s is required")
    if a.remove:
        print("Removed." if pins.remove(a.server) else "No pin stored for that server.")
        return EXIT_OK
    try:
        info = pins.fetch(a.server)
        print(pins.describe(info))
        if a.fingerprint:
            if pins.normalize(a.fingerprint) != info["sha256"]:
                print("Error: the server presents a DIFFERENT certificate than the expected fingerprint - "
                      "not trusted.", file=sys.stderr)
                return EXIT_ERROR
        else:
            if not sys.stdin.isatty():
                print("Error: confirmation required - run interactively or pass -fingerprint", file=sys.stderr)
                return EXIT_USAGE
            try:
                answer = input("Type 'trust' to pin this certificate for this server: ")
            except (EOFError, KeyboardInterrupt):
                answer = ""
            if answer.strip().lower() != "trust":
                print("Cancelled - nothing stored.", file=sys.stderr)
                return EXIT_USAGE
        prev = pins.get(a.server)
        pins.store(a.server, info["sha256"], info.get("subject", ""))
        if prev and prev != info["sha256"]:
            print("NOTE: this replaced a different, previously trusted certificate.", file=sys.stderr)
        print(f"Pinned. Connections to {pins.key(a.server)} now accept only this certificate.")
        return EXIT_OK
    except pins.PinError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def cmd_cred(argv) -> int:
    """Manage secrets in the OS credential store (Credential Manager / Keychain / Secret Service)."""
    from .secret import SecretError, cred_delete, cred_list, cred_set, store_available

    ap = argparse.ArgumentParser(
        prog="hcitools cred",
        description="Store Prism passwords / API keys in the OS credential store, so scripts and scheduled "
                    "tasks need only -s and -u (or -passthroughAuth for API keys).",
        epilog="examples:\n  hcitools cred add -s pc.lab -u svc_hcitools\n  hcitools cred add -s pc.lab -apikey\n"
               "  hcitools cred list\n  hcitools cred remove -s pc.lab -u svc_hcitools",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["add", "list", "remove", "check"])
    ap.add_argument("-s", dest="server")
    ap.add_argument("-u", dest="user")
    ap.add_argument("-apikey", action="store_true", help="the secret is a Prism Central API key")
    ap.add_argument("-stdin", action="store_true", help="read the secret from stdin (for provisioning scripts)")
    a = ap.parse_args(_normalize(argv))
    ok, info = store_available()
    if a.action == "check":
        print(("OK: " if ok else "NOT AVAILABLE: ") + info)
        return EXIT_OK if ok else EXIT_ERROR
    if a.action == "list":
        items = cred_list()
        if not items:
            print("No stored credentials.")
        for e in items:
            print(f"{e['server']:40s} {'(API key)' if e['kind'] == 'apikey' else e['user']}")
        return EXIT_OK
    if not a.server or (not a.user and not a.apikey):
        ap.error("add/remove need -s and either -u or -apikey")
    try:
        if a.action == "remove":
            found = cred_delete(a.server, a.user, apikey=a.apikey)
            print("Removed." if found else "Nothing stored for that server/user.")
            return EXIT_OK
        if not ok:
            print(f"Error: {info}", file=sys.stderr)
            return EXIT_ERROR
        what = "API key" if a.apikey else f"password for {a.user}"
        if a.stdin:
            secret_value = sys.stdin.readline().rstrip("\r\n")
        else:
            secret_value = getpass.getpass(f"{what} @ {a.server}: ")
            if not a.apikey and getpass.getpass("Repeat: ") != secret_value:
                print("Error: entries do not match", file=sys.stderr)
                return EXIT_USAGE
        if not secret_value:
            print("Error: empty secret", file=sys.stderr)
            return EXIT_USAGE
        cred_set(a.server, a.user, secret_value, apikey=a.apikey)
        print(f"Stored {what} @ {a.server} in {info}.")
        return EXIT_OK
    except SecretError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def cmd_sendmail(argv) -> int:
    """E-mail export files - the only feature that sends data to a destination other than Prism.

    Safeguards: it must be invoked explicitly, can be forbidden machine-wide (policy allow_email),
    shows exactly what will be sent and to whom and asks for confirmation (-Yes for unattended
    jobs), and encrypts the SMTP connection with a *verified* certificate unless told otherwise.
    """
    import smtplib
    import ssl
    from email.message import EmailMessage

    ap = argparse.ArgumentParser(prog="hcitools sendmail", description="Mail export files (like RVToolsSendMail). "
                                 "Shows what will be sent and asks for confirmation unless -Yes is given.")
    ap.add_argument("-SMTPserver", required=True)
    ap.add_argument("-SMTPport", type=int, help="default 587 (STARTTLS), 465 with -SMTPssl, 25 with -SMTPNoTLS")
    ap.add_argument("-SMTPuser")
    ap.add_argument("-SMTPpassword", help="token from 'hcitools encrypt' (or HCITOOLS_SMTP_PASSWORD)")
    ap.add_argument("-SMTPssl", action="store_true", help="implicit TLS (SMTPS, port 465)")
    ap.add_argument("-SMTPtls", action="store_true", help=argparse.SUPPRESS)  # STARTTLS is now the default
    ap.add_argument("-SMTPNoTLS", action="store_true",
                    help="send UNENCRYPTED (only for a relay on a trusted network; also needs -Yes or a prompt)")
    ap.add_argument("-SMTPinsecure", action="store_true", help="do not verify the mail server's TLS certificate")
    ap.add_argument("-Mailto", required=True, help="recipients separated by ';'")
    ap.add_argument("-Mailfrom", required=True)
    ap.add_argument("-Mailsubject", default=f"{TOOL_NAME} export")
    ap.add_argument("-Attachment", action="append", default=[], help="file to attach (repeatable, or ';'-separated)")
    ap.add_argument("-Yes", action="store_true", help="do not ask for confirmation (scheduled tasks)")
    a = ap.parse_args(_normalize(argv))
    try:
        require("allow_email")
        if a.SMTPinsecure or a.SMTPNoTLS:
            require("allow_insecure_tls")
    except PolicyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if a.SMTPssl and a.SMTPNoTLS:
        print("Error: -SMTPssl and -SMTPNoTLS are mutually exclusive", file=sys.stderr)
        return EXIT_USAGE

    recipients = [r.strip() for r in a.Mailto.split(";") if r.strip()]
    files = [Path(f) for chunk in a.Attachment for f in chunk.split(";") if f]
    missing = [str(f) for f in files if not f.is_file()]
    if missing:
        print(f"Error: attachment not found: {', '.join(missing)}", file=sys.stderr)
        return EXIT_USAGE
    port = a.SMTPport or (465 if a.SMTPssl else 25 if a.SMTPNoTLS else 587)
    mode = "implicit TLS" if a.SMTPssl else ("NO ENCRYPTION" if a.SMTPNoTLS else "STARTTLS")
    if a.SMTPinsecure and not a.SMTPNoTLS:
        mode += ", certificate NOT verified"

    print(f"About to send {len(files)} file(s) OUTSIDE this machine:", file=sys.stderr)
    for f in files:
        print(f"  {f.name}  ({f.stat().st_size:,} bytes)", file=sys.stderr)
    print(f"  to:   {', '.join(recipients)}\n  via:  {a.SMTPserver}:{port} ({mode})", file=sys.stderr)
    print("  Exports contain sensitive infrastructure data (names, IPs, MACs, serial numbers).", file=sys.stderr)
    if not a.Yes:
        if not sys.stdin.isatty():
            print("Error: confirmation required - run interactively or add -Yes", file=sys.stderr)
            return EXIT_USAGE
        try:
            answer = input("Type 'send' to confirm: ")
        except (EOFError, KeyboardInterrupt):  # no usable input (e.g. NUL on Windows looks like a TTY): fail closed
            answer = ""
        if answer.strip().lower() != "send":
            print("Cancelled - nothing was sent.", file=sys.stderr)
            return EXIT_USAGE

    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = a.Mailfrom, ", ".join(recipients), a.Mailsubject
    msg.set_content(f"{TOOL_NAME} export attached ({len(files)} file(s)).\n\n{DISCLAIMER}")
    for p in files:
        msg.add_attachment(p.read_bytes(), maintype="application", subtype="octet-stream", filename=p.name)
    ctx = ssl.create_default_context()
    if a.SMTPinsecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    smtp_cls = smtplib.SMTP_SSL if a.SMTPssl else smtplib.SMTP
    kwargs = {"context": ctx} if a.SMTPssl else {}
    with smtp_cls(a.SMTPserver, port, timeout=60, **kwargs) as s:
        if not a.SMTPssl and not a.SMTPNoTLS:
            s.ehlo()
            if not s.has_extn("starttls"):
                print("Error: the mail server does not offer STARTTLS - refusing to send unencrypted "
                      "(use -SMTPssl, or -SMTPNoTLS for a trusted relay)", file=sys.stderr)
                return EXIT_ERROR
            s.starttls(context=ctx)
            s.ehlo()
        if a.SMTPuser:
            from .secret import decrypt
            s.login(a.SMTPuser, decrypt(a.SMTPpassword or os.environ.get("HCITOOLS_SMTP_PASSWORD", "")))
        s.send_message(msg)
    print(f"Mail sent to {', '.join(recipients)}")
    return EXIT_OK


def cmd_gui(argv) -> int:
    from .gui.server import serve

    ap = argparse.ArgumentParser(prog="hcitools gui", description="Start the graphical interface (local web UI)")
    ap.add_argument("-port", type=int, default=0, help="port (default: random free port)")
    ap.add_argument("-host", default="127.0.0.1", help="bind address (default 127.0.0.1 = this machine only)")
    ap.add_argument("-AllowRemote", action="store_true",
                    help="required for any non-loopback -host; the GUI is then served over HTTPS")
    ap.add_argument("-cert", help="PEM certificate for HTTPS (default: auto-generated self-signed)")
    ap.add_argument("-key", help="PEM private key for -cert")
    ap.add_argument("-noBrowser", action="store_true", help="do not open a browser window")
    a = ap.parse_args(_normalize(argv))
    return serve(a.host, a.port, open_browser=not a.noBrowser, allow_remote=a.AllowRemote, cert=a.cert, key=a.key)


def cmd_mock(argv) -> int:
    from .mock import run_mock

    ap = argparse.ArgumentParser(prog="hcitools mock", description="Run a mock Prism Central for demos/tests")
    ap.add_argument("-port", type=int, default=9440)
    ap.add_argument("-api", default="v4", choices=["v4", "v3", "v2"], help="which API generation to emulate")
    ap.add_argument("-vms", type=int, default=240)
    ap.add_argument("-clusters", type=int, default=3)
    a = ap.parse_args(_normalize(argv))
    run_mock(a.port, a.api, a.vms, a.clusters)
    return EXIT_OK


SUBCOMMANDS = {"gui": cmd_gui, "merge": cmd_merge, "encrypt": cmd_encrypt, "cred": cmd_cred, "trust": cmd_trust,
               "sendmail": cmd_sendmail,
               "mock": cmd_mock}


def main(argv: list[str] | None = None) -> int:
    if hasattr(os, "umask"):
        # Exports, diagnostics, settings and certificates are created readable by this user only
        # (Linux/macOS). On Windows, files inherit the folder's ACL - keep exports in a private folder.
        os.umask(0o077)
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        return cmd_gui([])
    if argv[0].lower() in SUBCOMMANDS:
        return SUBCOMMANDS[argv[0].lower()](argv[1:])
    args = export_parser().parse_args(_normalize(argv))
    logging.basicConfig(level=logging.DEBUG if args.debug else logging.WARNING,
                        format="%(levelname)s %(message)s")
    return run_export(args)
