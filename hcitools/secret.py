# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Secret handling: OS credential store, DPAPI-protected tokens, legacy tokens.

Preferred, in order of strength:

1. OS credential store via ``hcitools cred add`` (Windows Credential Manager,
   macOS Keychain, Linux Secret Service). Nothing secret ever appears in a script,
   a scheduled-task definition, shell history or the process list.
2. ``_HCIPWD2:`` tokens from ``hcitools encrypt`` on Windows: protected with DPAPI
   and bound to the Windows user account (and its password), like RVTools'
   encrypted passwords but with OS-grade key management.
3. ``_HCIPWD1:`` tokens: no longer created (since 2.3.2). Old ones are still read, with a warning,
   because the key derives from the machine ID and user name, so another user on the same machine
   can recover the password. On Linux/macOS ``hcitools encrypt`` refuses and points to the OS
   credential store instead.
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

PREFIX_V1 = "_HCIPWD1:"
PREFIX_V2 = "_HCIPWD2:"
PREFIX = PREFIX_V1  # backwards compatibility for imports
SERVICE = "HCITools"
_DPAPI_ENTROPY = b"HCITools credential v2"
_V1_SALT = b"hcitools-pwd-v1"


class SecretError(Exception):
    pass


# =================================================================== tokens
def is_token(value: str | None) -> bool:
    return bool(value) and value.startswith((PREFIX_V1, PREFIX_V2))


WEAK_TOKEN_ADVICE = (
    "save the password in this computer's password vault with "
    "'hcitools cred add -s <server> -u <user>' and leave -p out of your script")


def encrypt(password: str) -> str:
    """Return a DPAPI token (Windows only). Other systems have no per-user key to bind a token to."""
    if os.name == "nt":
        return PREFIX_V2 + base64.b64encode(_dpapi_protect(password.encode("utf-8"))).decode()
    raise SecretError("on Linux and macOS a password string could be turned back into the password by other "
                      "users of this computer, so HCITools no longer makes one - " + WEAK_TOKEN_ADVICE)


_warned_v1 = False


def decrypt(token: str) -> str:
    if not token:
        return token
    if token.startswith(PREFIX_V2):
        if os.name != "nt":
            raise SecretError("This password token was made with Windows DPAPI and only works for the same "
                              "Windows user that created it")
        try:
            return _dpapi_unprotect(base64.b64decode(token[len(PREFIX_V2):])).decode("utf-8")
        except OSError as exc:
            raise SecretError("Password token was created by another Windows user or on another machine - "
                              "re-run 'hcitools encrypt' as this user") from exc
    if token.startswith(PREFIX_V1):
        global _warned_v1
        if not _warned_v1:
            _warned_v1 = True
            warn("this _HCIPWD1 password string can be turned back into the password by other users of this "
                 "computer. It still works for now, but " + WEAK_TOKEN_ADVICE +
                 ". If other people use this computer, consider changing that password.")
        return _decrypt_v1(token)
    return token


# ----------------------------------------------------------- Windows DPAPI
def _dpapi_call(fn_name: str, data: bytes) -> bytes:
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):  # noqa: N801
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def blob(b: bytes):
        buf = ctypes.create_string_buffer(b, len(b))
        return DATA_BLOB(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    data_in, _keep1 = blob(data)
    entropy, _keep2 = blob(_DPAPI_ENTROPY)
    out = DATA_BLOB()
    CRYPTPROTECT_UI_FORBIDDEN = 0x1
    fn = getattr(crypt32, fn_name)
    if fn_name == "CryptProtectData":
        ok = fn(ctypes.byref(data_in), "HCITools", ctypes.byref(entropy), None, None,
                CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out))
    else:
        ok = fn(ctypes.byref(data_in), None, ctypes.byref(entropy), None, None,
                CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out))
    if not ok:
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


def _dpapi_protect(data: bytes) -> bytes:
    return _dpapi_call("CryptProtectData", data)


def _dpapi_unprotect(data: bytes) -> bytes:
    return _dpapi_call("CryptUnprotectData", data)


# ------------------------------------------------------- legacy v1 tokens
def _machine_id() -> str:
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            v = Path(p).read_text().strip()
            if v:
                return v
        except OSError:
            pass
    if os.name == "nt":
        try:
            import winreg  # type: ignore

            k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography")
            return winreg.QueryValueEx(k, "MachineGuid")[0]
        except Exception:  # noqa: BLE001
            pass
    if platform.system() == "Darwin":
        try:
            # fixed absolute command without user input
            out = subprocess.run(["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],  # nosec B603
                                 capture_output=True, text=True, timeout=5).stdout
            for line in out.splitlines():
                if "IOPlatformUUID" in line:
                    return line.split('"')[-2]
        except Exception:  # noqa: BLE001
            pass
    return platform.node()


def _v1_key() -> bytes:
    material = f"{_machine_id()}|{getpass.getuser()}".encode()
    raw = hashlib.pbkdf2_hmac("sha256", material, _V1_SALT, 200_000, dklen=32)
    return base64.urlsafe_b64encode(raw)


def _encrypt_v1(password: str) -> str:
    from cryptography.fernet import Fernet

    return PREFIX_V1 + Fernet(_v1_key()).encrypt(password.encode()).decode()


def _decrypt_v1(token: str) -> str:
    from cryptography.fernet import Fernet, InvalidToken

    try:
        return Fernet(_v1_key()).decrypt(token[len(PREFIX_V1):].encode()).decode()
    except InvalidToken as exc:
        raise SecretError("Encrypted password was created on another machine or by another user - "
                          "re-run 'hcitools encrypt' here") from exc


# ========================================================= credential store
def normalize_server(server: str) -> str:
    """'https://PC.lab:9440/' and 'pc.lab' map to the same credential entry."""
    s = server.strip().lower()
    for p in ("https://", "http://"):
        if s.startswith(p):
            s = s[len(p):]
    s = s.split("/")[0]
    if s.endswith(":9440"):
        s = s[: -len(":9440")]
    return s


def _index_path() -> Path:
    from .prefs import config_dir

    return config_dir() / "credentials.json"  # names only - never secrets


def _load_index() -> list[dict]:
    try:
        return json.loads(_index_path().read_text())
    except (OSError, ValueError):
        return []


def _save_index(items: list[dict]) -> None:
    p = _index_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(items, indent=2))


def _keyring():
    try:
        import keyring
    except ImportError as exc:  # pragma: no cover
        raise SecretError("The 'keyring' package is not installed (pip install keyring)") from exc
    return keyring


def _entry(server: str, user: str | None, apikey: bool) -> tuple[str, str]:
    srv = normalize_server(server)
    return (f"{SERVICE}:{srv}", "__apikey__" if apikey else (user or ""))


def store_available() -> tuple[bool, str]:
    try:
        kr = _keyring()
        backend = kr.get_keyring()
        name = type(backend).__name__
        ident = f"{type(backend).__module__}.{name}".lower()
        is_chainer = "chainer" in ident
        if is_chainer and not getattr(backend, "backends", None):
            ident += ".fail"
        if ".fail" in ident or ".null" in ident or ident.endswith("fail.keyring"):
            return False, ("No OS credential store is available here (headless Linux without Secret Service?). "
                           "Use HCITOOLS_API_KEY / HCITOOLS_PASSWORD from a root-only file instead.")
        return True, f"{type(backend).__module__}.{name}"
    except SecretError as exc:
        return False, str(exc)


def cred_set(server: str, user: str | None, secret: str, apikey: bool = False) -> None:
    kr = _keyring()
    svc, name = _entry(server, user, apikey)
    try:
        kr.set_password(svc, name, secret)
    except Exception as exc:  # noqa: BLE001
        raise SecretError(f"Could not write to the OS credential store: {exc}") from exc
    idx = [e for e in _load_index() if not (e["server"] == normalize_server(server) and e["user"] == name)]
    idx.append({"server": normalize_server(server), "user": name, "kind": "apikey" if apikey else "password"})
    _save_index(sorted(idx, key=lambda e: (e["server"], e["user"])))


def cred_get(server: str, user: str | None, apikey: bool = False) -> str | None:
    try:
        kr = _keyring()
        svc, name = _entry(server, user, apikey)
        return kr.get_password(svc, name)
    except Exception:  # noqa: BLE001 - no store / locked store: behave as "not found"
        return None


def cred_delete(server: str, user: str | None, apikey: bool = False) -> bool:
    kr = _keyring()
    svc, name = _entry(server, user, apikey)
    found = True
    try:
        kr.delete_password(svc, name)
    except Exception:  # noqa: BLE001
        found = False
    idx = _load_index()
    new = [e for e in idx if not (e["server"] == normalize_server(server) and e["user"] == name)]
    if len(new) != len(idx):
        _save_index(new)
        found = True
    return found


def cred_list() -> list[dict]:
    return _load_index()


def users_for(server: str) -> list[str]:
    srv = normalize_server(server)
    return [e["user"] for e in _load_index() if e["server"] == srv and e["kind"] == "password"]


def warn(msg: str) -> None:
    print(f"WARNING: {msg}", file=sys.stderr)
