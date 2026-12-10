# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Build a single-file executable (HCITools.exe on Windows) with PyInstaller.

    pip install --require-hashes --no-deps -r requirements/ci.lock
    pip install --no-deps --no-build-isolation .
    python build_exe.py

Run it on the target OS: PyInstaller does not cross-compile. Double-clicking the
result opens the GUI; with arguments it behaves exactly like the `hcitools` CLI.
CI (.github/workflows/build.yml) uses this same script.
"""

import os

import PyInstaller.__main__

SEP = ";" if os.name == "nt" else ":"

PyInstaller.__main__.run([
    "hcitools/__main__.py",
    "--name", "HCITools",
    "--onefile",
    "--console",
    "--clean",
    "--noconfirm",
    "--add-data", f"hcitools/gui/viewer.html{SEP}hcitools/gui",
    "--collect-submodules", "hcitools",
    "--hidden-import", "cryptography.fernet",
    # keyring discovers its OS backends through package entry points and submodules
    "--collect-submodules", "keyring",
    "--copy-metadata", "keyring",
    # openpyxl only protects against XML attacks when defusedxml is importable
    "--collect-submodules", "defusedxml",
])
