# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Exporters: xlsx (one sheet per tab), csv (one file per tab), html (self-contained viewer), json."""

from __future__ import annotations

import csv
import datetime as dt
import json
from importlib import resources
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from . import DISCLAIMER, TOOL_NAME, __version__
from .safe import csv_safe, defuse_worksheet
from .tabs import TAB_DESCRIPTIONS, Tab, db_name

HEADER_FILL = PatternFill("solid", fgColor="1F4E79")
HEADER_FONT = Font(bold=True, color="FFFFFF")
SEV_FILL = {"Critical": PatternFill("solid", fgColor="F8D7DA"),
            "Warning": PatternFill("solid", fgColor="FFF3CD"),
            "Info": PatternFill("solid", fgColor="E7F1FB")}


def _headers(tab: Tab, db_columns: bool) -> list[str]:
    return [db_name(c) for c in tab.columns] if db_columns else list(tab.columns)


def _cell(v: Any) -> Any:
    if isinstance(v, (list, tuple, set)):
        return ", ".join(str(x) for x in v)
    if isinstance(v, dict):
        return json.dumps(v, default=str)
    return v


def default_filename(source: dict, ext: str) -> str:
    stamp = (source.get("collected_at") or dt.datetime.now()).strftime("%Y%m%d-%H%M%S")
    server = str(source.get("server") or "prism").replace(":", "_").replace("/", "_")
    return f"HCITools_{server}_{stamp}.{ext}"


def metadata_rows(source: dict, extra: dict | None = None) -> list[tuple[str, Any]]:
    rows = [
        ("Tool", TOOL_NAME), ("Version", __version__),
        ("xlsx creation datetime", dt.datetime.now().replace(microsecond=0)),
        ("Server", source.get("server")), ("Prism name", source.get("pc_name")),
        ("Prism version", source.get("pc_version")), ("API", source.get("api")),
        ("Collected (UTC)", source.get("collected_at")),
        ("Disclaimer", DISCLAIMER),
    ]
    if source.get("anonymized"):
        rows.append(("Anonymized", source["anonymized"]))
    for k, v in (extra or {}).items():
        rows.append((k, v))
    return rows


# --------------------------------------------------------------------- xlsx
def write_xlsx(tabs: dict[str, Tab], path: str | Path, source: dict, db_columns: bool = False,
               errors: list[dict] | None = None) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    wb = Workbook()
    wb.remove(wb.active)
    for name, tab in tabs.items():
        ws = wb.create_sheet(title=name[:31])
        headers = _headers(tab, db_columns)
        ws.append(headers)
        for row in tab.rows:
            ws.append([_cell(v) for v in row])
        defuse_worksheet(ws)  # never let Prism-controlled text become an Excel formula
        for i, h in enumerate(headers, 1):
            c = ws.cell(row=1, column=i)
            c.fill, c.font = HEADER_FILL, HEADER_FONT
            c.alignment = Alignment(vertical="center")
            sample = [len(str(h))] + [len(str(r[i - 1])) for r in tab.rows[:200] if r[i - 1] is not None]
            ws.column_dimensions[get_column_letter(i)].width = min(max(sample) + 2, 60)
        # RVTools locks the header row and first column and puts a filter on every column
        ws.freeze_panes = "B2"
        if headers:
            ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{max(len(tab.rows) + 1, 1)}"
        for row in ws.iter_rows(min_row=2):
            for c in row:
                if isinstance(c.value, dt.datetime):
                    c.number_format = "yyyy-mm-dd hh:mm"
        if name == "vHealth" and "Severity" in tab.columns:
            sev_idx = tab.columns.index("Severity")
            for r_i, r in enumerate(tab.rows, 2):
                fill = SEV_FILL.get(r[sev_idx])
                if fill:
                    for c_i in range(1, len(headers) + 1):
                        ws.cell(row=r_i, column=c_i).fill = fill
    meta = wb.create_sheet("vMetaData")
    meta.append(["Name", "Value"])
    for k, v in metadata_rows(source, {"Tabs": ", ".join(tabs.keys())}):
        meta.append([k, _cell(v)])
    for e in errors or []:
        meta.append([f"Warning: {e['step']}", e["error"][:500]])
    defuse_worksheet(meta)
    for c in meta[1]:
        c.fill, c.font = HEADER_FILL, HEADER_FONT
    meta.column_dimensions["A"].width = 32
    meta.column_dimensions["B"].width = 90
    wb.save(path)
    return path


# ---------------------------------------------------------------------- csv
def write_csv(tabs: dict[str, Tab], directory: str | Path, prefix: str = "HCITools_tab",
              db_columns: bool = False) -> list[Path]:
    """One CSV per tab, named like RVTools' ExportAll2csv (RVTools_tabvInfo.csv -> HCITools_tabvInfo.csv)."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    out = []
    for name, tab in tabs.items():
        p = directory / f"{prefix}{name}.csv"
        with p.open("w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(_headers(tab, db_columns))
            for row in tab.rows:
                w.writerow(["" if v is None else (v.strftime("%Y-%m-%d %H:%M:%S") if isinstance(v, dt.datetime)
                                                  else csv_safe(_cell(v))) for v in row])
        out.append(p)
    return out


# --------------------------------------------------------------- json/html
def _jsonable(v: Any) -> Any:
    if isinstance(v, dt.datetime):
        return v.strftime("%Y-%m-%d %H:%M")
    if isinstance(v, (list, tuple, set)):
        return ", ".join(str(x) for x in v)
    return v


def tabs_payload(tabs: dict[str, Tab], source: dict, errors: list[dict] | None = None) -> dict:
    return {
        "tool": f"{TOOL_NAME} {__version__}",
        "disclaimer": DISCLAIMER,
        "source": {k: _jsonable(v) for k, v in source.items()},
        "errors": errors or [],
        "tabs": [
            {"name": n, "description": TAB_DESCRIPTIONS.get(n, ""), "columns": t.columns,
             "rows": [[_jsonable(v) for v in r] for r in t.rows]}
            for n, t in tabs.items()
        ],
    }


def write_json(tabs: dict[str, Tab], path: str | Path, source: dict, inventory: dict | None = None,
               errors: list[dict] | None = None) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = tabs_payload(tabs, source, errors)
    if inventory is not None:
        payload["inventory"] = inventory
    path.write_text(json.dumps(payload, default=str, indent=1))
    return path


def viewer_template() -> str:
    return resources.files("hcitools.gui").joinpath("viewer.html").read_text(encoding="utf-8")


def write_html(tabs: dict[str, Tab], path: str | Path, source: dict, errors: list[dict] | None = None) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(tabs_payload(tabs, source, errors), default=str).replace("</", "<\\/")
    html = viewer_template().replace("/*__HCI_DATA__*/null", data)
    path.write_text(html, encoding="utf-8")
    return path
