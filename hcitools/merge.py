# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""Merge several HCITools (or RVTools) xlsx exports into one workbook.

Equivalent of RVToolsMergeExcelFiles.exe: sheets with the same name are
concatenated; columns are unioned by header name so exports from different
tool versions still line up. A "Source file" column is appended.
"""

from __future__ import annotations

from pathlib import Path

from openpyxl import Workbook, load_workbook
from openpyxl.utils import get_column_letter

from .export import HEADER_FILL, HEADER_FONT
from .safe import defuse_worksheet


def merge_xlsx(inputs: list[str | Path], output: str | Path, add_source_column: bool = True,
               progress=print) -> Path:
    import openpyxl.xml

    if not openpyxl.xml.DEFUSEDXML:  # fail closed: never parse untrusted XML without XML-bomb/XXE protection
        raise RuntimeError("defusedxml is required to merge workbooks safely (pip install defusedxml)")
    sheets: dict[str, dict] = {}  # name -> {"cols": [..], "rows": [dict]}
    order: list[str] = []
    for f in inputs:
        f = Path(f)
        progress(f"Reading {f}")
        wb = load_workbook(f, read_only=True, data_only=True)
        for ws in wb.worksheets:
            it = ws.iter_rows(values_only=True)
            try:
                header = [str(h) if h is not None else "" for h in next(it)]
            except StopIteration:
                continue
            s = sheets.setdefault(ws.title, {"cols": [], "rows": []})
            if ws.title not in order:
                order.append(ws.title)
            for h in header:
                if h and h not in s["cols"]:
                    s["cols"].append(h)
            for row in it:
                if row is None or all(v is None for v in row):
                    continue
                d = {header[i]: row[i] for i in range(min(len(header), len(row))) if header[i]}
                if add_source_column:
                    d["Source file"] = f.name
                s["rows"].append(d)
        wb.close()

    out = Workbook()
    out.remove(out.active)
    for name in order:
        s = sheets[name]
        cols = s["cols"] + (["Source file"] if add_source_column else [])
        ws = out.create_sheet(name)
        ws.append(cols)
        for d in s["rows"]:
            ws.append([d.get(c) for c in cols])
        defuse_worksheet(ws)  # inputs may be third-party workbooks; never re-create formulas
        for i in range(1, len(cols) + 1):
            c = ws.cell(row=1, column=i)
            c.fill, c.font = HEADER_FILL, HEADER_FONT
            ws.column_dimensions[get_column_letter(i)].width = min(max(len(str(cols[i - 1])) + 2, 12), 45)
        ws.freeze_panes = "B2"
        if cols:
            ws.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{len(s['rows']) + 1}"
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    out.save(output)
    progress(f"Merged {len(inputs)} files into {output}")
    return output
