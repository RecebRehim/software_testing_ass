"""Excel ingestion helpers for CyberInt alert exports."""

from __future__ import annotations

from pathlib import Path

from openpyxl import load_workbook

from checker import sanitize_domain

# Common column header names seen in CyberInt / analyst exports.
DOMAIN_HEADER_CANDIDATES = {
    "domain",
    "domains",
    "url",
    "urls",
    "hostname",
    "host",
    "fqdn",
    "indicator",
    "ioc",
    "value",
}


def _norm_header(value: object) -> str:
    return str(value or "").strip().lower()


def find_domain_column(headers: list[object]) -> int | None:
    normalized = [_norm_header(h) for h in headers]
    for i, name in enumerate(normalized):
        if name in DOMAIN_HEADER_CANDIDATES:
            return i
    # Fuzzy: header contains "domain"
    for i, name in enumerate(normalized):
        if "domain" in name:
            return i
    return None


def extract_domains_from_excel(
    path: str | Path,
    sheet_name: str | None = None,
    column: str | int | None = None,
) -> list[str]:
    """
    Pull unique sanitized domains from a CyberInt Excel export.

    column:
      - None  → auto-detect from header
      - str   → header name
      - int   → 0-based column index (no header required)
    """
    wb = load_workbook(filename=str(path), read_only=True, data_only=True)
    ws = wb[sheet_name] if sheet_name else wb.active

    rows = ws.iter_rows(values_only=True)
    try:
        first = next(rows)
    except StopIteration:
        wb.close()
        return []

    col_idx: int | None
    data_rows = rows

    if isinstance(column, int):
        col_idx = column
        # Treat first row as data unless it looks like a header matching that col.
        first_cell = first[col_idx] if col_idx < len(first) else None
        if sanitize_domain(str(first_cell or "")):
            # Re-include first row as data by chaining
            def _chain():
                yield first
                yield from rows

            data_rows = _chain()
        else:
            data_rows = rows
    else:
        headers = list(first)
        if isinstance(column, str):
            wanted = column.strip().lower()
            col_idx = next(
                (i for i, h in enumerate(headers) if _norm_header(h) == wanted),
                None,
            )
            if col_idx is None:
                wb.close()
                raise ValueError(f"Column header not found: {column!r}")
        else:
            col_idx = find_domain_column(headers)
            if col_idx is None:
                wb.close()
                raise ValueError(
                    "Could not auto-detect a domain column. "
                    f"Headers={headers!r}. Pass column= explicitly."
                )

    domains: list[str] = []
    seen: set[str] = set()
    for row in data_rows:
        if not row or col_idx >= len(row):
            continue
        domain = sanitize_domain(str(row[col_idx] or ""))
        if domain and domain not in seen:
            seen.add(domain)
            domains.append(domain)

    wb.close()
    return domains


def write_domains_txt(domains: list[str], path: str | Path) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for d in domains:
            f.write(d + "\n")
