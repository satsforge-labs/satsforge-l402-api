"""Deterministic bounded HTML table extraction for /v1/table-extract.

The extractor parses HTML with BeautifulSoup's standard-library parser, follows
thead/tbody/tfoot structure, expands colspan and rowspan into a bounded grid and
infers booleans and numbers from cell text without any model calls. Every
resource use (tables, rows, cells, columns, span sizes and text length) has a
hard cap so hostile markup cannot expand into an unbounded result.
"""

from __future__ import annotations

import re
from typing import Any

from bs4 import BeautifulSoup, Comment, Tag

TABLE_MAX_TABLES = 20
TABLE_DEFAULT_MAX_TABLES = 10
TABLE_MAX_SCAN_ROWS = 500
TABLE_MAX_ROWS = 200
TABLE_MAX_COLUMNS = 50
TABLE_MAX_CELLS = 5_000
TABLE_MAX_COLSPAN = 10
TABLE_MAX_ROWSPAN = 20
TABLE_MAX_CAPTION_CHARS = 500
TABLE_MAX_CELL_CHARS = 1_000

_NUMERIC_RE = re.compile(r"^[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?$")
_WHITESPACE_RE = re.compile(r"\s+")


def _clean_text(value: str, limit: int) -> str:
    text = "".join(
        ch if (ord(ch) >= 32 and ord(ch) != 127) else " " for ch in str(value or "")
    )
    text = _WHITESPACE_RE.sub(" ", text).strip()
    if len(text) > limit:
        return text[:limit].rstrip()
    return text


def _cell_text(cell: Tag, table: Tag) -> str:
    """Return sanitized text from a cell, excluding nested tables."""
    parts: list[str] = []
    for node in cell.find_all(string=True):
        if isinstance(node, Comment):
            continue
        parent = node.parent
        if isinstance(parent, Tag):
            nearest_table = parent.find_parent("table")
            if nearest_table is not None and nearest_table is not table:
                continue
        text = _clean_text(str(node), TABLE_MAX_CELL_CHARS)
        if text:
            parts.append(text)
    return _clean_text(" ".join(parts), TABLE_MAX_CELL_CHARS)


def _parse_span(value: Any, maximum: int) -> int:
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return 1
    if parsed < 1:
        return 1
    return min(parsed, maximum)


def _span_exceeds(value: Any, maximum: int) -> bool:
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return False
    return parsed > maximum


def _infer_cell_value(text: str) -> Any:
    if text == "":
        return ""
    lowered = text.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if len(text) <= 32 and _NUMERIC_RE.fullmatch(text):
        normalized = text.replace(",", "")
        digits = normalized.lstrip("+-")
        if "." in normalized:
            if len(digits.replace(".", "")) <= 18:
                try:
                    return float(normalized)
                except ValueError:
                    return text
        elif len(digits) <= 18:
            try:
                return int(normalized)
            except ValueError:
                return text
    return text


def _rows_for_table(table: Tag) -> list[Tag]:
    rows: list[Tag] = []
    for tr in table.find_all("tr"):
        if len(rows) >= TABLE_MAX_SCAN_ROWS:
            break
        if tr.find_parent("table") is table:
            rows.append(tr)
    return rows


def _section_of(row: Tag, table: Tag) -> str:
    parent = row.parent
    while parent is not None and parent is not table:
        if isinstance(parent, Tag) and parent.name in ("thead", "tbody", "tfoot"):
            return str(parent.name)
        parent = parent.parent
    return ""


def _row_cells(row: Tag, table: Tag) -> list[Tag]:
    cells: list[Tag] = []
    for child in row.children:
        if not isinstance(child, Tag):
            continue
        if child.name not in ("th", "td"):
            continue
        if child.find_parent("table") is not table:
            continue
        cells.append(child)
    return cells


def _build_grid(
    rows: list[Tag], table: Tag, *, is_header: bool, cell_budget: list[int]
) -> tuple[list[dict[int, Any]], bool]:
    """Expand rows into column-indexed cells with bounded colspan/rowspan."""
    grid: list[dict[int, Any]] = []
    occupied: set[tuple[int, int]] = set()
    truncated = False
    total_rows = len(rows)
    for row_index, row in enumerate(rows[:TABLE_MAX_SCAN_ROWS]):
        row_values: dict[int, Any] = {}
        column = 0
        for cell in _row_cells(row, table):
            if cell_budget[0] >= TABLE_MAX_CELLS:
                truncated = True
                break
            while (row_index, column) in occupied:
                column += 1
                if column >= TABLE_MAX_COLUMNS:
                    break
            if column >= TABLE_MAX_COLUMNS:
                truncated = True
                break
            if _span_exceeds(cell.get("colspan"), TABLE_MAX_COLSPAN):
                truncated = True
            colspan = _parse_span(cell.get("colspan"), TABLE_MAX_COLSPAN)
            remaining_rows = max(1, total_rows - row_index)
            rowspan_limit = min(TABLE_MAX_ROWSPAN, remaining_rows)
            if _span_exceeds(cell.get("rowspan"), rowspan_limit):
                truncated = True
            rowspan = _parse_span(cell.get("rowspan"), rowspan_limit)
            if column + colspan > TABLE_MAX_COLUMNS:
                colspan = max(1, TABLE_MAX_COLUMNS - column)
                truncated = True
            if rowspan > 1 and row_index + rowspan > TABLE_MAX_ROWS:
                truncated = True
            text = _cell_text(cell, table)
            value: Any = text if is_header else _infer_cell_value(text)
            cell_budget[0] += 1
            for offset in range(colspan):
                target_col = column + offset
                if offset == 0:
                    row_values[target_col] = value
                else:
                    row_values[target_col] = "" if is_header else None
                for extra_row in range(1, rowspan):
                    target_row = row_index + extra_row
                    if target_row >= TABLE_MAX_ROWS:
                        truncated = True
                        continue
                    occupied.add((target_row, target_col))
            column += colspan
        for occupied_col in range(TABLE_MAX_COLUMNS):
            if (row_index, occupied_col) in occupied and occupied_col not in row_values:
                row_values[occupied_col] = "" if is_header else None
        grid.append(row_values)
    return grid, truncated


def _grid_width(grid: list[dict[int, Any]]) -> int:
    width = 0
    for row in grid:
        for column in row:
            if column + 1 > width:
                width = column + 1
    return min(width, TABLE_MAX_COLUMNS)


def _normalize_headers(header_grid: list[dict[int, Any]], width: int) -> list[str]:
    headers: list[str] = []
    for column in range(width):
        parts: list[str] = []
        for row in header_grid:
            value = row.get(column, "")
            if not isinstance(value, str):
                value = str(value)
            value = value.strip()
            if value and value not in parts:
                parts.append(value)
        headers.append(" / ".join(parts))
    if not header_grid:
        headers = [f"column_{index + 1}" for index in range(width)]
    return headers


def _extract_one_table(table: Tag, index: int) -> dict[str, Any]:
    rows = _rows_for_table(table)
    thead_rows: list[Tag] = []
    body_rows: list[Tag] = []
    sectionless_rows: list[Tag] = []
    for row in rows:
        section = _section_of(row, table)
        if section == "thead":
            thead_rows.append(row)
        elif section in ("tbody", "tfoot"):
            body_rows.append(row)
        else:
            sectionless_rows.append(row)
    if not thead_rows and sectionless_rows:
        first_cells = _row_cells(sectionless_rows[0], table)
        if first_cells and all(cell.name == "th" for cell in first_cells):
            thead_rows.append(sectionless_rows[0])
            sectionless_rows = sectionless_rows[1:]
    body_rows.extend(sectionless_rows)

    cell_budget = [0]
    header_grid, header_truncated = _build_grid(
        thead_rows, table, is_header=True, cell_budget=cell_budget
    )
    body_grid, body_truncated = _build_grid(
        body_rows, table, is_header=False, cell_budget=cell_budget
    )
    width = min(TABLE_MAX_COLUMNS, max(_grid_width(header_grid), _grid_width(body_grid)))
    headers = _normalize_headers(header_grid, width)

    normalized_rows: list[list[Any]] = []
    for row in body_grid[:TABLE_MAX_ROWS]:
        normalized = [
            row.get(column, None) if column < width else None for column in range(width)
        ]
        normalized_rows.append(normalized)
    truncated = (
        header_truncated
        or body_truncated
        or len(body_rows) > TABLE_MAX_ROWS
        or len(rows) >= TABLE_MAX_SCAN_ROWS
        or len(body_grid) > TABLE_MAX_ROWS
    )

    caption_value: str | None = None
    caption = table.find("caption")
    if isinstance(caption, Tag) and caption.find_parent("table") is table:
        caption_text = _cell_text(caption, table)
        caption_value = caption_text[:TABLE_MAX_CAPTION_CHARS] if caption_text else None

    return {
        "index": index,
        "caption": caption_value,
        "headers": headers,
        "rows": normalized_rows,
        "row_count": len(normalized_rows),
        "column_count": width,
        "truncated": bool(truncated),
    }


def extract_tables(html: str, *, max_tables: int = TABLE_DEFAULT_MAX_TABLES) -> dict[str, Any]:
    """Extract deterministic bounded tables from HTML in document order."""
    limit = max(1, min(int(max_tables), TABLE_MAX_TABLES))
    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:
        return {"tables": [], "table_count": 0, "tables_truncated": False}
    for tag in soup.find_all(["script", "style", "noscript", "template"]):
        tag.decompose()
    all_tables = soup.find_all("table")
    selected = all_tables[:limit]
    tables = [
        _extract_one_table(table, index)
        for index, table in enumerate(selected, start=1)
        if isinstance(table, Tag)
    ]
    return {
        "tables": tables,
        "table_count": len(tables),
        "tables_truncated": len(all_tables) > limit,
    }
