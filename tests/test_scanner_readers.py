"""Unit tests for .xlsx scanning and DOCX table extraction."""

from __future__ import annotations

import openpyxl
from docx import Document

from scanner.readers import read_docx, read_file, read_xlsx
from scanner.scanner import SUPPORTED_EXTENSIONS, FileScanner


def test_file_scanner_discovers_xlsx(tmp_path):
    assert ".xlsx" in SUPPORTED_EXTENSIONS
    (tmp_path / "sheet.xlsx").write_bytes(b"placeholder")
    (tmp_path / "notes.txt").write_text("ok", encoding="utf-8")
    (tmp_path / "photo.jpg").write_bytes(b"ignored")

    discovered = [path.name for path in FileScanner(tmp_path).discover_files()]
    assert discovered == ["notes.txt", "sheet.xlsx"]


def test_read_xlsx_multi_sheet_and_numeric_formatting(tmp_path):
    xlsx_path = tmp_path / "multi.xlsx"
    wb = openpyxl.Workbook()
    ws1 = wb.active
    ws1.title = "First"
    ws1.append(["Name", "AadhaarInt", "AadhaarFloat", "Flag"])
    ws1.append(["Demo", 234567890124, 345678901238.0, True])
    ws1.append([None, "", None, None])

    ws2 = wb.create_sheet("Second")
    ws2.append(["Email", "demo@example.com"])
    ws2.append(["Rate", 12.5])
    wb.save(xlsx_path)
    wb.close()

    text = read_xlsx(xlsx_path)
    assert "234567890124" in text
    assert "345678901238" in text
    assert "345678901238.0" not in text
    assert "demo@example.com" in text
    assert "12.5" in text
    assert "True" in text
    # Sheet tab names are intentionally excluded (documented limitation)
    assert "First" not in text
    assert "Second" not in text


def test_read_xlsx_handles_empty_and_corrupt_files(tmp_path):
    empty_path = tmp_path / "empty.xlsx"
    wb = openpyxl.Workbook()
    wb.save(empty_path)
    wb.close()
    assert read_xlsx(empty_path) == ""

    corrupt_path = tmp_path / "corrupt.xlsx"
    corrupt_path.write_bytes(b"not a valid zip or xlsx workbook")
    assert read_file(corrupt_path) == ""


def test_read_docx_extracts_paragraphs_tables_nested_tables_and_dedups_merged_cells(tmp_path):
    docx_path = tmp_path / "tables.docx"
    doc = Document()
    doc.add_paragraph("Body line")

    # Header/footer intentionally excluded (documented limitation)
    doc.sections[0].header.paragraphs[0].text = "HEADER_ONLY_SENTINEL"
    doc.sections[0].footer.paragraphs[0].text = "FOOTER_ONLY_SENTINEL"

    table = doc.add_table(rows=2, cols=3)
    merged_h = table.cell(0, 0).merge(table.cell(0, 2))
    merged_h.text = "MERGED_HORIZONTAL_VALUE"

    # Vertical merge
    table.cell(1, 0).text = "NESTED_HOST"
    nested = table.cell(1, 0).add_table(rows=1, cols=1)
    nested.cell(0, 0).text = "NESTED_CELL_VALUE"

    table.cell(1, 1).text = "RIGHT_CELL"
    v_table = doc.add_table(rows=2, cols=1)
    merged_v = v_table.cell(0, 0).merge(v_table.cell(1, 0))
    merged_v.text = "MERGED_VERTICAL_VALUE"

    doc.save(docx_path)

    text = read_docx(docx_path)
    assert "Body line" in text
    assert text.count("MERGED_HORIZONTAL_VALUE") == 1
    assert text.count("MERGED_VERTICAL_VALUE") == 1
    assert "NESTED_HOST" in text
    assert "NESTED_CELL_VALUE" in text
    assert "RIGHT_CELL" in text
    assert "HEADER_ONLY_SENTINEL" not in text
    assert "FOOTER_ONLY_SENTINEL" not in text
