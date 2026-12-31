from pathlib import Path
from typing import Callable

import openpyxl
import pandas as pd
import pypdf
from docx import Document
from docx.table import Table

from logger import logger

def read_txt(file_path: Path) -> str:
    """
    Read a text file and return its contents.
    """
    with open(file_path, "r", encoding="utf-8") as file:
        return file.read()


def read_csv(file_path: Path) -> str:
    """
    Read a CSV file and convert it into text.
    """
    dataframe = pd.read_csv(file_path)
    return dataframe.to_string()


def read_pdf(file_path: Path) -> str:
    """
    Extract text from a PDF file.
    """
    with open(file_path, "rb") as file:
        reader = pypdf.PdfReader(file)

        pages = [
            page.extract_text() or ""
            for page in reader.pages
        ]

    return "".join(pages)


def _format_cell_value(value: object) -> str:
    """Format an Excel cell value as clean text without numeric float suffixes."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value).strip()


def read_xlsx(file_path: Path) -> str:
    """
    Extract cell text from all worksheets of an XLSX workbook.

    Sheet tab names are intentionally excluded; formula cells without cached
    values are omitted because the workbook is opened with data_only=True.
    """
    workbook = openpyxl.load_workbook(file_path, read_only=True, data_only=True)
    try:
        lines: list[str] = []
        for sheet in workbook.worksheets:
            for row in sheet.iter_rows(values_only=True):
                values = [text for cell in row if (text := _format_cell_value(cell))]
                if values:
                    lines.append(" ".join(values))
        return "\n".join(lines)
    finally:
        workbook.close()


def _extract_table_lines(table: Table, seen_cells: set[object]) -> list[str]:
    """Extract DOCX table cell text recursively, deduplicating merged cells."""
    lines: list[str] = []
    for row in table.rows:
        for cell in row.cells:
            tc = cell._tc
            if tc in seen_cells:
                continue
            seen_cells.add(tc)
            for paragraph in cell.paragraphs:
                if paragraph.text:
                    lines.append(paragraph.text)
            for nested_table in cell.tables:
                lines.extend(_extract_table_lines(nested_table, seen_cells))
    return lines


def read_docx(file_path: Path) -> str:
    """
    Extract body paragraph and table text (including nested tables) from a DOCX file.

    Headers and footers are intentionally not extracted.
    """
    document = Document(file_path)

    lines = [
        paragraph.text
        for paragraph in document.paragraphs
        if paragraph.text
    ]

    seen_cells: set[object] = set()
    for table in document.tables:
        lines.extend(_extract_table_lines(table, seen_cells))

    return "\n".join(lines)


# -------------------------------------------------------------------
# Reader Registry
# -------------------------------------------------------------------

READERS: dict[str, Callable[[Path], str]] = {
    ".txt": read_txt,
    ".csv": read_csv,
    ".pdf": read_pdf,
    ".docx": read_docx,
    ".xlsx": read_xlsx,
}


def read_file(file_path: Path) -> str:
    """
    Read a file using the appropriate reader based on its extension.
    """

    extension = file_path.suffix.lower()

    reader = READERS.get(extension)

    if reader is None:
        logger.warning(
            "Unsupported file type: %s",
            extension
        )
        return ""

    try:
        return reader(file_path)

    except Exception as error:
        logger.error(
            "Failed to read '%s': %s",
            file_path.name,
            error
        )
        return ""
