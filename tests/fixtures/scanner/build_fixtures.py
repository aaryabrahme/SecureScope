"""Generate deterministic, fully fake labelled scanner test fixtures under tests/fixtures/scanner/."""

from __future__ import annotations

import json
from pathlib import Path

import openpyxl
from docx import Document

from scanner.validators import _VERHOEFF_D, _VERHOEFF_P, is_valid_aadhaar

_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)
FIXTURE_DIR = Path(__file__).resolve().parent


def make_verhoeff_number(prefix_11: str) -> str:
    """Append a valid Verhoeff check digit to an 11-digit string (test helper only)."""
    assert len(prefix_11) == 11 and prefix_11.isdigit()
    checksum = 0
    for idx, ch in enumerate(reversed(prefix_11)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[(idx + 1) % 8][int(ch)]]
    return f"{prefix_11}{_VERHOEFF_INV[checksum]}"


def format_spaced(digits: str) -> str:
    return f"{digits[:4]} {digits[4:8]} {digits[8:]}"


def format_hyphenated(digits: str) -> str:
    return f"{digits[:4]}-{digits[4:8]}-{digits[8:]}"


def _flip_last_digit(digits: str) -> str:
    return f"{digits[:-1]}{(int(digits[-1]) + 1) % 10}"


def _build_minimal_pdf(lines: list[str]) -> bytes:
    """Build a minimal valid single-page PDF with Helvetica text lines."""
    def _escape(text: str) -> str:
        return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    content_parts = ["BT", "/F1 11 Tf", "50 760 Td", "16 TL"]
    for idx, line in enumerate(lines):
        if idx > 0:
            content_parts.append("T*")
        content_parts.append(f"({_escape(line)}) Tj")
    content_parts.append("ET")
    stream = "\n".join(content_parts).encode("ascii")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        f"5 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream\nendobj\n",
    ]

    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(output))
        output.extend(obj)

    xref_pos = len(output)
    output.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))

    output.extend(
        (
            f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(output)


def _zero_counts() -> dict[str, int]:
    return {
        "EMAIL": 0,
        "PHONE": 0,
        "PAN": 0,
        "AADHAAR": 0,
        "PASSWORD_EXPOSURE": 0,
        "AWS_ACCESS_KEY": 0,
        "GITHUB_TOKEN": 0,
        "HIGH_ENTROPY_SECRET": 0,
    }


def build_all() -> None:
    FIXTURE_DIR.mkdir(parents=True, exist_ok=True)

    # Strictly made-up sequential/patterned Verhoeff-valid numbers (no real identities).
    a_txt_spaced = format_spaced(make_verhoeff_number("23456789012"))
    a_txt_hyphen = format_hyphenated(make_verhoeff_number("34567890123"))
    a_txt_plain = make_verhoeff_number("45678901234")
    a_txt_bad_checksum = format_spaced(_flip_last_digit(make_verhoeff_number("23456789012")))
    a_txt_bad_checksum_2 = _flip_last_digit(make_verhoeff_number("45678901234"))
    a_lead_zero = format_spaced(make_verhoeff_number("01234567890"))
    a_lead_one = format_spaced(make_verhoeff_number("12345678901"))
    a_uniform = "9999 9999 9999"
    # Non-Aadhaar order/tracking numbers starting 2-9 that pass Verhoeff by chance (intended FP traps).
    a_chance_fp_order = format_spaced(make_verhoeff_number("78451234567"))
    a_chance_fp_tracking = make_verhoeff_number("65432109876")

    a_csv_valid = format_spaced(make_verhoeff_number("56789012345"))
    a_csv_bad = format_spaced(_flip_last_digit(make_verhoeff_number("56789012345")))

    a_docx_table = format_spaced(make_verhoeff_number("67890123456"))
    a_docx_nested = format_hyphenated(make_verhoeff_number("78901234567"))
    a_docx_merged = make_verhoeff_number("89012345678")
    a_docx_bad = format_spaced(_flip_last_digit(make_verhoeff_number("67890123456")))

    a_xlsx_text = format_spaced(make_verhoeff_number("90123456789"))
    a_xlsx_int = int(make_verhoeff_number("24680135791"))
    a_xlsx_float = float(make_verhoeff_number("35791246802"))
    a_xlsx_bad = _flip_last_digit(make_verhoeff_number("90123456789"))
    a_xlsx_chance_fp_invoice = format_hyphenated(make_verhoeff_number("81234567890"))

    a_pdf_valid = format_spaced(make_verhoeff_number("23571113171"))
    a_pdf_bad = format_spaced(_flip_last_digit(make_verhoeff_number("23571113171")))

    # Sanity-check our generated fake numbers
    for valid_candidate in (
        a_txt_spaced,
        a_txt_hyphen,
        a_txt_plain,
        a_chance_fp_order,
        a_chance_fp_tracking,
        a_csv_valid,
        a_docx_table,
        a_docx_nested,
        a_docx_merged,
        a_xlsx_text,
        str(a_xlsx_int),
        str(int(a_xlsx_float)),
        a_xlsx_chance_fp_invoice,
        a_pdf_valid,
    ):
        assert is_valid_aadhaar(valid_candidate), f"Expected valid: {valid_candidate}"

    for invalid_candidate in (
        a_txt_bad_checksum,
        a_txt_bad_checksum_2,
        a_lead_zero,
        a_lead_one,
        a_uniform,
        a_csv_bad,
        a_docx_bad,
        a_xlsx_bad,
        a_pdf_bad,
    ):
        assert not is_valid_aadhaar(invalid_candidate), f"Expected invalid: {invalid_candidate}"

    fake_aws_valid = "AKIA0000000000FAKE01"
    fake_gh_valid = "ghp_0000FakeTokenForUnitTest000000000001"
    fake_secret_1 = "qW8zK3mP9xR2vT7nL4bY6dH1"
    fake_secret_2 = "vK9_mQ2-xP7nL4wR8zT1"

    # 1. TXT fixture: broad mix of valid values and traps for all 8 detectors
    txt_lines = [
        "# Synthetic test fixture - all values are fake",
        "email_valid: alice.demo@example.com",
        "email_valid_2: hr-team@fake-corp.example",
        "email_trap_incomplete: not-an-email@",
        "email_trap_no_tld: admin@localhost",
        "email_trap_asset: banner_v1@2x.png",
        "phone_valid: 9000000001",
        "phone_valid_2: 6000000004",
        "phone_trap_prefix5: 5000000001",
        "phone_trap_short: 900000001",
        "phone_trap_long: 90000000012",
        "pan_valid: ABCDE1234F",
        "pan_trap_lower: abcde1234f",
        "pan_trap_digits: ABCDE12345",
        f"aadhaar_valid_spaced: {a_txt_spaced}",
        f"aadhaar_valid_hyphen: {a_txt_hyphen}",
        f"aadhaar_valid_plain: {a_txt_plain}",
        f"aadhaar_trap_bad_checksum: {a_txt_bad_checksum}",
        f"aadhaar_trap_bad_checksum_plain: {a_txt_bad_checksum_2}",
        f"aadhaar_trap_lead_zero: {a_lead_zero}",
        f"aadhaar_trap_lead_one: {a_lead_one}",
        f"aadhaar_trap_uniform: {a_uniform}",
        "aadhaar_trap_mixed_sep: 2345 6789-0124",
        "aadhaar_trap_16digit: 2345678901249999",
        "aadhaar_trap_11digit: 23456789012",
        f"order_id_chance_verhoeff_trap: {a_chance_fp_order}",
        f"tracking_id_chance_verhoeff_trap: {a_chance_fp_tracking}",
        "password=DemoPass!99",
        "passwd: FakeSecret#42",
        "forgot_password: true",
        "password_policy: minimum 12 chars",
        f"aws_valid: {fake_aws_valid}",
        "aws_trap_short: AKIA0000000000SHORT",
        "aws_trap_prefix: BKIA0000000000FAKE01",
        f"gh_valid: {fake_gh_valid}",
        "gh_trap_short: ghp_0000FakeShortToken",
        "gh_trap_prefix: gho_0000FakeTokenForUnitTest000000000001",
        f"entropy_valid: {fake_secret_1}",
        "entropy_trap_url: https://example.com/api/v1/resources?filter=active&page=2",
        r"entropy_trap_path: C:\FakeApp\logs\service_output_2026.log",
        "entropy_trap_word: internationalization",
        "entropy_trap_camel: calculateSecurityScoreBreakdown",
        "entropy_trap_snake: high_entropy_secret_detector",
        "entropy_trap_short: aB3k9Lp2Qx",
    ]
    (FIXTURE_DIR / "pii_and_secrets_mixed.txt").write_text(
        "\n".join(txt_lines) + "\n", encoding="utf-8"
    )

    # 2. CSV fixture
    csv_lines = [
        "name,email,phone,pan,aadhaar_or_id,note",
        f"Fake One,one.demo@example.com,8000000002,ZYXWV9876A,{a_csv_valid},valid row",
        f"Fake Two,bad-email@,5111111111,abcd12345f,{a_csv_bad},all traps",
        "Fake Three,three.demo@example.test,7000000003,LMNOP4321Q,123456789012,bad checksum & lead 1",
    ]
    (FIXTURE_DIR / "employees_mixed.csv").write_text(
        "\n".join(csv_lines) + "\n", encoding="utf-8"
    )

    # 3. DOCX fixture: paragraphs + table + nested table + merged cells
    doc = Document()
    doc.add_paragraph("Fake HR Memo - synthetic data only")
    doc.add_paragraph("Contact: memo.owner@example.com")

    main_table = doc.add_table(rows=3, cols=2)
    main_table.cell(0, 0).text = "Field"
    main_table.cell(0, 1).text = "Value"
    main_table.cell(1, 0).text = "Valid Aadhaar"
    main_table.cell(1, 1).text = a_docx_table
    main_table.cell(2, 0).text = "Bad Checksum Trap"
    main_table.cell(2, 1).text = a_docx_bad

    # Horizontally merged cell (must emit only once)
    merged_table = doc.add_table(rows=2, cols=3)
    merged_cell = merged_table.cell(0, 0).merge(merged_table.cell(0, 2))
    merged_cell.text = f"Merged Aadhaar {a_docx_merged} | pwd=\"MockKey@2026\""
    # Cell hosting a nested table
    nested_host = merged_table.cell(1, 0)
    nested_host.text = "Nested section"
    nested = nested_host.add_table(rows=1, cols=2)
    nested.cell(0, 0).text = f"Nested Aadhaar {a_docx_nested}"
    nested.cell(0, 1).text = f"Nested Phone 9123456789"
    merged_table.cell(1, 1).text = f"PAN: QWERT5678Y"
    merged_table.cell(1, 2).text = f"Secret: {fake_secret_2}"

    doc.save(FIXTURE_DIR / "hr_tables_and_traps.docx")

    # 4. XLSX fixture: multiple sheets, text & numeric IDs, traps
    wb = openpyxl.Workbook()
    ws_summary = wb.active
    ws_summary.title = "Summary"
    ws_summary.append(["Employee", "Email", "Phone", "AadhaarText"])
    ws_summary.append(["Fake Alpha", "alpha.demo@example.com", 9876543210, a_xlsx_text])
    ws_summary.append(["Fake Beta", "beta.demo@example.com", 8765432109, a_xlsx_int])

    ws_details = wb.create_sheet("Details")
    ws_details.append(["NumericFloatAadhaar", "PAN", "Secret"])
    ws_details.append([a_xlsx_float, "ASDFG6789K", f"password=SheetPass!77"])
    ws_details.append([None, "   ", None])

    ws_traps = wb.create_sheet("Traps")
    ws_traps.append(["TrapType", "Value"])
    ws_traps.append(["BadChecksum", a_xlsx_bad])
    ws_traps.append(["LeadOneVerhoeff", a_lead_one])
    ws_traps.append(["InvoiceChanceFP", a_xlsx_chance_fp_invoice])
    ws_traps.append(["ShortPhone", 90000001])

    wb.save(FIXTURE_DIR / "finance_sheets_and_traps.xlsx")
    wb.close()

    # 5. Minimal valid PDF fixture
    pdf_bytes = _build_minimal_pdf(
        [
            "SecureScope Synthetic PDF Test Fixture",
            "Contact: pdf.demo@example.com",
            "PAN: PLKJH2468Z",
            f"Aadhaar: {a_pdf_valid}",
            f"BadChecksumTrap: {a_pdf_bad}",
            f"LeadZeroTrap: {a_lead_zero}",
        ]
    )
    (FIXTURE_DIR / "summary_and_traps.pdf").write_bytes(pdf_bytes)

    # Label manifest (expected true counts per file per detector — traps intentionally excluded)
    txt_expected = _zero_counts()
    txt_expected.update(
        {
            "EMAIL": 2,
            "PHONE": 2,
            "PAN": 1,
            "AADHAAR": 3,
            "PASSWORD_EXPOSURE": 2,
            "AWS_ACCESS_KEY": 1,
            "GITHUB_TOKEN": 1,
            "HIGH_ENTROPY_SECRET": 1,
        }
    )

    csv_expected = _zero_counts()
    csv_expected.update(
        {
            "EMAIL": 2,
            "PHONE": 2,
            "PAN": 2,
            "AADHAAR": 1,
        }
    )

    docx_expected = _zero_counts()
    docx_expected.update(
        {
            "EMAIL": 1,
            "PHONE": 1,
            "PAN": 1,
            "AADHAAR": 3,
            "PASSWORD_EXPOSURE": 1,
            "HIGH_ENTROPY_SECRET": 1,
        }
    )

    xlsx_expected = _zero_counts()
    xlsx_expected.update(
        {
            "EMAIL": 2,
            "PHONE": 2,
            "PAN": 1,
            "AADHAAR": 3,
            "PASSWORD_EXPOSURE": 1,
        }
    )

    pdf_expected = _zero_counts()
    pdf_expected.update(
        {
            "EMAIL": 1,
            "PAN": 1,
            "AADHAAR": 1,
        }
    )

    manifest = {
        "description": "Strictly made-up labelled scanner test fixtures with valid values and traps.",
        "files": {
            "pii_and_secrets_mixed.txt": {
                "expected_counts": txt_expected,
                "traps": [
                    "incomplete email (not-an-email@), localhost email (admin@localhost), asset string (banner_v1@2x.png)",
                    "phone prefix 5, 9-digit phone, 11-digit phone",
                    "lowercase PAN, PAN ending in digit",
                    "2 invalid-checksum 12-digit numbers, leading-0 Verhoeff-passing, leading-1 Verhoeff-passing, uniform 9999 9999 9999, mixed separator, 16-digit, 11-digit",
                    "2 non-Aadhaar 12-digit IDs starting 2-9 that pass Verhoeff by chance (order_id, tracking_id)",
                    "forgot_password: true (known regex quirk without leading word boundary), password_policy note",
                    "short AWS key, wrong-prefix AWS key",
                    "short GitHub token, gho_ prefix token",
                    "URL, Windows path, long word, camelCase, snake_case, short high-entropy string",
                ],
            },
            "employees_mixed.csv": {
                "expected_counts": csv_expected,
                "traps": [
                    "incomplete email, prefix-5 phone, lowercase PAN, invalid-checksum Aadhaar, leading-1 failing 123456789012",
                ],
            },
            "hr_tables_and_traps.docx": {
                "expected_counts": docx_expected,
                "traps": [
                    "invalid-checksum Aadhaar in table cell",
                    "horizontally merged cell must emit each finding only once",
                    "nested table cell Aadhaar and phone must both be detected",
                ],
            },
            "finance_sheets_and_traps.xlsx": {
                "expected_counts": xlsx_expected,
                "traps": [
                    "invalid-checksum Aadhaar on Traps sheet",
                    "leading-1 Verhoeff-passing 12-digit number on Traps sheet",
                    "hyphenated non-Aadhaar invoice ID starting 8 that passes Verhoeff by chance",
                    "8-digit phone trap",
                ],
            },
            "summary_and_traps.pdf": {
                "expected_counts": pdf_expected,
                "traps": [
                    "invalid-checksum Aadhaar",
                    "leading-0 Verhoeff-passing 12-digit number",
                ],
            },
        },
        # Store raw fake tokens only as verification list for leak checks in tests (never real data).
        "raw_values_must_not_leak": [
            "alice.demo@example.com",
            "hr-team@fake-corp.example",
            "one.demo@example.com",
            "three.demo@example.test",
            "memo.owner@example.com",
            "alpha.demo@example.com",
            "beta.demo@example.com",
            "pdf.demo@example.com",
            "9000000001",
            "6000000004",
            "8000000002",
            "7000000003",
            "9123456789",
            "9876543210",
            "8765432109",
            "ABCDE1234F",
            "ZYXWV9876A",
            "LMNOP4321Q",
            "QWERT5678Y",
            "ASDFG6789K",
            "PLKJH2468Z",
            a_txt_spaced,
            a_txt_hyphen,
            a_txt_plain,
            a_csv_valid,
            a_docx_table,
            a_docx_nested,
            a_docx_merged,
            a_xlsx_text,
            str(a_xlsx_int),
            str(int(a_xlsx_float)),
            a_pdf_valid,
            "DemoPass!99",
            "FakeSecret#42",
            "MockKey@2026",
            "SheetPass!77",
            fake_aws_valid,
            fake_gh_valid,
            fake_secret_1,
            fake_secret_2,
        ],
    }

    (FIXTURE_DIR / "labels.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Built {len(manifest['files'])} labelled fixtures in {FIXTURE_DIR}")


if __name__ == "__main__":
    build_all()
