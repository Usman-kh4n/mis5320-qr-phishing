import sys
import tempfile
import unittest
from pathlib import Path

import fitz

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "src")
)

from scanner import assess_url, scan_pdf_bytes, make_html
from scan_case import create_case
from test_scanner import pdf_with_qr


class Week6Tests(unittest.TestCase):

    def test_multiple_pages(self):
        # Check that findings have the correct page numbers.
        with fitz.open() as combined:
            urls = [
                "https://example.org/guide",
                "http://example.org/help"
            ]

            for url in urls:
                with fitz.open(
                    stream=pdf_with_qr([url]),
                    filetype="pdf"
                ) as source:
                    combined.insert_pdf(source)

            data = combined.tobytes()

        report = scan_pdf_bytes(data)

        self.assertEqual(report["pages"], 2)
        self.assertEqual(report["qr_count"], 2)
        self.assertEqual(
            [item["page"] for item in report["findings"]],
            [1, 2]
        )

    def test_page_limit(self):
        # The prototype accepts no more than 12 pages.
        with fitz.open() as document:
            for _ in range(13):
                document.new_page()

            data = document.tobytes()

        with self.assertRaisesRegex(ValueError, "12-page"):
            scan_pdf_bytes(data)

    def test_encrypted_pdf(self):
        with fitz.open() as document:
            document.new_page()

            data = document.tobytes(
                encryption=fitz.PDF_ENCRYPT_AES_256,
                owner_pw="test-owner",
                user_pw="test-reader"
            )

        with self.assertRaisesRegex(ValueError, "Encrypted"):
            scan_pdf_bytes(data)

    def test_highest_case_risk(self):
        # A HIGH finding must determine the overall case risk.
        with tempfile.TemporaryDirectory() as folder:
            pdf = Path(folder) / "mixed.pdf"

            pdf.write_bytes(pdf_with_qr([
                "https://example.org/guide",
                "http://admin@example.org/login"
            ]))

            case = create_case(
                pdf, Path(folder) / "cases"
            )

            self.assertEqual(
                case["scan_report"]["qr_count"], 2
            )
            self.assertEqual(
                case["overall_risk"], "HIGH"
            )
            self.assertEqual(
                case["status"], "STATIC_COMPLETE"
            )

    def test_missing_file_is_recorded(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "cases"

            case = create_case(
                Path(folder) / "missing.pdf",
                output
            )

            self.assertEqual(
                case["overall_risk"], "UNVERIFIED"
            )
            self.assertEqual(
                case["status"], "INCOMPLETE"
            )
            self.assertIn("error", case)

            self.assertTrue(
                (output / f"{case['case_id']}.json").exists()
            )
            self.assertTrue(
                (output / "case_log.jsonl").exists()
            )

    def test_no_qr_case_remains_unverified(self):
        # A PDF without a decoded QR must not be marked LOW.
        with tempfile.TemporaryDirectory() as folder:
            pdf = Path(folder) / "no_qr.pdf"

            with fitz.open() as document:
                document.new_page()
                document.save(pdf)

            case = create_case(
                pdf, Path(folder) / "cases"
            )

            self.assertEqual(
                case["overall_risk"], "UNVERIFIED"
            )
            self.assertEqual(
                case["status"], "INCOMPLETE"
            )
            self.assertIn("reason", case)

    def test_payload_is_escaped_in_report(self):
        # QR content must appear as text in the HTML report.
        payload = '<script>alert("test")</script>'

        report = {
            "filename": "test.pdf",
            "sha256": "test",
            "pages": 1,
            "qr_count": 1,
            "elapsed_ms": 0,
            "findings": [{
                "page": 1,
                "payload": payload,
                "assessment": {
                    "risk": "REVIEW",
                    "action": "HOLD FOR REVIEW",
                    "reasons": ["Unrecognised payload"]
                }
            }]
        }

        output = make_html(report)

        self.assertNotIn("<script>", output)
        self.assertIn("&lt;script&gt;", output)

    def test_non_numeric_port_requires_review(self):
        result = assess_url(
            "https://example.org:invalid/guide"
        )

        self.assertEqual(result["risk"], "REVIEW")
        self.assertIn(
            "Malformed URL", result["reasons"]
        )

    def test_out_of_range_port_requires_review(self):
        result = assess_url(
            "https://example.org:99999/guide"
        )

        self.assertEqual(result["risk"], "REVIEW")
        self.assertIn(
            "Malformed URL", result["reasons"]
        )


if __name__ == "__main__":
    unittest.main()