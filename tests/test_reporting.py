import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ui.reporting import write_reports


class ReportingTests(unittest.TestCase):
    def test_fallback_reports_include_counts_and_escape_html(self):
        discovery = {"pages": ["/"], "forms": [], "url_params": ["/?id=1"], "cookies": []}
        findings = [
            {
                "author": "Membre 1",
                "attack_name": "<script>",
                "owasp_category": "A07",
                "target": "http://127.0.0.1/",
                "status": "FAILED",
                "severity": "LOW",
                "payload": "",
                "proof": "<script>alert(1)</script>",
                "remediation": "Escape < output",
            }
        ]
        with tempfile.TemporaryDirectory() as output_dir, patch(
            "ui.reporting.importlib.import_module",
            side_effect=ModuleNotFoundError(name="utils.reporter"),
        ):
            html_path, json_path = write_reports(discovery, findings, output_dir)
            data = json.loads(Path(json_path).read_text(encoding="utf-8"))
            html_report = Path(html_path).read_text(encoding="utf-8")

        self.assertEqual(data["summary"]["pages"], 1)
        self.assertEqual(data["summary"]["by_status"]["FAILED"], 1)
        self.assertIn("&lt;script&gt;", html_report)
        self.assertNotIn("<script>alert(1)</script>", html_report)

    def test_uses_member_five_reporter_contract(self):
        reporter = type(
            "Reporter",
            (),
            {"generate_report": staticmethod(lambda discovery, findings, directory: ("a.html", "a.json"))},
        )
        with patch("ui.reporting.importlib.import_module", return_value=reporter):
            self.assertEqual(write_reports({}, [], "unused"), ("a.html", "a.json"))


if __name__ == "__main__":
    unittest.main()
