import unittest
from unittest.mock import patch

from modules.injection_attacker.core import InjectionAttacker


class InjectionReportingTests(unittest.TestCase):
    def test_keeps_findings_for_each_discovered_endpoint(self):
        points = [
            {
                "url": "http://127.0.0.1:5000/search",
                "method": "GET",
                "param": "q",
                "extra_data": {},
            },
            {
                "url": "http://127.0.0.1:5000/filter",
                "method": "GET",
                "param": "category",
                "extra_data": {},
            },
        ]

        def record_sqli(attacker, point):
            attacker._record(
                attack_name=f"SQL Injection Error-Based (GET '{point['param']}')",
                owasp_category="A03:2021 - Injection",
                target=point["url"],
                status="VULNERABLE",
                severity="HIGH",
                payload="'",
                proof="Synthetic test observation",
                remediation="Use parameterized queries.",
            )

        with patch(
            "modules.injection_attacker.core.extract_injection_points",
            return_value=points,
        ), patch("modules.injection_attacker.core.test_sqli", side_effect=record_sqli), patch(
            "modules.injection_attacker.core.test_xss", return_value=False
        ), patch("modules.injection_attacker.core.test_ssti", return_value=False):
            with InjectionAttacker("http://127.0.0.1:5000") as attacker:
                findings = attacker.run_all()

        sql_findings = [
            finding for finding in findings if "SQL Injection" in finding["attack_name"]
        ]
        self.assertEqual(len(sql_findings), 2)
        self.assertEqual(
            {finding["target"] for finding in sql_findings},
            {point["url"] for point in points},
        )
        self.assertEqual(len(findings), 3)

    def test_reports_categories_as_failed_when_no_injection_points_exist(self):
        with patch(
            "modules.injection_attacker.core.extract_injection_points",
            return_value=[],
        ):
            with InjectionAttacker("http://127.0.0.1:5000") as attacker:
                findings = attacker.run_all()

        self.assertEqual(len(findings), 2)
        self.assertTrue(all(finding["status"] == "FAILED" for finding in findings))


if __name__ == "__main__":
    unittest.main()
