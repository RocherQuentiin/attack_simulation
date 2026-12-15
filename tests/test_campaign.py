import sys
import types
import unittest
from unittest.mock import patch

from ui import campaign


class CampaignTests(unittest.TestCase):
    def test_target_validation_allows_loopback_and_rejects_external_host(self):
        self.assertEqual(
            campaign.validate_local_target("http://127.0.0.1:5000/"),
            "http://127.0.0.1:5000",
        )
        self.assertEqual(
            campaign.validate_local_target("https://[::1]:8443"),
            "https://[::1]:8443",
        )
        with self.assertRaises(ValueError):
            campaign.validate_local_target("https://example.com")

    def test_discovery_uses_the_crawler_result_contract(self):
        utils_module = types.ModuleType("utils")
        utils_module.__path__ = []
        crawler_module = types.ModuleType("utils.crawler")

        class FakeCrawler:
            def __init__(self, target):
                self.target = target

            def crawl(self):
                return {"pages": [self.target], "forms": [], "url_params": []}

        crawler_module.WebCrawler = FakeCrawler
        with patch.dict(
            sys.modules,
            {"utils": utils_module, "utils.crawler": crawler_module},
        ):
            result = campaign.discover_target(
                "http://127.0.0.1:5000", campaign.threading.Event()
            )

        self.assertEqual(result["pages"], ["http://127.0.0.1:5000"])
        self.assertEqual(result["cookies"], [])

    def test_campaign_accepts_any_number_of_module_results(self):
        module_name = "modules.test_module_for_campaign"
        module = types.ModuleType(module_name)
        module.run = lambda target, discovery: [
            {
                "author": "Membre 9",
                "attack_name": "Test",
                "owasp_category": "A00",
                "target": target,
                "status": "VULNERABLE",
                "severity": "HIGH",
                "payload": "test",
                "proof": "observed",
                "remediation": "fix",
            },
            {
                "author": "Membre 9",
                "attack_name": "Test 2",
                "owasp_category": "A00",
                "target": target,
                "status": "PROTECTED",
                "severity": "LOW",
                "payload": "",
                "proof": "safe",
                "remediation": "keep fix",
            },
            {
                "author": "Membre 9",
                "attack_name": "Test 3",
                "owasp_category": "A00",
                "target": target,
                "status": "VULNERABLE",
                "severity": "MEDIUM",
                "payload": "second",
                "proof": "another observation",
                "remediation": "fix it",
            },
            {
                "author": "Membre 9",
                "attack_name": "Test 4",
                "owasp_category": "A00",
                "target": target,
                "status": "PROTECTED",
                "severity": "LOW",
                "payload": "",
                "proof": "safe too",
                "remediation": "keep fix",
            },
        ]
        progress = []
        logs = []
        with patch.dict(sys.modules, {module_name: module}), patch.object(
            campaign, "MODULES", (("Membre 9", module_name, "Test module"),)
        ):
            findings = campaign.run_campaign(
                "http://127.0.0.1:5000",
                {"pages": [], "forms": [], "url_params": [], "cookies": []},
                campaign.threading.Event(),
                logs.append,
                progress.append,
            )

        self.assertEqual(len(findings), 4)
        self.assertEqual(findings[0]["status"], "VULNERABLE")
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assertEqual(progress[-1], 100)

    def test_missing_module_is_reported_as_failed(self):
        with patch.object(
            campaign,
            "MODULES",
            (("Membre 9", "modules.missing_for_campaign_test", "Missing"),),
        ):
            findings = campaign.run_campaign(
                "http://127.0.0.1:5000",
                {},
                campaign.threading.Event(),
                lambda message: None,
                lambda value: None,
            )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["status"], "FAILED")
        self.assertIn("non exécuté", findings[0]["proof"])


if __name__ == "__main__":
    unittest.main()
