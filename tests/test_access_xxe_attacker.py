import json
import tempfile
import unittest
from pathlib import Path
from threading import Event
from unittest.mock import patch

from demo_part4 import demo_discovery
from modules.access_xxe_attacker import run
from ui import campaign
from ui.reporting import write_reports


TARGET = "http://localhost/demo"


class Part4Tests(unittest.TestCase):
    def test_campaign_and_reports(self):
        data = demo_discovery()
        member = next(m for m in campaign.MODULES if m[0] == "Membre 4")
        logs, progress = [], []
        with patch.object(campaign, "MODULES", (member,)):
            rows = campaign.run_campaign(TARGET, data, Event(), logs.append, progress.append)
        self.assertEqual([r["status"] for r in rows], ["PROTECTED", "PROTECTED"])
        self.assertEqual(progress[-1], 100)
        self.assertTrue(logs)
        with tempfile.TemporaryDirectory() as folder:
            page, raw = write_reports(data, rows, folder)
            self.assertEqual(json.loads(Path(raw).read_text(encoding="utf-8"))["findings"], rows)
            self.assertIn("Membre 4", Path(page).read_text(encoding="utf-8"))

    def test_both_failures_recorded(self):
        data = demo_discovery(True)
        data["forms"][0]["part4_qa"].update(dtd_rejected=False, external_entity_resolved=True)
        rows = run(TARGET, data)
        self.assertEqual([r["status"] for r in rows], ["VULNERABLE", "VULNERABLE"])
        self.assertIn("/demo/documents", rows[0]["proof"])

    def test_no_proof_from_urls_or_http_status(self):
        data = {"pages": ["/profile", {"url": "/profile", "status": 200}],
                "forms": [{"action": "/xml"}]}
        self.assertEqual([r["status"] for r in run(TARGET, data)], ["FAILED", "FAILED"])

    def test_incomplete_or_inconsistent_evidence(self):
        data = demo_discovery()
        data["pages"].pop()
        data["forms"][0]["part4_qa"]["dtd_rejected"] = False
        self.assertEqual([r["status"] for r in run(TARGET, data)], ["FAILED", "FAILED"])

    def test_external_records_ignored_and_query_redacted(self):
        data = demo_discovery()
        data["pages"][0]["url"] += "?token=secret"
        data["pages"][1]["url"] = "http://localhost:9000/document"
        rows = run(TARGET, data)
        self.assertNotIn("secret", str(rows))
        self.assertEqual(rows[0]["status"], "FAILED")
        self.assertEqual([r["status"] for r in run("https://example.org", data)], ["FAILED"] * 2)

    def test_cancel_between_checks(self):
        stop = Event()
        rows = run(TARGET, demo_discovery(), stop, progress_callback=lambda value: stop.set())
        self.assertEqual([r["status"] for r in rows], ["PROTECTED", "FAILED"])
