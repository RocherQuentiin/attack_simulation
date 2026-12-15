import threading
import unittest
from unittest.mock import patch

from modules import auth_attacker


class AuthAttackerTests(unittest.TestCase):
    def test_target_validation_rejects_external_host(self):
        with self.assertRaises(ValueError):
            auth_attacker._validate_target("https://example.com")

    def test_password_form_is_discovered_from_crawler_contract(self):
        discovery = {
            "forms": [{
                "action": "http://127.0.0.1:5000/login",
                "method": "POST",
                "inputs": [
                    {"name": "username", "type": "text", "value": ""},
                    {"name": "password", "type": "password", "value": ""},
                ],
            }],
        }
        form = auth_attacker._find_password_form(discovery)
        self.assertIsNotNone(form)
        self.assertEqual(form["action"], "http://127.0.0.1:5000/login")

    def test_run_returns_exactly_two_findings(self):
        discovery = {
            "forms": [{
                "action": "http://127.0.0.1:5000/login",
                "method": "POST",
                "inputs": [
                    {"name": "username", "type": "text", "value": ""},
                    {"name": "password", "type": "password", "value": ""},
                ],
            }],
        }
        with patch.object(auth_attacker, "_credential_attack", return_value={
            "author": "Membre 2", "attack_name": "credential", "owasp_category": "A07",
            "target": "http://127.0.0.1:5000", "status": "FAILED", "severity": "LOW",
            "payload": "", "proof": "test", "remediation": "fix",
        }), patch.object(auth_attacker, "_basic_attack", return_value={
            "author": "Membre 2", "attack_name": "basic", "owasp_category": "A07",
            "target": "http://127.0.0.1:5000", "status": "FAILED", "severity": "LOW",
            "payload": "", "proof": "test", "remediation": "fix",
        }):
            findings = auth_attacker.run(
                "http://127.0.0.1:5000",
                discovery,
                threading.Event(),
                lambda message: None,
                lambda value: None,
            )
        self.assertEqual(len(findings), 2)


if __name__ == "__main__":
    unittest.main()
