from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import unittest

from modules.config_session_attacker import run


class AuditHandler(BaseHTTPRequestHandler):
    requests_seen = []

    def do_GET(self):
        self.requests_seen.append(("GET", self.path))
        self.send_response(200)
        self.send_header("Set-Cookie", "session_id=private-value; Path=/")
        self.end_headers()

    def do_HEAD(self):
        self.requests_seen.append(("HEAD", self.path))
        self.send_response(200 if self.path == "/.env" else 404)
        self.end_headers()

    def log_message(self, format_string, *args):
        pass


class ConfigSessionAuditTests(unittest.TestCase):
    def setUp(self):
        AuditHandler.requests_seen = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), AuditHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.target = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_audits_cookies_and_sensitive_paths_without_getting_path_bodies(self):
        findings = run(self.target)

        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0]["status"], "VULNERABLE")
        self.assertIn("httponly", findings[0]["proof"])
        self.assertEqual(findings[1]["status"], "VULNERABLE")
        self.assertIn("/.env", findings[1]["proof"])
        self.assertNotIn("private-value", repr(findings))
        self.assertIn(("GET", "/"), AuditHandler.requests_seen)
        self.assertTrue(
            all(method == "HEAD" for method, path in AuditHandler.requests_seen if path != "/")
        )

    def test_rejects_non_loopback_target(self):
        with self.assertRaises(ValueError):
            run("https://example.com")

    def test_reports_session_lifecycle_as_unverified(self):
        class ProtectedHandler(AuditHandler):
            def do_HEAD(self):
                self.requests_seen.append(("HEAD", self.path))
                self.send_response(404)
                self.end_headers()

        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), ProtectedHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.target = f"http://127.0.0.1:{self.server.server_port}"

        findings = run(self.target)
        self.assertEqual(findings[0]["status"], "VULNERABLE")
        self.assertIn("rotation post-connexion", findings[0]["proof"])

    def test_redirect_is_not_reported_as_protected(self):
        class RedirectHandler(AuditHandler):
            def do_HEAD(self):
                self.requests_seen.append(("HEAD", self.path))
                self.send_response(302)
                self.end_headers()

        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.target = f"http://127.0.0.1:{self.server.server_port}"

        findings = run(self.target)
        self.assertEqual(findings[1]["status"], "FAILED")
        self.assertIn("non conclusives", findings[1]["proof"])


if __name__ == "__main__":
    unittest.main()
