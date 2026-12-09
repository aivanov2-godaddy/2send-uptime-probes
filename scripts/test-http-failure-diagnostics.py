from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


SCRIPT = Path(__file__).with_name("describe-http-failure.py")
WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "staging-uptime.yml"
SPEC = importlib.util.spec_from_file_location("describe_http_failure", SCRIPT)
DIAGNOSTICS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DIAGNOSTICS)


class HttpFailureDiagnosticsTest(unittest.TestCase):
    def test_reports_useful_proxy_metadata_and_challenge_markers(self):
        output = DIAGNOSTICS.summarize(
            "HTTP/2 403\r\n"
            "server: cloudflare\r\n"
            "cf-ray: abc123-SOF\r\n"
            "cf-cache-status: DYNAMIC\r\n"
            "content-type: text/html; charset=UTF-8\r\n",
            "<html><title>Attention Required</title><p>Error 1020</p></html>",
        )

        self.assertIn("Response status: HTTP 403", output)
        self.assertIn("Response server: cloudflare", output)
        self.assertIn("Response cf-ray: abc123-SOF", output)
        self.assertIn("Response body error code: 1020", output)
        self.assertIn("Response body contains an access-denied or challenge marker.", output)

    def test_redacts_query_strings_and_ignores_credentials_and_unapproved_headers(self):
        output = DIAGNOSTICS.summarize(
            "HTTP/1.1 403 Forbidden\r\n"
            "location: https://example.test/blocked/path-secret?token=private#secret\r\n"
            "set-cookie: session=private\r\n"
            "authorization: Bearer private\r\n"
            "x-request-id: req-123\r\n",
            "raw body includes private credential=do-not-log",
        )
        rendered = "\n".join(output)

        self.assertIn("Response location: https://example.test", rendered)
        self.assertIn("Response x-request-id: req-123", rendered)
        self.assertNotIn("path-secret", rendered)
        self.assertNotIn("token=private", rendered)
        self.assertNotIn("session=private", rendered)
        self.assertNotIn("Bearer private", rendered)
        self.assertNotIn("do-not-log", rendered)

    def test_detects_cloudflare_challenge_using_the_documented_response_header(self):
        output = DIAGNOSTICS.summarize(
            "HTTP/2 403 Forbidden\r\n"
            "cf-ray: abc123-SOF\r\n"
            "cf-mitigated: challenge\r\n",
            "<html><title>Temporary page</title></html>",
        )

        self.assertIn("Response cf-mitigated: challenge", output)
        self.assertIn("Response was intercepted by a Cloudflare Challenge Page.", output)

    def test_redirect_diagnostics_remove_url_userinfo(self):
        for authority, expected in (
            ("example.test:8443", "https://example.test:8443"),
            ("[2001:db8::1]:443", "https://[2001:db8::1]:443"),
        ):
            with self.subTest(authority=authority):
                location = "https://" + "private-user:private-password@" + authority + "/secret?token=private"
                rendered = "\n".join(DIAGNOSTICS.summarize("location: " + location, ""))
                self.assertIn("Response location: " + expected, rendered)
                for private in ("private-user", "private-password", "/secret", "token=private"):
                    self.assertNotIn(private, rendered)

    def test_extracts_cloudflare_error_code_without_logging_response_text(self):
        output = DIAGNOSTICS.summarize(
            "HTTP/2 403 Forbidden\r\n"
            "server: cloudflare\r\n"
            "cf-ray: abc123-SOF\r\n",
            "error code: 1010",
        )

        self.assertIn("Response body error code: 1010", output)
        self.assertEqual("Response body size: 16 bytes.", output[-1])
        self.assertEqual(5, len(output))

    def test_turnstile_script_url_is_not_mistaken_for_a_challenge_page(self):
        output = DIAGNOSTICS.summarize(
            "HTTP/2 200 OK\r\n"
            "server: cloudflare\r\n",
            '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>',
        )

        self.assertFalse(any("challenge marker" in line or "Challenge Page" in line for line in output))

    def test_staging_workflow_uses_a_descriptive_user_agent_for_every_request(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        curl_commands = [line for line in source.splitlines() if "$(curl " in line]

        self.assertEqual(6, len(curl_commands))
        self.assertTrue(all("--user-agent '2send-staging-uptime/1.0 (+https://2send.tools)'" in line for line in curl_commands))

    def test_homepage_probe_records_and_redacts_http_failure_before_exiting(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        probe = source.split("name: Verify HTTPS and expected noindex preview", 1)[1].split("name: Verify staging CSP", 1)[0]

        self.assertNotIn("curl --fail", probe)
        self.assertIn("--dump-header \"$headers_file\"", probe)
        self.assertIn("--output \"$page_file\"", probe)
        self.assertIn("python3 scripts/describe-http-failure.py \"$headers_file\" \"$page_file\"", probe)
        self.assertIn("curl_exit", probe)


if __name__ == "__main__":
    unittest.main()
