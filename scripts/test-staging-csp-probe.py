from pathlib import Path
import shutil
import subprocess
import textwrap
import unittest


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/staging-uptime.yml"
SOURCE = WORKFLOW.read_text(encoding="utf-8")
START = SOURCE.index('          csp_transport_status=')
END = SOURCE.index("      - name: Verify status page", START)
CHECKS = textwrap.dedent(SOURCE[START:END])
GIT_BASH = Path("C:/Program Files/Git/bin/bash.exe")
BASH = str(GIT_BASH) if GIT_BASH.is_file() else shutil.which("bash")
NONCE = "script-src 'self' 'nonce-c3ludGhldGlj' https://challenges.cloudflare.com"


def headers(status=200, policies=(NONCE,), hsts=True):
    lines = [f"HTTP/2 {status}"]
    lines.extend("Content-Security-Policy: " + policy for policy in policies)
    if hsts:
        lines.append("Strict-Transport-Security: max-age=31536000")
    return "\r\n".join(lines) + "\r\n\r\n"


class StagingCspProbeTest(unittest.TestCase):
    def run_probe(self, response, succeeds, transport_status=200):
        self.assertIsNotNone(BASH, "Bash is required to exercise the actual workflow probe.")
        result = subprocess.run(
            [BASH, "-c", "set -euo pipefail\nheaders=\"$(cat; printf '\\n2send-final-status:" + str(transport_status) + "\\n')\"\n" + CHECKS],
            input=response.encode(), capture_output=True, timeout=5
        )
        self.assertEqual(result.returncode == 0, succeeds, result.stderr.decode())

    def test_accepts_one_nonce_policy_on_http_200(self):
        self.run_probe(headers(), True)

    def test_rejects_hash_only_policy(self):
        self.run_probe(headers(policies=("script-src 'self' 'sha256-c3ludGhldGlj'",)), False)

    def test_rejects_missing_or_multiple_policies(self):
        self.run_probe(headers(policies=()), False)
        self.run_probe(headers(policies=(NONCE, "script-src 'self'")), False)

    def test_requires_one_actual_nonce_script_directive(self):
        for policy in (
            NONCE + ", script-src 'none'",
            "script-src 'self' https://nonce-lookalike.example",
            "script-src 'none'; " + NONCE,
            NONCE + "; script-src-elem 'none'",
            NONCE + "; script-src-attr 'unsafe-inline'",
            "script-src 'self' 'nonce-' https://challenges.cloudflare.com",
        ):
            with self.subTest(policy=policy):
                self.run_probe(headers(policies=(policy,)), False)

    def test_rejects_redirect_and_http_failure(self):
        for status in (301, 302, 403, 503):
            with self.subTest(status=status):
                self.run_probe(headers(status=status), False)

    def test_does_not_accept_policy_from_interim_or_proxy_response(self):
        for prelude in (headers(status=103), headers().replace("HTTP/2 200", "HTTP/1.1 200 Connection established")):
            self.run_probe(prelude + headers(policies=()), False)

    def test_checks_only_final_response_policy(self):
        self.run_probe(headers(status=103) + headers(), True)

    def test_does_not_merge_trailers_into_final_headers(self):
        self.run_probe(headers(policies=()) + "Content-Security-Policy: " + NONCE + "\r\n", False)
        self.run_probe(headers(policies=()) + headers(), False)

    def test_requires_complete_final_response_headers(self):
        self.run_probe(headers().rstrip("\r\n"), False)
        self.run_probe(headers(status=103), False)

    def test_requires_curl_final_status_200(self):
        self.run_probe(headers(), False, transport_status=0)
        self.run_probe(headers(), False, transport_status=302)

    def test_requires_hsts_and_disallows_unsafe_scripts(self):
        self.run_probe(headers(hsts=False), False)
        for token in ("'unsafe-inline'", "'unsafe-eval'"):
            self.run_probe(headers(policies=(NONCE + " " + token,)), False)


if __name__ == "__main__":
    unittest.main()
