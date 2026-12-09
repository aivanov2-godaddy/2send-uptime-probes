"""Static contract checks for the 2send.tools uptime probe workflows.

Ported from the deployment-gate checker in the private 2send-tools repository
when the probes moved here. Verifies that each workflow keeps its
schedule, permissions, branch/variable gates, HTTPS-only requests and content
assertions, then applies deliberate negative mutations and requires that every
one of them is rejected.
"""

from __future__ import annotations

from pathlib import Path
import re
import sys


WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"

PUBLIC_ROUTE_PROBE = (
    "for page in 'how-it-works/|How Transfers Will Work | 2send.tools' "
    "'pricing/|Plans and Pricing | 2send.tools' 'security/|Security | 2send.tools' "
    "'faq/|Frequently Asked Questions | 2send.tools' 'help/|Help Center | 2send.tools' "
    "'help/upload-limits/|Planned upload limits | 2send.tools Help' "
    "'terms/|Terms of Service Draft | 2send.tools' 'privacy/|Privacy Notice Draft | 2send.tools' "
    "'acceptable-use/|Acceptable Use Draft | 2send.tools' 'report-abuse/|Report Abuse | 2send.tools' "
    "'status/|Service Status | 2send.tools' 'contact/|Contact | 2send.tools' "
    "'send/|Send Files Preview | 2send.tools'; do"
)


def section_after_header(source: str, header: str) -> str | None:
    match = re.search(rf"(?m)^  {re.escape(header)}:\s*$", source)
    if match is None:
        return None

    next_header = re.search(r"(?m)^  [a-z0-9][a-z0-9-]*:\s*$", source[match.end() :])
    end = match.end() + next_header.start() if next_header else len(source)

    return source[match.start() : end]


def check_production_uptime_workflow(source: str) -> list[str]:
    errors = []
    production_job = section_after_header(source, "production-probe")

    if "schedule:" not in source or "cron: '*/15 * * * *'" not in source:
        errors.append("production uptime workflow must run every 15 minutes")
    if "workflow_dispatch:" not in source:
        errors.append("production uptime workflow must support manual dispatch")
    if "permissions:\n  contents: read" not in source:
        errors.append("production uptime workflow must use read-only repository permissions")
    if production_job is None:
        errors.append("production-probe job is missing")
        return errors

    if "if: github.ref == 'refs/heads/main'" not in production_job:
        errors.append("production-probe must run only for the main branch")
    if "timeout-minutes: 3" not in production_job:
        errors.append("production-probe must have a bounded job timeout")
    curl_commands = [line for line in production_job.splitlines() if "$(curl " in line]
    if not curl_commands or any('--user-agent "$UPTIME_USER_AGENT"' not in line for line in curl_commands):
        errors.append("production-probe must identify every monitor request")
    if production_job.count("--proto '=https' --proto-redir '=https'") < 2:
        errors.append("production-probe must keep homepage and feature requests plus redirects on HTTPS")

    for origin in ("https://2send.tools", "https://www.2send.tools"):
        if production_job.count(f"'{origin}'") < 2:
            errors.append(f"production-probe must check both homepage and features page for {origin}")

    ingress_start = production_job.find("      - name: Verify Cloudflare proxy ingress")
    ingress_end = production_job.find("      - name:", ingress_start + 1) if ingress_start >= 0 else -1
    ingress_step = production_job[ingress_start:ingress_end] if ingress_start >= 0 else ""
    if "'https://www.2send.tools'" not in ingress_step:
        errors.append("production-probe must verify Cloudflare ingress on the proxied www hostname")
    if "'https://2send.tools'" in ingress_step:
        errors.append("production-probe must not require Cloudflare ingress on the DNS-only apex hostname")
    if production_job.count('test "$status" = \'200\'') < 2:
        errors.append("production-probe must require HTTP 200 for homepage and features page")
    if production_job.count('name="robots" content="noindex, nofollow"') < 2:
        errors.append("production-probe must verify noindex on homepage and features page")

    for required_check in (
        "UPTIME_USER_AGENT: '2send-production-uptime/1.0 (+https://2send.tools)'",
        "uses: actions/checkout@v7",
        '--dump-header "$headers_file"',
        'if [[ "$curl_exit" != "0" || "$status" != "200" ]]; then',
        'python3 scripts/describe-http-failure.py "$headers_file" "$page_file"',
        "Verify Cloudflare proxy ingress",
        "grep -Eiq '^cf-ray:[[:space:]]*[^[:space:]]+'",
        "'https://2send.tools'",
        "'https://www.2send.tools'",
        "test \"$status\" = '200'",
        "<title>Large File Sharing Preview | 2send.tools</title>",
        'name="robots" content="noindex, nofollow"',
        '"$feature_origin/features/"',
        "<title>Features | 2send.tools</title>",
        "Direct transfers with presigned URLs",
        "short-lived presigned URLs for upload parts and recipient downloads",
        "The public preview does not accept or deliver files",
        "Verify production CSP remains hash-based",
        "csp-check=${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}",
        "grep -Eiq '^content-security-policy:.*script-src[^;]*sha256-'",
        "grep -Eiq '^strict-transport-security:.*max-age=31536000'",
        "grep -Eiq '^content-security-policy:.*script-src[^;]*(unsafe-inline|unsafe-eval)'",
        PUBLIC_ROUTE_PROBE,
        '"$origin/$route"',
        'grep -Fq "<title>$title</title>" "$page_file"',
        'name="robots" content="noindex, nofollow"',
    ):
        if required_check not in production_job:
            errors.append(f"production-probe is missing required check: {required_check}")

    return errors


def check_staging_uptime_workflow(source: str) -> list[str]:
    errors = []
    staging_job = section_after_header(source, "probe")

    if "schedule:" not in source or "cron: '*/15 * * * *'" not in source:
        errors.append("staging uptime workflow must run every 15 minutes")
    if "workflow_dispatch:" not in source:
        errors.append("staging uptime workflow must support manual dispatch")
    if "permissions:\n  contents: read" not in source:
        errors.append("staging uptime workflow must use read-only repository permissions")
    if staging_job is None:
        errors.append("staging uptime probe job is missing")
        return errors

    if "if: github.ref == 'refs/heads/main' && vars.STAGING_PROBE_ENABLED == 'true'" not in staging_job:
        errors.append("staging uptime probe must be gated to the main branch and STAGING_PROBE_ENABLED")
    if "timeout-minutes: 2" not in staging_job:
        errors.append("staging uptime probe must have a bounded job timeout")
    if staging_job.count("--proto '=https' --proto-redir '=https'") != 6:
        errors.append("all staging uptime requests must keep redirects on HTTPS")

    for required_check in (
        "Staging homepage returned 200 without a Cloudflare CF-Ray header.",
        "grep -Eiq '^cf-ray:[[:space:]]*[^[:space:]]+'",
        "STAGING_URL: https://staging.2send.tools/",
        "STAGING_STATUS_URL: https://staging.2send.tools/status",
        "STAGING_FEATURES_URL: https://staging.2send.tools/features",
        "STAGING_API_CONFIG_URL: https://staging.2send.tools/api/v1/config/public",
        "Verify staging CSP remains active",
        "csp-check=${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}",
        "'nonce-[A-Za-z0-9+/_-]+={0,2}'",
        '[[ "$csp_policy" != *,* ]]',
        'END { if (count != 1 || override) exit 1; print value }',
        'policy_count="$(grep -Eic \'^content-security-policy:\' <<<"$headers")"',
        '[[ "$policy_count" == 1 ]]',
        'END { if (!complete) exit 1; printf "%s", block }',
        '[[ "$csp_status" == 200 ]]',
        '[[ "$csp_transport_status" == 200 ]]',
        "grep -Eiq '^strict-transport-security:.*max-age=31536000'",
        "grep -Eiq '^content-security-policy:.*script-src[^;]*(unsafe-inline|unsafe-eval)'",
        PUBLIC_ROUTE_PROBE,
        '"$STAGING_ORIGIN/$route"',
        'grep -Fq "<title>$title</title>" "$page_file"',
        'name="robots" content="noindex, nofollow"',
        "test \"$status\" = \"200\"",
        "<title>Large File Sharing Preview | 2send.tools</title>",
        'name="robots" content="noindex, nofollow"',
        "<title>Service Status | 2send.tools</title>",
        "This page is an informational snapshot",
        "Transfers: unavailable in this preview",
        "<title>Features | 2send.tools</title>",
        "Direct transfers with presigned URLs",
        "short-lived presigned URLs for upload parts and recipient downloads",
        "The public preview does not accept or deliver files",
        "Staging public API config response is missing Cache-Control: no-store.",
        'if "cf-ray" not in headers:',
        "Staging public API config response did not pass through Cloudflare.",
        'if headers.get("strict-transport-security") != "max-age=31536000":',
        "Staging public API config response is missing the one-year HSTS policy.",
        'for key in ("transfers_enabled", "funded_continuations_enabled", "account_auth_enabled", "account_transfer_uploads_enabled"):',
    ):
        if required_check not in staging_job:
            errors.append(f"staging uptime probe is missing required check: {required_check}")

    return errors


def run_mutation_tests(uptime_workflow: str, staging_uptime_workflow: str) -> int:
    uptime_mutations = {
        "missing production monitor identity": uptime_workflow.replace('--user-agent "$UPTIME_USER_AGENT"', "", 1),
        "missing production failure diagnostics": uptime_workflow.replace(
            'python3 scripts/describe-http-failure.py "$headers_file" "$page_file"',
            "true",
        ),
        "unchecked production ingress HTTP status": uptime_workflow.replace(
            'if [[ "$curl_exit" != "0" || "$status" != "200" ]]; then',
            'if [[ "$curl_exit" != "0" ]]; then',
            1,
        ),
        "requires Cloudflare proxy on DNS-only apex": uptime_workflow.replace(
            "for origin in 'https://www.2send.tools'; do",
            "for origin in 'https://2send.tools' 'https://www.2send.tools'; do",
            1,
        ),
        "missing Cloudflare proxy check": uptime_workflow.replace(
            "grep -Eiq '^cf-ray:[[:space:]]*[^[:space:]]+'",
            "grep -Fq 'cf-ray'",
            1,
        ),
        "missing apex": uptime_workflow.replace("'https://2send.tools'", "'https://example.invalid'"),
        "missing www": uptime_workflow.replace("'https://www.2send.tools'", "'https://example.invalid'"),
        "wrong HTTP status": uptime_workflow.replace("test \"$status\" = '200'", "test \"$status\" = '404'"),
        "missing title": uptime_workflow.replace("<title>Large File Sharing Preview | 2send.tools</title>", "<title>wrong</title>", 1),
        "missing noindex": uptime_workflow.replace('name="robots" content="noindex, nofollow"', "robots-check-removed"),
        "wrong branch": uptime_workflow.replace("if: github.ref == 'refs/heads/main'", "if: github.ref == 'refs/heads/other'", 1),
        "missing schedule": uptime_workflow.replace("    - cron: '*/15 * * * *'", "    - cron: '0 0 * * *'", 1),
        "allows HTTP redirect": uptime_workflow.replace("--proto '=https' --proto-redir '=https'", "--proto '=https'"),
        "missing features route": uptime_workflow.replace('"$feature_origin/features/"', '"$feature_origin/missing/"', 1),
        "missing presigned feature content": uptime_workflow.replace("Direct transfers with presigned URLs", "feature-content-removed", 1),
        "missing help article route": uptime_workflow.replace("help/upload-limits/|Planned upload limits | 2send.tools Help", "help/missing/|Planned upload limits | 2send.tools Help", 1),
        "missing production CSP hash check": uptime_workflow.replace(
            "grep -Eiq '^content-security-policy:.*script-src[^;]*sha256-'",
            "grep -Fq 'content-security-policy'",
            1,
        ),
        "allows inline JavaScript in production CSP": uptime_workflow.replace(
            "(unsafe-inline|unsafe-eval)",
            "(unsafe-eval)",
            1,
        ),
    }
    for label, mutation in uptime_mutations.items():
        if mutation == uptime_workflow or not check_production_uptime_workflow(mutation):
            print(f"Production uptime checker did not reject mutation: {label}.")
            return 1

    staging_cloudflare_mutation = staging_uptime_workflow.replace(
        "grep -Eiq '^cf-ray:[[:space:]]*[^[:space:]]+'",
        "grep -Fq 'cf-ray'",
        1,
    )
    if staging_cloudflare_mutation == staging_uptime_workflow or not check_staging_uptime_workflow(staging_cloudflare_mutation):
        print("Staging uptime checker did not reject removal of the Cloudflare proxy check.")
        return 1

    staging_redirect_mutation = staging_uptime_workflow.replace(
        "--proto '=https' --proto-redir '=https'",
        "--proto '=https'",
        1,
    )
    if staging_redirect_mutation == staging_uptime_workflow or not check_staging_uptime_workflow(staging_redirect_mutation):
        print("Staging uptime checker did not reject redirects to HTTP.")
        return 1

    staging_features_mutation = staging_uptime_workflow.replace(
        "STAGING_FEATURES_URL: https://staging.2send.tools/features",
        "STAGING_FEATURES_URL: https://staging.2send.tools/missing",
        1,
    )
    if staging_features_mutation == staging_uptime_workflow or not check_staging_uptime_workflow(staging_features_mutation):
        print("Staging uptime checker did not reject a missing features route.")
        return 1

    staging_routes_mutation = staging_uptime_workflow.replace(
        "contact/|Contact | 2send.tools",
        "missing/|Contact | 2send.tools",
        1,
    )
    if staging_routes_mutation == staging_uptime_workflow or not check_staging_uptime_workflow(staging_routes_mutation):
        print("Staging uptime checker did not reject a missing contact route.")
        return 1

    staging_csp_mode_mutation = staging_uptime_workflow.replace(
        "'nonce-[A-Za-z0-9+/_-]+={0,2}'",
        "'sha256-[A-Za-z0-9+/=]+'",
        1,
    )
    if staging_csp_mode_mutation == staging_uptime_workflow or not check_staging_uptime_workflow(staging_csp_mode_mutation):
        print("Staging uptime checker did not reject a static hash policy on the Node runtime.")
        return 1

    staging_csp_count_mutation = staging_uptime_workflow.replace(
        '          [[ "$policy_count" == 1 ]]\n',
        "",
        1,
    )
    if staging_csp_count_mutation == staging_uptime_workflow or not check_staging_uptime_workflow(staging_csp_count_mutation):
        print("Staging uptime checker did not reject removing the single-policy requirement.")
        return 1

    staging_unsafe_inline_mutation = staging_uptime_workflow.replace(
        "(unsafe-inline|unsafe-eval)",
        "(unsafe-eval)",
        1,
    )
    if staging_unsafe_inline_mutation == staging_uptime_workflow or not check_staging_uptime_workflow(staging_unsafe_inline_mutation):
        print("Staging uptime checker did not reject removal of the inline-script restriction check.")
        return 1

    staging_api_edge_mutation = staging_uptime_workflow.replace(
        '          if "cf-ray" not in headers:\n              raise SystemExit("Staging public API config response did not pass through Cloudflare.")\n',
        "",
        1,
    )
    if staging_api_edge_mutation == staging_uptime_workflow or not check_staging_uptime_workflow(staging_api_edge_mutation):
        print("Staging uptime checker did not reject removal of the API Cloudflare check.")
        return 1

    staging_api_hsts_mutation = staging_uptime_workflow.replace(
        '          if headers.get("strict-transport-security") != "max-age=31536000":\n              raise SystemExit("Staging public API config response is missing the one-year HSTS policy.")\n',
        "",
        1,
    )
    if staging_api_hsts_mutation == staging_uptime_workflow or not check_staging_uptime_workflow(staging_api_hsts_mutation):
        print("Staging uptime checker did not reject removal of the API HSTS check.")
        return 1

    staging_gate_mutations = {
        "missing staging enable variable": staging_uptime_workflow.replace(
            " && vars.STAGING_PROBE_ENABLED == 'true'",
            "",
            1,
        ),
        "inverted staging enable variable": staging_uptime_workflow.replace(
            "vars.STAGING_PROBE_ENABLED == 'true'",
            "vars.STAGING_PROBE_ENABLED != 'true'",
            1,
        ),
        "staging wrong branch": staging_uptime_workflow.replace(
            "if: github.ref == 'refs/heads/main'",
            "if: github.ref == 'refs/heads/other'",
            1,
        ),
        "staging missing schedule": staging_uptime_workflow.replace("    - cron: '*/15 * * * *'", "    - cron: '0 0 * * *'", 1),
        "staging write permissions": staging_uptime_workflow.replace("permissions:\n  contents: read", "permissions:\n  contents: write", 1),
        "staging unbounded timeout": staging_uptime_workflow.replace("    timeout-minutes: 2\n", "", 1),
    }
    for label, mutation in staging_gate_mutations.items():
        if mutation == staging_uptime_workflow or not check_staging_uptime_workflow(mutation):
            print(f"Staging uptime checker did not reject mutation: {label}.")
            return 1

    return 0


def main() -> int:
    uptime_workflow = (WORKFLOWS / "production-uptime.yml").read_text(encoding="utf-8")
    staging_uptime_workflow = (WORKFLOWS / "staging-uptime.yml").read_text(encoding="utf-8")

    errors = check_production_uptime_workflow(uptime_workflow)
    errors.extend(check_staging_uptime_workflow(staging_uptime_workflow))
    if errors:
        for error in errors:
            print(f"ERROR: {error}")
        return 1

    if run_mutation_tests(uptime_workflow, staging_uptime_workflow) != 0:
        return 1

    print("Production and staging uptime workflow contracts pass; deliberate negative mutations are rejected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
