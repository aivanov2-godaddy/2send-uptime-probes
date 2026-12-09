# 2send-uptime-probes

Public, scheduled uptime probes for the 2send.tools production and staging
previews. The probes previously lived in the private `2send-tools` repository;
they moved here because scheduled runs in a public repository do not consume
the account's private GitHub Actions minutes. The probes only send anonymous
HTTPS requests to public hostnames and need no secrets.

## Workflows

| Workflow | Schedule | Gate | Checks |
| --- | --- | --- | --- |
| `production-uptime.yml` | every 15 minutes, plus manual dispatch | `github.ref == 'refs/heads/main'` | Cloudflare proxy ingress (`CF-Ray`) on `www.2send.tools`; HTTP 200, title and `noindex` on the apex and `www` homepages, `/features/` and every public preview route; hash-based `script-src` CSP without `unsafe-inline`/`unsafe-eval`; one-year HSTS. |
| `staging-uptime.yml` | every 15 minutes, plus manual dispatch | `github.ref == 'refs/heads/main' && vars.STAGING_PROBE_ENABLED == 'true'` | `staging.2send.tools` homepage through Cloudflare; exactly one nonce-based `script-src` CSP on the final response and HSTS; status, features and public preview routes; `/api/v1/config/public` returns `Cache-Control: no-store`, passes through Cloudflare, sends HSTS and reports all four transfer/account safety flags as `false`. |
| `checks.yml` | push and pull request | none | Unit tests for the diagnostics helper and the staging CSP parser, plus static contract and mutation checks for both probe workflows. |

Every request is HTTPS-only (including redirects), time-bounded and sends a
descriptive user agent (`2send-production-uptime/1.0` or
`2send-staging-uptime/1.0`). On failure, `scripts/describe-http-failure.py`
prints only allowlisted response metadata (status, server, Cloudflare headers,
content type, redirect origin, request ID), a recognized error code and the
body size. It never logs cookies, credentials, query strings or response text.

Running `production-uptime.yml` manually from a branch other than `main` runs
the `branch-diagnostics` job instead, which sends one identified GET and one
HEAD request to `https://www.2send.tools/` and prints the sanitized
diagnostics.

## Repository variable

| Variable | Value | Effect |
| --- | --- | --- |
| `STAGING_PROBE_ENABLED` | `true` | Enables the staging probe. Any other value, or no variable, skips the job (the run shows as skipped, not failed). Set it under Settings > Secrets and variables > Actions > Variables, or with `gh variable set STAGING_PROBE_ENABLED --body true --repo aivanov2-godaddy/2send-uptime-probes`. |

The production probe has no variable gate.

## Failure notifications

GitHub sends scheduled-workflow notifications to the user who last changed the
workflow's cron schedule (initially the user who created the workflow; after a
workflow is disabled and re-enabled, the user who re-enabled it). Delivery
follows that user's Actions notification settings, so keep "failed workflows"
email notifications enabled for that account. These probes are not an
independent paging service.

GitHub automatically disables scheduled workflows in a public repository after
60 days without repository activity. When that happens the probes stop
silently. To re-enable them, open Actions, select the workflow and choose
"Enable workflow", or run:

```sh
gh workflow enable production-uptime.yml --repo aivanov2-godaddy/2send-uptime-probes
gh workflow enable staging-uptime.yml --repo aivanov2-godaddy/2send-uptime-probes
```

Merging a Dependabot update or any other commit to `main` counts as
repository activity.

## Running manually

```sh
gh workflow run production-uptime.yml --ref main --repo aivanov2-godaddy/2send-uptime-probes
gh workflow run staging-uptime.yml --ref main --repo aivanov2-godaddy/2send-uptime-probes
gh run list --repo aivanov2-godaddy/2send-uptime-probes --limit 5
```

Or use "Run workflow" on the workflow's page in the Actions tab.

Local checks (Python 3.10+ and Bash):

```sh
python3 scripts/test-http-failure-diagnostics.py
python3 scripts/test-staging-csp-probe.py
python3 scripts/check-uptime-workflows.py
```
