from __future__ import annotations

import re
from pathlib import Path
import sys
from urllib.parse import urlsplit, urlunsplit


SAFE_HEADERS = {
    "server",
    "cf-ray",
    "cf-mitigated",
    "cf-cache-status",
    "content-type",
    "location",
    "x-request-id",
}


def safe_location(value: str) -> str:
    try:
        parts = urlsplit(value.strip())
    except ValueError:
        return "[invalid redirect location]"
    return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], "", "", ""))


def summarize(headers: str, body: str) -> list[str]:
    output: list[str] = []

    for line in headers.splitlines():
        status = re.match(r"^HTTP/\S+\s+(\d{3})(?:\s|$)", line, re.IGNORECASE)
        if status:
            output.append(f"Response status: HTTP {status.group(1)}")
            continue

        name, separator, value = line.partition(":")
        if not separator or name.lower() not in SAFE_HEADERS:
            continue

        value = value.strip()
        if name.lower() == "location":
            value = safe_location(value)
        if value:
            output.append(f"Response {name.lower()}: {value[:300]}")

    error_code = re.search(
        r"\bError(?:\s+code)?\s*[:#]?\s*(\d{3,4})\b|\bcode\s*[:=]\s*(\d{3,4})\b",
        body,
        re.IGNORECASE,
    )
    if error_code:
        output.append(f"Response body error code: {error_code.group(1) or error_code.group(2)}")
    if re.search(r"\bcf-mitigated:\s*challenge\b", headers, re.IGNORECASE):
        output.append("Response was intercepted by a Cloudflare Challenge Page.")
    elif re.search(r"access denied|request blocked|attention required", body, re.IGNORECASE):
        output.append("Response body contains an access-denied or challenge marker.")
    output.append(f"Response body size: {len(body.encode('utf-8'))} bytes.")
    return output


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("Usage: describe-http-failure.py HEADERS_FILE BODY_FILE", file=sys.stderr)
        return 2

    headers = Path(argv[1]).read_text(encoding="utf-8", errors="replace")
    body = Path(argv[2]).read_text(encoding="utf-8", errors="replace")
    print("\n".join(summarize(headers, body)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
