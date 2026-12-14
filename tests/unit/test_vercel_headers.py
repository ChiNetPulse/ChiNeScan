import json
import re
from pathlib import Path

ROOT = Path(__file__).parents[2]
EXPECTED_SOURCE = "/((?!api/).*)"
EXPECTED_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def _backend_csp() -> str:
    source = (ROOT / "chinescan" / "web" / "app.py").read_text(encoding="utf-8")
    matches = re.findall(
        r'response\.headers\["Content-Security-Policy"\]\s*=\s*\((.*?)\)',
        source,
        flags=re.DOTALL,
    )
    assert matches, "backend CSP assignment disappeared"
    return "".join(re.findall(r'"([^"]*)"', matches[-1]))


def test_vercel_static_headers_match_backend_csp() -> None:
    config = json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))
    header_block = next(block for block in config["headers"] if block["source"] == EXPECTED_SOURCE)
    headers = {item["key"]: item["value"] for item in header_block["headers"]}

    assert headers == EXPECTED_HEADERS
    assert headers["Content-Security-Policy"] == _backend_csp()
    assert config["rewrites"] == [
        {
            "source": "/api/:path*",
            "destination": "https://api.chinescan.net/api/:path*",
        },
        {
            "source": r"/((?!api/|assets/|[^/]+\.[a-zA-Z0-9]+$).*)",
            "destination": "/index.html",
        },
    ]

    spa_pattern = re.compile(r"^" + config["rewrites"][1]["source"] + r"$")
    for deep_link in (
        "/",
        "/scans",
        "/findings",
        "/cases",
        "/website-auditor",
        "/signup",
        "/accept-invitation",
    ):
        assert spa_pattern.match(deep_link), f"SPA fallback missed {deep_link}"
    for non_spa in (
        "/api/health",
        "/api/overview",
        "/assets/index-D940gp9R.js",
        "/chinescan-emblem.svg",
        "/favicon-32x32.png",
        "/index.html",
    ):
        assert not spa_pattern.match(non_spa), f"SPA fallback matched static/API path {non_spa}"
