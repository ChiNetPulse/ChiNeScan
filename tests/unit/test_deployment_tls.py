from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_vercel_rewrite_uses_tls_api_hostname() -> None:
    config = json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))
    rewrite = next(item for item in config["rewrites"] if item["source"] == "/api/:path*")
    assert rewrite["destination"] == "https://api.chinescan.net/api/:path*"


def test_nginx_template_has_tls_proxy_and_exact_origins() -> None:
    template = (ROOT / "deploy/oracle/nginx-chinescan.conf.template").read_text(encoding="utf-8")
    assert "server_name api.chinescan.net" in template
    assert "listen 80" in template
    assert "listen 443 ssl" in template
    # Port 8765 remains private on loopback; the retired VM transition IP
    # must not be exposed by the current TLS proxy template.
    assert "listen 10.0.1.197:8765" not in template
    assert "proxy_pass http://127.0.0.1:8765" in template
    assert "proxy_set_header Host 127.0.0.1" in template
    assert "proxy_set_header X-Forwarded-Host $chinescan_forwarded_host" in template
    assert "https://chinescan.net chinescan.net" in template
    assert "https://chinescan.vercel.app chinescan.vercel.app" in template
    assert "https://www.chinescan.net" not in template
    assert template.count("client_max_body_size 16m") == 1


def test_public_metadata_is_canonical_and_cors_template_is_exact() -> None:
    html = (ROOT / "frontend/index.html").read_text(encoding="utf-8")
    env = (ROOT / "deploy/oracle/chinescan.env.template").read_text(encoding="utf-8")
    assert "https://chinescan.net/og-image.png" in html
    assert "https://chinescan.vercel.app/og-image.png" not in html
    assert (
        'CHINESCAN_CORS_ALLOWED_ORIGINS=["https://chinescan.net","https://chinescan.vercel.app"]'
        in env
    )
