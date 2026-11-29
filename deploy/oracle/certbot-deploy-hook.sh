#!/usr/bin/env bash
set -Eeuo pipefail

# Installed as a Certbot deploy hook. Never reload an invalid Nginx config.
nginx -t
systemctl reload nginx
