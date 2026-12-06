#!/usr/bin/env bash
set -Eeuo pipefail
cd /

APP_USER=chinescan
APP_GROUP=chinescan
APP_DIR=/opt/chinescan
DATA_DIR=/var/lib/chinescan
ENV_DIR=/etc/chinescan
ENV_FILE=$ENV_DIR/chinescan.env
SERVICE_FILE=/etc/systemd/system/chinescan.service
NGINX_FILE=/etc/nginx/conf.d/chinescan.conf
REPO_URL=${CHINESCAN_REPO_URL:-https://github.com/ChiNetPulse/ChiNeScan.git}
DEPLOY_REF=${CHINESCAN_DEPLOY_REF:-main}
UV_VERSION=${CHINESCAN_UV_VERSION:-0.13.13}

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
[[ $(id -u) -eq 0 ]] || die 'Run this script as root (sudo bash deploy/setup.sh).'
[[ -n $DEPLOY_REF && $DEPLOY_REF != -* ]] || die 'CHINESCAN_DEPLOY_REF must be a branch name.'

dnf install -y git nginx curl ca-certificates firewalld policycoreutils-python-utils util-linux \
  python3-pip augeas-libs

if [[ ! -x /opt/certbot/bin/certbot ]]; then
  python3 -m venv /opt/certbot
fi
/opt/certbot/bin/pip install --upgrade pip certbot certbot-nginx
ln -sfn /opt/certbot/bin/certbot /usr/bin/certbot
[[ -x /usr/bin/certbot ]] || die 'Certbot was not installed at /usr/bin/certbot.'

if ! getent group "$APP_GROUP" >/dev/null; then groupadd --system "$APP_GROUP"; fi
if ! id "$APP_USER" >/dev/null 2>&1; then
  useradd --system --gid "$APP_GROUP" --home-dir "$DATA_DIR" --create-home \
    --shell /sbin/nologin "$APP_USER"
else
  usermod --home "$DATA_DIR" --shell /sbin/nologin "$APP_USER"
fi
install -d -o "$APP_USER" -g "$APP_GROUP" -m 0750 \
  "$APP_DIR" "$DATA_DIR" "$DATA_DIR/reports" "$DATA_DIR/.cache" \
  "$DATA_DIR/.cache/uv" "$DATA_DIR/python"
install -d -o root -g root -m 0750 "$ENV_DIR"

as_chinescan() {
  runuser -u "$APP_USER" -- env -C "$APP_DIR" \
    HOME="$DATA_DIR" \
    XDG_CACHE_HOME="$DATA_DIR/.cache" \
    UV_CACHE_DIR="$DATA_DIR/.cache/uv" \
    UV_PYTHON_INSTALL_DIR="$DATA_DIR/python" \
    UV_NO_CONFIG=1 "$@"
}

if [[ ! -x /usr/local/bin/uv ]] || [[ $(as_chinescan /usr/local/bin/uv --version) != "uv $UV_VERSION" ]]; then
  installer=$(mktemp)
  trap 'rm -f "$installer"' EXIT
  curl --proto '=https' --tlsv1.2 -fsSL \
    "https://releases.astral.sh/github/uv/releases/download/$UV_VERSION/uv-installer.sh" \
    -o "$installer"
  env UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh "$installer"
  rm -f "$installer"
  trap - EXIT
fi
chmod 0755 /usr/local/bin/uv
[[ -x /usr/local/bin/uv ]] || die '/usr/local/bin/uv is not executable.'

if [[ -d "$APP_DIR/.git" ]]; then
  runuser -u "$APP_USER" -- git -C "$APP_DIR" fetch --prune origin "$DEPLOY_REF"
  runuser -u "$APP_USER" -- git -C "$APP_DIR" checkout -B "$DEPLOY_REF" "origin/$DEPLOY_REF"
else
  [[ -z $(find "$APP_DIR" -mindepth 1 -maxdepth 1 -print -quit) ]] || \
    die "$APP_DIR exists and is not an empty Git checkout."
  runuser -u "$APP_USER" -- git clone --branch "$DEPLOY_REF" --single-branch \
    "$REPO_URL" "$APP_DIR"
fi

[[ -f "$APP_DIR/pyproject.toml" && -f "$APP_DIR/uv.lock" ]] || die 'Checkout is missing pyproject.toml or uv.lock.'
chown -R "$APP_USER:$APP_GROUP" "$APP_DIR"
chmod 0750 "$APP_DIR"
as_chinescan /usr/local/bin/uv python install 3.12
as_chinescan /usr/local/bin/uv sync --frozen --no-dev \
  --extra postgres --python 3.12

python_exec_context="$DATA_DIR/python/cpython-3\\.12\\.[0-9]+-linux-.*/bin/python3\\.12"
if ! semanage fcontext -a -t bin_t "$python_exec_context" >/dev/null 2>&1; then
  semanage fcontext -m -t bin_t "$python_exec_context"
fi
restorecon -RF "$DATA_DIR/python"

[[ -f "$ENV_FILE" ]] || die "Create $ENV_FILE with the required CHINESCAN_DATABASE_URL before first start."
chown root:root "$ENV_FILE"
chmod 0600 "$ENV_FILE"
if ! grep -Eq '^CHINESCAN_DATABASE_URL=.+$' "$ENV_FILE"; then
  die "$ENV_FILE must contain a non-empty CHINESCAN_DATABASE_URL. File contents were not displayed."
fi

install -o root -g root -m 0644 "$APP_DIR/deploy/chinescan.service" "$SERVICE_FILE"
if [[ -s /etc/letsencrypt/live/api.chinescan.net/fullchain.pem && \
      -s /etc/letsencrypt/live/api.chinescan.net/privkey.pem ]]; then
  install -o root -g root -m 0644 "$APP_DIR/deploy/nginx.conf" "$NGINX_FILE"
else
  install -o root -g root -m 0644 \
    "$APP_DIR/deploy/oracle/nginx-chinescan-http-bootstrap.conf.template" \
    "$NGINX_FILE"
fi
nginx -t

systemctl enable --now firewalld
firewall-cmd --permanent --add-service=http
firewall-cmd --permanent --add-service=https
firewall-cmd --reload
setsebool -P httpd_can_network_connect 1

systemctl daemon-reload
systemctl enable chinescan.service nginx.service
systemctl restart chinescan.service
systemctl reload nginx.service || systemctl start nginx.service

printf 'ChineScan deployment files installed for ref %s. Checking local health...\n' "$DEPLOY_REF"
for attempt in $(seq 1 30); do
  if curl --fail --silent --show-error --max-time 5 http://127.0.0.1:8765/api/health >/dev/null; then
    printf 'Health check passed at http://127.0.0.1:8765/api/health\n'
    exit 0
  fi
  sleep 2
done
systemctl --no-pager --full status chinescan.service || true
journalctl -u chinescan.service -n 50 --no-pager || true
die 'Health check failed; inspect the service output above.'
