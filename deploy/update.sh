#!/usr/bin/env bash
set -Eeuo pipefail

APP_DIR=/opt/chinescan
APP_USER=chinescan
DEPLOY_REF=${CHINESCAN_DEPLOY_REF:-main}
HEALTH_URL=http://127.0.0.1:8765/api/health

[[ $(id -u) -eq 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }
[[ -d "$APP_DIR/.git" ]] || { echo "Missing Git checkout: $APP_DIR" >&2; exit 1; }

as_app() { runuser -u "$APP_USER" -- "$@"; }
sync_app() {
  as_app env UV_PYTHON_INSTALL_DIR=/var/lib/chinescan/uv-python \
    UV_CACHE_DIR=/var/lib/chinescan/uv-cache /usr/local/bin/uv --directory "$APP_DIR" sync \
    --frozen --no-dev --extra postgres --python 3.12
}
wait_healthy() {
  for attempt in $(seq 1 30); do
    if curl --fail --silent --show-error --max-time 5 "$HEALTH_URL" >/dev/null; then return 0; fi
    sleep 2
  done
  return 1
}

previous=$(as_app git -C "$APP_DIR" rev-parse HEAD)
as_app git -C "$APP_DIR" fetch --prune origin "$DEPLOY_REF"
target=$(as_app git -C "$APP_DIR" rev-parse "origin/$DEPLOY_REF")
if [[ $target == "$previous" ]]; then
  echo "Already at $DEPLOY_REF ($target)."
  exit 0
fi

rollback() {
  echo "Update failed; restoring previous commit $previous."
  as_app git -C "$APP_DIR" reset --hard "$previous"
  sync_app
  systemctl restart chinescan.service
  wait_healthy || { echo 'Rollback health check failed.' >&2; return 1; }
  echo 'Rollback restored the previous healthy commit.'
}

if ! as_app git -C "$APP_DIR" reset --hard "$target" || ! sync_app; then
  rollback
  exit 1
fi
if ! systemctl restart chinescan.service || ! wait_healthy; then
  rollback
  exit 1
fi
echo "Updated to $target; health check passed."
