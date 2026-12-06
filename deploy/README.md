# Oracle Linux deployment

This runbook installs the FastAPI backend on Oracle Linux 9 with systemd and
Nginx. It supports x86_64 and aarch64, uses the frozen `uv.lock`, and keeps the
backend on loopback port 8765. The app currently serves `/api/health`. No
database migration or scanner setup is run by these scripts.

## First deploy

1. Ensure the local `.env` contains a real `CHINESCAN_DATABASE_URL` for the
   Supabase PostgreSQL backend. Set `CHINESCAN_CORS_ALLOWED_ORIGINS` to the
   exact browser origins that should reach the API. Never commit this file.
2. Copy the env file into the SSH user's private home and install it as a
   root-owned mode-0600 file. Stream the bootstrap script over SSH:

   ```bash
   scp .env opc@SERVER:.chinescan.env
   ssh opc@SERVER 'chmod 0600 ~/.chinescan.env && sudo install -d -o root -g root -m 0750 /etc/chinescan && sudo install -o root -g root -m 0600 ~/.chinescan.env /etc/chinescan/chinescan.env && rm -f ~/.chinescan.env'
   scp deploy/setup.sh opc@SERVER:.chinescan-setup.sh
   ssh opc@SERVER 'sudo env CHINESCAN_REPO_URL=https://github.com/ChiNetPulse/ChiNeScan.git CHINESCAN_DEPLOY_REF=main bash /home/opc/.chinescan-setup.sh; result=$?; rm -f /home/opc/.chinescan-setup.sh; exit $result'
   ```

   The script clones the configured repository and branch when
   `/opt/chinescan` is empty. The server must have Git access to that repo.
3. The script installs Git, Nginx, firewalld and SELinux tools with `dnf`, a
   pinned `uv`, managed Python 3.12, locked production dependencies plus the
   PostgreSQL extra, systemd and Nginx configuration. It enables firewalld
   HTTP/HTTPS services and the SELinux `httpd_can_network_connect` boolean.
   It labels the uv-managed Python 3.12 executable `bin_t` persistently so the
   enforcing systemd service can execute it from `/var/lib/chinescan`.
   HTTPS is not configured; issue certificates only after DNS is switched.

## Redeploy

Run from an SSH session on the VM; it fast-forwards to the selected remote
branch and restores the previous commit if dependency sync or health check
fails:

```bash
sudo env CHINESCAN_DEPLOY_REF=main bash /opt/chinescan/deploy/update.sh
```

## Rebuild on a new VM

Provision Oracle Linux 9 on x86_64 or aarch64 with outbound HTTPS and SSH
access. Install/copy the protected env file as above, then run `setup.sh` with
the repository URL and branch. For an ARM A1 VM use the same commands;
`uv` selects the architecture-specific binary and Python build. Check OCI VCN
security lists or network security groups for inbound TCP 80 and 443, and
reserve/attach a stable public IP. This runbook does not change OCI networking,
DNS, Supabase, or certificates.

## Secrets and operations

The production environment belongs at `/etc/chinescan/chinescan.env`, root
owned and mode 0600. Keep database credentials out of Git, shell output,
journal logs and tickets. The deployment scripts never print env values.
Persistent application data and reports belong in `/var/lib/chinescan`.
Inspect status with `systemctl status chinescan nginx` and logs with
`journalctl -u chinescan --no-pager`. Check local readiness with
`curl --fail http://127.0.0.1:8765/api/health`.
