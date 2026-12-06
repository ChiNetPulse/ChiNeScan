# Oracle Linux deployment

This runbook installs the FastAPI backend on Oracle Linux 9 with systemd and
Nginx. It supports x86_64 and aarch64, uses the frozen `uv.lock`, and keeps the
backend on loopback port 8765. The app currently serves `/api/health`. No
database migration or scanner setup is run by these scripts.

The API hostname is `api.chinescan.net`. The VM currently uses the reserved
public IP `92.6.245.11`; DNS for the `api` record must point to that IP before
issuing a certificate. The frontend's Vercel rewrite targets this API hostname.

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
3. The script installs Git, Nginx, firewalld, SELinux tools, `python3-pip`,
   and `augeas-libs` with `dnf`; installs Certbot and its Nginx plugin in
   `/opt/certbot`; and links `/usr/bin/certbot` to that virtualenv. It also
   installs pinned `uv`, managed Python 3.12, locked production dependencies
   plus the PostgreSQL extra, systemd and the API-host Nginx configuration.
   It enables firewalld HTTP/HTTPS services and the SELinux
   `httpd_can_network_connect` boolean.
   It labels the uv-managed Python 3.12 executable `bin_t` persistently so the
   enforcing systemd service can execute it from `/var/lib/chinescan`.
4. After `api.chinescan.net` resolves to `92.6.245.11` and TCP port 80 is
   reachable, issue the certificate and let the Nginx plugin install TLS:

   ```bash
   sudo /usr/bin/certbot --nginx -d api.chinescan.net
   ```

   The TLS templates in `deploy/nginx.conf` and
   `deploy/oracle/nginx-chinescan.conf.template` keep the loopback Host header
   and map only the approved frontend origins into `X-Forwarded-Host` for the
   app's trusted-proxy origin check.
5. To renew daily at 03:00, add this root cron entry (Certbot skips renewal
   until a certificate is due):

   ```cron
   0 3 * * * root /usr/bin/certbot renew --quiet --deploy-hook "systemctl reload nginx"
   ```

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
`uv` selects the architecture-specific binary and Python build.

The reserved public IP is `92.6.245.11`. To move it, detach the reserved
public IP from the old instance's VNIC private IP in the OCI Console, then
attach that same reserved IP to the new instance's VNIC private IP. Update the
instance's VNIC association; do not create a replacement public IP. Check OCI
VCN security lists or network security groups for inbound TCP 80 and 443.
This runbook does not change OCI networking, DNS, Supabase, or certificates.

## Secrets and operations

The production environment belongs at `/etc/chinescan/chinescan.env`, root
owned and mode 0600. Keep database credentials out of Git, shell output,
journal logs and tickets. The deployment scripts never print env values.
Persistent application data and reports belong in `/var/lib/chinescan`.
Inspect status with `systemctl status chinescan nginx` and logs with
`journalctl -u chinescan --no-pager`. Check local readiness with
`curl --fail http://127.0.0.1:8765/api/health`.
