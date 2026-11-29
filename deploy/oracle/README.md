# Oracle ordinary-backend deployment

These files deploy only the ordinary FastAPI backend. They do not enable
scanner execution and do not apply database migrations.

## Host prerequisites

On the approved Ubuntu host, an administrator must provide:

- Python 3.12+, `python3.12-venv`, and the repository's locked `uv` workflow;
- `nginx`, `curl`, `ca-certificates`, `certbot`, and the Certbot Nginx or webroot
  plugin. Stage A stops if any of these are missing; it does not install packages.
- a `chinescan` system user and group with ownership of `/opt/chinescan` and
  `/var/lib/chinescan`;
- outbound TLS access to the Supabase PostgreSQL endpoint;
- inbound TCP 80 and 443. Port 8765 remains a transition listener until Stage C;
  it must not be removed before direct HTTPS and Vercel verification pass.
- a protected `/etc/chinescan/chinescan.env` with a non-placeholder
  `CHINESCAN_DATABASE_URL` and exactly the two approved frontend origins.

Install the application environment from the reviewed lockfile and include
the PostgreSQL extra. Do not use the default SQLite-only container or put the
database URL in Vercel variables.

## Installation sequence

1. Place the reviewed repository at `/opt/chinescan` and create the locked
   virtual environment.
2. Create `/etc/chinescan/chinescan.env` from
   `chinescan.env.template`, set mode `0640`, and ensure it contains no
   placeholders.
3. Confirm the live Nginx paths and Certbot plugins read-only. Back up Nginx,
   iptables, and `/etc/chinescan/chinescan.env` into a root-only directory before
   changing anything. Never print the environment file.
4. Install the temporary port-80 template, run `nginx -t`, and reload. Issue the
   certificate with `certbot certonly` using the webroot or Nginx plugin.
5. Install the final HTTPS template, run `nginx -t`, reload, and run
   `certbot renew --dry-run`.
6. Restart `chinescan.service`, then wait for three consecutive `200` responses
   from `http://127.0.0.1:8765/api/health`, five seconds apart, while the
   service remains active with a stable main PID and restart count. The
   deployment bootstrap enforces this readiness gate for up to 180 seconds.
7. Apply the Supabase SQL package separately and verify its output.
8. Run `sudo bash /opt/chinescan/deploy/oracle/bootstrap.sh` only after review.
9. Run `bash /opt/chinescan/scripts/oracle_healthcheck.sh https://api.chinescan.net`.

The bootstrap rejects missing users, placeholder configuration, missing Nginx,
and absent application environments. It does not create users, install
packages, provision TLS, or modify Supabase.

## Read-only preflight and rollback

Run the following read-only checks before any change. They inspect paths and
permissions without printing the protected environment contents:

```bash
sudo nginx -T >/tmp/chinescan-nginx-preflight.txt
readlink -f /etc/nginx/sites-enabled/chinescan.conf
command -v nginx && nginx -v
command -v certbot && certbot --version
certbot plugins
sudo iptables -S
sudo stat -c '%U:%G %a %n' /etc/chinescan/chinescan.env
systemctl show chinescan.service -p FragmentPath -p EnvironmentFiles -p ExecStart --no-pager
```

Before changing anything, create a root-only backup without displaying the env
file:

```bash
sudo install -d -o root -g root -m 0700 /root/chinescan-tls-backup/<UTC_TIMESTAMP>
sudo cp -a /etc/nginx /root/chinescan-tls-backup/<UTC_TIMESTAMP>/nginx
sudo cp -a /etc/chinescan/chinescan.env /root/chinescan-tls-backup/<UTC_TIMESTAMP>/chinescan.env
sudo iptables-save | sudo tee /root/chinescan-tls-backup/<UTC_TIMESTAMP>/iptables.rules >/dev/null
```

If a step fails, restore the actual files and symlink target from that backup,
validate before reloading, and restore firewall rules inside a root shell:

```bash
sudo rm -rf /etc/nginx
sudo cp -a /root/chinescan-tls-backup/<UTC_TIMESTAMP>/nginx /etc/nginx
sudo cp -a /root/chinescan-tls-backup/<UTC_TIMESTAMP>/chinescan.env /etc/chinescan/chinescan.env
sudo nginx -t && sudo systemctl reload nginx
sudo sh -c 'iptables-restore < /root/chinescan-tls-backup/<UTC_TIMESTAMP>/iptables.rules'
sudo netfilter-persistent save
```

Do not remove the transition port 8765 until the separate Stage C approval.
