# Deployment and operations

This guide covers running Volk as a self-hosted service: Docker Compose, a Python virtual environment, TLS reverse proxies, backups, upgrades and rollback. Read [SECURITY.md](SECURITY.md) for the trust model and hardening checklist before exposing Volk to other people.

Volk runs as **one application process per workspace**. The active-run registry and startup recovery are process-local; do not run multiple replicas against the same `VOLK_DATA_DIR` and do not treat `/healthz` as proof that a workspace is ready; use `/readyz` for workspace readiness.

## 1. Docker Compose (recommended)

Prerequisites: Docker Engine with the Compose plugin (or an equivalent Compose implementation), git and network access to pull the base image and Python dependencies.

```bash
git clone https://github.com/mmaharramm/volk-ai.git volk
cd volk
cp .env.example .env
docker compose up -d --build
docker compose logs -f volk
```

Open `http://127.0.0.1:8765` on the same computer. Because the container listens on `0.0.0.0` inside the container, the setup page asks for the **setup code** printed in the logs. Enter the code, choose the first admin username and password, and Volk is ready.

What the Compose stack does:

- builds the image from the repository `Dockerfile` and runs it as the non-root user `volk` (UID 10001);
- sets `VOLK_DATA_DIR=/data`, `VOLK_BIND=0.0.0.0`, `VOLK_PORT=8765` and defaults `VOLK_EXECUTION_MODE` to `read_only` inside the container (set `VOLK_EXECUTION_MODE=response_enabled` in `.env` to enable the response-policy checks);
- publishes the port only on host loopback (`127.0.0.1:${VOLK_PORT:-8765}:8765`) and keeps the workspace in the named volume `volk_data`;
- passes the rest of `.env` into the container, so `VOLK_ALLOWED_HOSTS`, `VOLK_PASSWORD`, `VOLK_SECRET_KEY` and workflow budgets are configured in `.env`;
- restarts the container unless stopped and checks `/readyz` (database readiness) as its health check; `/healthz` remains the liveness endpoint.

Useful commands:

```bash
docker compose ps
docker compose logs --tail=100 volk
docker compose exec volk volk version
docker compose exec volk volk user list
docker compose restart volk
docker compose stop
docker compose start
```

`docker compose stop` or `docker compose down` keeps the named volume. `docker compose down -v` deletes the workspace and its encryption key; only use it when you intend to destroy the data.

### Custom host port

Set `VOLK_PORT` in `.env` (for example `VOLK_PORT=9000`) and run `docker compose up -d`. The published host port becomes `127.0.0.1:9000`; the container still listens on 8765 internally. Keep the published address on `127.0.0.1` unless a TLS reverse proxy is in front of it.

### Bind-mounted data directory

The named volume is the simplest persistent store. If you prefer a host directory, replace the volume in `docker-compose.yml` with:

```yaml
    volumes:
      - /srv/volk-data:/data
```

Create `/srv/volk-data` owned by UID/GID `10001` with mode `0700` before starting the container:

```bash
sudo install -d -m 700 -o 10001 -g 10001 /srv/volk-data
```

If the directory has the wrong ownership, Volk may fail to create `volk.db` or `secret.key`; fix ownership while the container is stopped.

## 2. Python virtual environment

Prerequisites: Python 3.11 or newer, git (or an extracted source archive), and a shell. On Windows use PowerShell or WSL with equivalent `python -m venv` commands.

For a single-user workstation:

```bash
git clone https://github.com/mmaharramm/volk-ai.git volk
cd volk
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -c constraints.txt .
volk serve
```

Open `http://127.0.0.1:8765`. On a direct loopback connection the first account can be created without the setup code. `volk serve` uses `VOLK_BIND` (default `127.0.0.1`) and `VOLK_PORT` (default `8765`), and stores data in `./data` relative to the working directory unless `VOLK_DATA_DIR` is set.

### Run as a systemd service

Example for a dedicated Linux host. Adjust paths, user and group to your environment.

```bash
sudo useradd --system --home-dir /var/lib/volk --shell /usr/sbin/nologin volk
sudo install -d -m 700 -o volk -g volk /var/lib/volk
sudo install -d -m 755 -o root -g root /opt/volk
sudo git clone https://github.com/mmaharramm/volk-ai.git /opt/volk
cd /opt/volk
sudo python3 -m venv .venv
sudo .venv/bin/python -m pip install -c constraints.txt .
sudo install -d -m 755 /etc/volk
sudo cp .env.example /etc/volk/volk.env
sudo sed -i 's|^VOLK_DATA_DIR=.*|VOLK_DATA_DIR=/var/lib/volk|' /etc/volk/volk.env
sudo chown root:volk /etc/volk/volk.env
sudo chmod 640 /etc/volk/volk.env
```

Edit `/etc/volk/volk.env` as needed, keeping `VOLK_BIND=127.0.0.1` and `VOLK_DATA_DIR=/var/lib/volk`. Then create `/etc/systemd/system/volk.service`:

```ini
[Unit]
Description=Volk threat hunting workspace
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=volk
Group=volk
WorkingDirectory=/opt/volk
EnvironmentFile=/etc/volk/volk.env
ExecStart=/opt/volk/.venv/bin/volk serve --host 127.0.0.1 --port 8765
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/volk

[Install]
WantedBy=multi-user.target
```

Enable and start it:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now volk
sudo journalctl -u volk -n 50 --no-pager
```

The setup code is printed on startup to stderr, which goes to the journal. Create `/etc/volk/volk.env` with mode `640` because it may hold `VOLK_PASSWORD`, `VOLK_SECRET_KEY` or similar settings; keep `/var/lib/volk` mode `700`.

### Upgrades without Docker

```bash
sudo systemctl stop volk
# Back up /var/lib/volk first; see section 5.
sudo git -C /opt/volk fetch --tags && sudo git -C /opt/volk checkout <release-tag>
sudo /opt/volk/.venv/bin/python -m pip install -c /opt/volk/constraints.txt /opt/volk
sudo systemctl start volk
curl -fsS http://127.0.0.1:8765/healthz
```

If the new version fails, restore the previous source checkout/artifact and the matching data backup.

## 3. Remote access with TLS and a reverse proxy

Do not expose Volk directly on `0.0.0.0` or the public internet. Put a TLS-terminating reverse proxy (Caddy, nginx, Traefik, etc.) in front of the loopback listener, restrict source addresses with firewall/VPN rules, and set `VOLK_ALLOWED_HOSTS` to the hostname people type in the browser.

Example `.env` for the Compose deployment:

```dotenv
VOLK_ALLOWED_HOSTS=volk.example.com
# Optional shared operator password before the first account exists:
# VOLK_PASSWORD=choose-a-long-password
```

Then restart: `docker compose up -d` (or `docker compose restart volk`).

Why `VOLK_ALLOWED_HOSTS` is required: Volk rejects unknown `Host` headers with HTTP 421 and validates the `Origin` header on state-changing requests. Behind a proxy, also keep the original host name in the forwarded request.

The proxy must forward:

- the original `Host` header (for example `volk.example.com`);
- `X-Forwarded-Proto: https` so session cookies are marked `Secure`;
- client address headers if you use them for logging or firewall rules (`X-Forwarded-For`).

When `VOLK_ALLOWED_HOSTS` is set, Volk always requires the terminal/log setup code on the `/setup` page; the localhost shortcut is disabled behind a proxy by design. The code changes on every restart.

### Caddy example

```caddyfile
volk.example.com {
    reverse_proxy 127.0.0.1:8765
}
```

Caddy obtains and renews TLS certificates automatically and forwards the original `Host` header by default. Keep the Compose port bound to `127.0.0.1`.

### nginx example

```nginx
server {
    listen 443 ssl http2;
    server_name volk.example.com;

    ssl_certificate     /etc/letsencrypt/live/volk.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/volk.example.com/privkey.pem;

    client_max_body_size 10m;

    location / {
        proxy_pass http://127.0.0.1:8765;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

Also redirect HTTP to HTTPS on port 80. If you terminate TLS on another host, ensure the proxy sends `X-Forwarded-Proto: https`. Volk does not enable HSTS or a CSP itself; set those at the proxy if your policy requires them.

## 4. Verifying a deployment

```bash
curl -fsS http://127.0.0.1:8765/healthz
docker compose exec volk volk version
```

`/healthz` returns JSON with `ok`, `app`, `version` and `execution_mode` (`read_only` by default, or `response_enabled`). It shows that the process is answering; it does not prove that a data source or model works. `/readyz` is the readiness probe: it checks that the workspace database accepts a write lock, has the core tables and passes a quick integrity check, returning HTTP 503 with details when not ready. Keep one Volk process per workspace. After signing in, check the dashboard, create a local test hunt, and configure connectors one at a time using the verification steps in [CONNECTORS.md](CONNECTORS.md#verify-a-connector-before-relying-on-it).

Example first-run checks:

1. Open the site over the expected hostname (not an IP address if the proxy only allows the hostname).
2. Confirm the setup page appears and the setup code from the logs is accepted.
3. Create the first admin account, then sign out and back in.
4. Open **Data sources**, add a read-only source and run **Test connection**.
5. Submit a harmless test observation through **Tell something**; the resulting hunt and audit entry should appear.
6. For a reverse-proxy deployment, confirm the cookie in browser developer tools has the `Secure` flag and that HTTP requests redirect to HTTPS at the proxy.

## 5. Backup and restore

The data directory (or Compose volume) contains the SQLite database, encryption key and logs. Back up the **whole directory/volume while Volk is stopped**; copying only `volk.db` without `secret.key` leaves stored credentials unreadable. Protect backups like a password: they contain case data, audit logs and encrypted credentials.

### Compose volume backup

With the container stopped (but not removed), stream the volume to a protected host directory:

```bash
docker compose stop volk
sudo install -d -m 700 /var/backups/volk
docker run --rm --volumes-from volk -v /var/backups/volk:/backup alpine \
  sh -c 'tar czf "/backup/volk-data-$(date -u +%Y%m%dT%H%M%SZ).tar.gz" -C /data .'
docker compose start volk
```

Restore into a stopped container (replace the archive name):

```bash
docker compose stop volk
docker run --rm --volumes-from volk -v /var/backups/volk:/backup alpine \
  sh -c 'find /data -mindepth 1 -maxdepth 1 -exec rm -rf {} + && tar xzf /backup/volk-data-YYYYMMDDTHHMMSSZ.tar.gz -C /data'
docker compose start volk
```

### Virtual-environment/systemd backup

```bash
sudo systemctl stop volk
sudo tar czf /var/backups/volk-data-$(date -u +%Y%m%dT%H%M%SZ).tar.gz -C /var/lib volk
sudo systemctl start volk
```

Restore while stopped:

```bash
sudo systemctl stop volk
sudo tar xzf /var/backups/volk-data-YYYYMMDDTHHMMSSZ.tar.gz -C /var/lib
sudo chown -R volk:volk /var/lib/volk && sudo chmod 700 /var/lib/volk
sudo systemctl start volk
```

Test a restore into a non-production test directory/volume before relying on the backup. If `secret.key` is lost, API keys, connector secrets and other stored credentials must be re-entered; the workspace itself can still open.

### Restore drill

Run a restore drill after taking a backup and after upgrades. With Volk stopped, restore the backup into an empty directory and run the drill script against it (the source may be the backup directory or the stopped live data directory):

```bash
python scripts/restore_drill.py --source /var/lib/volk --dest /tmp/volk-restore-drill
```

The script copies `volk.db` and `secret.key` into the destination, opens a temporary `Store`, checks workspace readiness (`/readyz` logic), verifies the audit hash chain and checks every case's evidence/finding seals. It exits non-zero and lists any problem; it never starts background runs or contacts data sources. Delete the drill directory afterwards (it contains case data and the encryption key).

## 6. Upgrade and rollback

1. **Back up** the data directory/volume while stopped and note the currently running commit/tag or image ID.
2. **Update**:

   ```bash
   # Compose
   git pull
   docker compose up -d --build
   docker compose logs --tail=50 volk

   # Virtual environment
   sudo systemctl stop volk
   sudo git -C /opt/volk pull
   sudo /opt/volk/.venv/bin/python -m pip install -c /opt/volk/constraints.txt /opt/volk
   sudo systemctl start volk
   ```

3. **Verify** `/healthz`, `volk version`, sign-in, and one harmless case/query. Check the release notes for migration or behavior changes.
4. **Roll back** by stopping Volk, checking out the previous commit/tag or reinstalling the previous wheel, restoring the matching data backup if the upgrade changed data, and starting the old version. Do not run two versions against the same data directory.

## 7. Hardening checklist

Complete the checklist in [SECURITY.md §10](SECURITY.md#10-hardening-checklist-for-production-use), including:

- one account per person, TLS at the proxy, restricted source addresses;
- dedicated VM/container and non-root user with a persistent protected `/data` volume;
- backup of `secret.key` in a secrets manager and `chmod 700` on the data directory;
- dedicated least-privilege read-only API clients for each data source;
- an explicit decision about whether case data, hostnames and command lines may be sent to the configured model provider (use a local model such as Ollama if not);
- MCP servers limited to vetted commands/read-only tools; webhook notifications off unless needed;
- audit export/monitoring and a tested restore procedure.
