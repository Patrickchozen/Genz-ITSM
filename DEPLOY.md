# Genz ITSM — HTTPS production deployment (Ubuntu + Postgres + Caddy)

Architecture: PostgreSQL (one DB, schema-per-tenant) ← `app.py` on `127.0.0.1:8080` ← Caddy on 443 with automatic Let's Encrypt TLS. The platform admin (`8090`) stays on localhost only.

## 1. Server prerequisites

```bash
sudo apt update && sudo apt install -y python3 python3-pip postgresql caddy ufw
sudo useradd -m -d /opt/genz-itsm genz   # if not already present
sudo -u postgres psql -c "CREATE USER genz WITH PASSWORD 'a-long-random-password';"
sudo -u postgres psql -c "CREATE DATABASE genz OWNER genz;"
```

Point DNS `app.example.com` at this server and open only web traffic:

```bash
sudo ufw allow 80,443/tcp && sudo ufw enable
```

## 2. Install the app

```bash
sudo -u genz git clone <your-repo> /opt/genz-itsm   # or copy the files
cd /opt/genz-itsm
python3 -m pip install --user -r requirements.txt   # psycopg for Postgres mode
cp deploy/genz.env.example deploy/genz.env
# edit deploy/genz.env with real values (incl. GENZ_MFA_KEY - keep it stable forever,
# changing it invalidates all enrolled TOTP authenticators), then: chmod 600 deploy/genz.env
```

## 3. Migrate existing data (first deployment only)

```bash
set -a; source deploy/genz.env; set +a
python3 migrate_sqlite_to_postgres.py --dsn "$GENZ_DATABASE_URL"
```

(Skip if starting fresh — the platform dashboard provisions tenants with schemas automatically.)

## 4. Run as services

```bash
sudo cp deploy/genz-app.service deploy/genz-platform.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now genz-app genz-platform
curl -s http://127.0.0.1:8080/healthz    # expect: ok
```

## 5. HTTPS via Caddy

```bash
sudo cp deploy/Caddyfile /etc/caddy/Caddyfile   # edit the domain first
sudo systemctl reload caddy
curl -s https://app.example.com/healthz        # expect: ok
```

Caddy obtains and renews the certificate automatically. Because `GENZ_PUBLIC_BASE_URL` starts with `https://`, session cookies automatically get the `Secure` flag.

## 6. Platform admin access (never public by default)

```bash
ssh -L 8090:127.0.0.1:8090 your-server   # then open http://127.0.0.1:8090
```

## 7. Backups

Postgres holds all tenant data — back it up, e.g. nightly with pg_dump:

```cron
0 3 * * * genz pg_dump genz | gzip > /opt/genz-itsm/backups/genz-$(date +\%F).sql.gz
```

Renewal reminder emails (30/7/1 days before expiry, sent once per threshold):

```cron
0 8 * * * genz cd /opt/genz-itsm && set -a && . deploy/genz.env && set +a && python3 send_renewal_reminders.py >> /var/log/genz-reminders.log 2>&1
```

Outbound notification emails (ticket/comment alerts queued in `outbound_notifications`, every 5 minutes):

```cron
*/5 * * * * genz cd /opt/genz-itsm && set -a && . deploy/genz.env && set +a && python3 send_outbound_notifications.py >> /var/log/genz-outbound.log 2>&1
*/5 * * * * genz cd /opt/genz-itsm && set -a && . deploy/genz.env && set +a && python3 send_webhooks.py >> /var/log/genz-webhooks.log 2>&1
```

Keep the SQLite files (`genz_registry.sqlite3`, `tenant_dbs/`) as offline rollback until Postgres is verified in production.

## Updating

```bash
sudo systemctl stop genz-app genz-platform
sudo -u genz git pull
sudo systemctl start genz-app genz-platform
curl -s http://127.0.0.1:8080/healthz
```
