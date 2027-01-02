GENZ ITSM v0.5 INTEGRATED TENANT MANAGEMENT - LOCAL UAT

Source: uploaded app 6.py and platform_admin.py. Preserve existing database.

1. STOP Genz ITSM. BACK UP app.py, database genz_v03.sqlite3, and entire application folder.
2. Extract ZIP and copy app.py, platform_dashboard.py, platform_admin.py, genz_logo.png into your application folder.
3. Set environment variables in PowerShell:
   $env:GENZ_PLATFORM_ADMIN_PASSWORD = Read-Host 'Platform password (12+ chars)'
   $env:GENZ_PUBLIC_BASE_URL = 'http://127.0.0.1:8080'
   $env:GENZ_SMTP_HOST = 'your-smtp-server'
   $env:GENZ_SMTP_PORT = '587'
   $env:GENZ_SMTP_FROM = 'your-sender@example.com'
   $env:GENZ_SMTP_USER = 'your-smtp-user'
   $env:GENZ_SMTP_PASSWORD = Read-Host 'SMTP password'
   Use your real SMTP details. Do not commit secrets to code or share them.
4. In that PowerShell: python platform_dashboard.py
5. In another PowerShell: python app.py
6. Open http://127.0.0.1:8090 for Platform Super Admin; tenant login at http://127.0.0.1:8080.
7. Register a test tenant, select industry, plan, expiry and administrator email.
8. Invitation email contains single-use 24-hour link. Admin sets password and logs in.

LOCAL TEST ONLY: invitation links using 127.0.0.1 work only on the machine running the app. For remote use a securely deployed HTTPS host is required. No automated renewal email reminders, payment gateway, MFA, rate limiting, durable session revocation, production isolation review or delivery retries. Expiry restricts access without deleting data. Do not use real subscriber data or expose port 8090 publicly.

v0.6 UPDATE (DB-per-tenant): P0 hardening added (login throttling, session revocation on password change/disable, opt-in Secure cookies via $env:GENZ_SECURE_COOKIES='1' behind HTTPS only). Multi-tenancy is now registry DB (genz_registry.sqlite3: tenants, subscriptions, routing, memberships, platform audit) + one DB per tenant (tenant_dbs/tenant_<id>.sqlite3), created by migrate_to_db_per_tenant.py / platform provisioning. Legacy genz_v03.sqlite3 is kept untouched as fallback; stop the app before re-running migration with --force. Restart both app.py and platform_dashboard.py after upgrading.

v0.7 UPDATE (Postgres schema-per-tenant, optional): set GENZ_DATABASE_URL to a Postgres database DSN and install psycopg (see requirements.txt) to run on Postgres instead of SQLite: registry schema genz_platform + tenant_<id> schemas in one database, routed by search_path. Migrate with: python migrate_sqlite_to_postgres.py --dsn "postgresql://user:pass@host:5432/genz" (app stopped; --force drops existing genz schemas). Unset GENZ_DATABASE_URL to stay on SQLite. New tenants provisioned through the platform dashboard get a tenant_<id> schema automatically in Postgres mode.

v0.8 UPDATE (HTTPS deployment): session cookies get the Secure flag automatically when GENZ_PUBLIC_BASE_URL starts with https://; added /healthz, GENZ_BIND_HOST/GENZ_PORT (and platform equivalents), and a production deployment kit in deploy/ (Caddyfile with automatic TLS, systemd units, env example) documented in DEPLOY.md.

v0.9 UPDATE (P1): sessions are now persisted in the registry DB (both SQLite and Postgres modes; SID cookie stores a random id, only its SHA-256 hash is kept) so logins survive restarts and revocation works across processes. Platform dashboard sessions persist the same way. Postgres wrapper extracted to pg_backend.py. Added stdlib test suite: python -m unittest discover -s tests

v1.0 UPDATE (P2 SaaS): plan limits enforced (Demo 5 users/50 assets, Trial 10/100, Starter 25/500, Business 100/2000, Enterprise unlimited) on user creation, asset creation and inventory import; send_renewal_reminders.py emails 30/7/1 days before expiry (once per threshold, cron in DEPLOY.md); platform dashboard can resend a pending administrator invitation; /tickets and /assets paginated at 50 per page.

v1.1 UPDATE (MFA): TOTP two-factor authentication for tenant admins (enrollment at /mfa/setup, recovery codes, disable with current code) and the platform super admin (header link). Login requires password then authenticator/recovery code via a 5-minute pending session. TOTP secrets are encrypted at rest with GENZ_MFA_KEY (12+ chars, must stay stable). Enrollment shows the base32 secret + otpauth URI for manual authenticator entry.

v1.3 UPDATE (self-serve signup + Stripe): enable with GENZ_SIGNUP_ENABLED=1. Public /signup (org name/code/industry/plan/admin) provisions a tenant in the registry + its own DB/schema; Trial (14 days) activates immediately with an invitation email, paid plans (Starter/Business/Enterprise) redirect to Stripe Checkout and activate only on the signature-verified checkout.session.completed webhook (POST /stripe/webhook), which creates the admin + invitation. Set GENZ_STRIPE_SECRET_KEY / GENZ_STRIPE_WEBHOOK_SECRET / GENZ_STRIPE_CURRENCY in deploy/genz.env. No real charges occur without your Stripe keys (test-mode keys recommended first).

v1.4 UPDATE (global/industry + localisation): INDUSTRY_PACKS per industry (ticket categories, asset types/locations, SLA hours, starter services and KB articles) applied at provisioning and ticket creation; organisation settings gained language/timezone/currency/date_format, wired into settings, ticket/audit/announcement timestamps, money formatting and the login page (en/fr/es/sw/ar via ?lang= or GENZ_DEFAULT_LANGUAGE). Also fixes: service-request link insert restored, ticket SLA snapshot schema creation on ticket create.

v1.5 UPDATE (compliance & data controls): organisation settings gained session_hours, password_min_length and audit_retention_days (enforced at login/MFA, password set/reset, and prune on settings save/audit export); admin tenant data export (ZIP of CSVs, no password hashes) and one-step tenant erasure (code + password confirmation, deletes registry rows/sessions and the tenant DB/schema) under Data controls on the settings page; audit-log CSV export; user erasure anonymises and disables an account. HTML lang follows GENZ_DEFAULT_LANGUAGE.

v1.6 UPDATE (API + webhooks): authenticated REST API under /api/v1 (Bearer tokens managed at Administration Settings > API Tokens, read/write scopes): GET/POST/PATCH tickets, GET/POST assets, GET /me, pagination/filtering, JSON errors. Outbound webhooks (Administration Settings > Webhooks) for ticket.created/updated, comment.added, asset.created, delivered by send_webhooks.py with X-Genz-Signature HMAC headers (cron in DEPLOY.md).

v1.7 UPDATE (MFA fix, green theme, nav): startup warns when GENZ_MFA_KEY is unset but MFA users exist (the cause of authenticator-code failures; recovery codes still work). Site theme changed to a deep-green palette in app and platform dashboard. The notifications nav link is labelled Notification Action Centre again (with unread count).

v1.8 UPDATE (themes + Action Centre restore): restored the full Notification Action Centre (/notification-actions with workflow readiness, widgets and Summary/Category/Priority/Queue/Overdue filters, plus /workflow-records) ported from the consolidated UAT app, with Action Centre + bell Notifications nav entries. Added theme toggle (header select, cookie-persisted): Default blue (restored), Green, Dark - applied to tenant app and platform dashboard. Startup warns when GENZ_MFA_KEY is unset but MFA users exist; Patoo MFA reset in the consolidated install after key-env diagnosis.

v1.9 UPDATE (themes fixed): theme CSS is now inside the stylesheet (previously appended after </style> and rendered as visible text, which also broke toggling). Default theme is a clean modern white/light design (white header with slate text, soft borders, blue accents); Green is a desaturated emerald-on-white theme and Dark a soft slate dark theme. Header Theme selector persists via cookie in both apps.

v1.10 UPDATE (themes fixed + Action Centre widgets): theme CSS moved inside the stylesheet (it previously leaked after </style> as visible page text and never applied); default is now a clean modern white theme, Green is a desaturated emerald theme and Dark a soft slate theme, switched instantly from the header Theme selector and persisted in a cookie. Notification Action Centre widgets and readiness rows are now clickable links to their filtered queues/destinations, and filter tabs preserve each others parameters.
