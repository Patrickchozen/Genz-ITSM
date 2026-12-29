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
