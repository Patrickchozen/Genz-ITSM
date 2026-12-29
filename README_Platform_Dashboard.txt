Genz Universal ITSM v0.5 Platform Super Admin Dashboard - Local UAT

BACK UP the whole app folder and genz_v03.sqlite3.
1. Extract app.py, platform_admin.py, platform_dashboard.py, genz_logo.png into your existing Genz ITSM folder.
2. Stop the old application and back up the SQLite file.
3. Open PowerShell and set a UNIQUE platform password for this session:
   $env:GENZ_PLATFORM_ADMIN_PASSWORD = Read-Host "Set platform password"
4. Run: python platform_dashboard.py
5. Browse to http://127.0.0.1:8090 and sign in.
6. In a second PowerShell window run: python app.py
7. Browse to http://127.0.0.1:8080 for tenant login.

Dashboard: tenant list, user/asset/ticket counts, create organization + first admin, plan/status updates, platform audit summary.
This is LOCAL-ONLY testing. No HTTPS, MFA, durable admin sessions, rate limiting, invitation delivery, billing, full security isolation review or production-grade admin authentication. Never expose port 8090 publicly. Do not use real subscriber data yet.
