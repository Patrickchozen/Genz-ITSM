"""Send subscription renewal reminder emails (30 / 7 / 1 days before expiry).

Run daily from cron/systemd-timer, e.g.:
  0 8 * * * genz python3 /opt/genz-itsm/send_renewal_reminders.py
Reminders are recorded in the registry (renewal_reminders table) so each
threshold is sent at most once per tenant per renewal date.
Requires SMTP env vars (GENZ_SMTP_HOST/FROM/USER/PASSWORD/PORT).
"""
import argparse, os, smtplib, ssl, sys
from datetime import date
from email.message import EmailMessage
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import app

THRESHOLDS = (30, 7, 1)

def send_reminder(to, org_name, days_left, renewal_date):
    host = os.environ.get('GENZ_SMTP_HOST', '')
    sender = os.environ.get('GENZ_SMTP_FROM', '')
    if not host or not sender:
        raise RuntimeError('SMTP configuration missing (GENZ_SMTP_HOST/GENZ_SMTP_FROM)')
    port = int(os.environ.get('GENZ_SMTP_PORT', '587'))
    user = os.environ.get('GENZ_SMTP_USER', '')
    password = os.environ.get('GENZ_SMTP_PASSWORD', '')
    msg = EmailMessage()
    msg['From'] = sender
    msg['To'] = to
    msg['Subject'] = 'Genz ITSM subscription renewal reminder'
    when = 'today' if days_left == 0 else f'in {days_left} day(s)'
    msg.set_content(
        f'Hello,\n\nThe Genz ITSM subscription for {org_name} renews on {renewal_date} ({when}).\n'
        'Please renew before that date to keep your workspace active.\n\n'
        '— Genz ITSM\n')
    ctx = ssl.create_default_context()
    if os.environ.get('GENZ_SMTP_SSL', '0') == '1':
        with smtplib.SMTP_SSL(host, port, timeout=12, context=ctx) as server:
            if user:
                server.login(user, password)
            server.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=12) as server:
            server.ehlo()
            server.starttls(context=ctx)
            server.ehlo()
            if user:
                server.login(user, password)
            server.send_message(msg)
    return True

def run_reminders(today=None, dry_run=False, sender=None):
    today = today or date.today()
    sender = sender or send_reminder
    sent = []
    with app.registry_conn() as rc:
        rc.execute('''CREATE TABLE IF NOT EXISTS renewal_reminders(
            tenant_id INTEGER NOT NULL, renewal_date TEXT NOT NULL, threshold INTEGER NOT NULL,
            sent_at TEXT NOT NULL, PRIMARY KEY(tenant_id, renewal_date, threshold))''')
        rc.commit()
        rows = rc.execute("SELECT id,display_name,contact_email,renewal_date FROM tenants WHERE status='active' AND renewal_date IS NOT NULL AND contact_email IS NOT NULL").fetchall()
        for r in rows:
            try:
                renewal = date.fromisoformat(r['renewal_date'])
            except (TypeError, ValueError):
                continue
            days = (renewal - today).days
            if days not in THRESHOLDS:
                continue
            already = rc.execute('SELECT 1 FROM renewal_reminders WHERE tenant_id=? AND renewal_date=? AND threshold=?', (r['id'], r['renewal_date'], days)).fetchone()
            if already:
                continue
            entry = (r['id'], r['display_name'], r['contact_email'], r['renewal_date'], days)
            if dry_run:
                sent.append(entry)
                continue
            sender(r['contact_email'], r['display_name'], days, r['renewal_date'])
            rc.execute('INSERT INTO renewal_reminders(tenant_id,renewal_date,threshold,sent_at) VALUES(?,?,?,?)', (r['id'], r['renewal_date'], days, app.now()))
            rc.commit()
            sent.append(entry)
    return sent

def main():
    p = argparse.ArgumentParser(description='Send Genz ITSM renewal reminders (30/7/1 days)')
    p.add_argument('--dry-run', action='store_true', help='list due reminders without sending or recording')
    args = p.parse_args()
    app.init_registry()
    try:
        sent = run_reminders(dry_run=args.dry_run)
    except Exception as e:
        print(f'renewal reminders failed: {e}', file=sys.stderr)
        return 1
    for tid, name, email, renewal, days in sent:
        print(f"{'would send' if args.dry_run else 'sent'} tenant={tid} org={name} email={email} renewal={renewal} days_left={days}")
    if not sent:
        print('no reminders due')
    return 0

if __name__ == '__main__':
    sys.exit(main())
