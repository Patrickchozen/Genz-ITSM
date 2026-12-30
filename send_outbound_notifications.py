"""Send queued outbound notification emails (ticket/comment alerts).

Rows are queued by app.queue_email into each tenant's outbound_notifications
table (channel='email', status='Pending', payload JSON {to, subject, body}).
Run periodically, e.g. every 5 minutes from cron:
  */5 * * * * genz cd /opt/genz-itsm && set -a && . deploy/genz.env && set +a && python3 send_outbound_notifications.py
Sent rows become 'Sent'; undeliverable/failed rows become 'Failed' (payload kept for inspection).
Requires the GENZ_SMTP_* env vars.
"""
import argparse, json, os, smtplib, ssl, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import app

def send_email(to, subject, body):
    host = os.environ.get('GENZ_SMTP_HOST', '')
    sender = os.environ.get('GENZ_SMTP_FROM', '')
    if not host or not sender:
        raise RuntimeError('SMTP configuration missing (GENZ_SMTP_HOST/GENZ_SMTP_FROM)')
    port = int(os.environ.get('GENZ_SMTP_PORT', '587'))
    user = os.environ.get('GENZ_SMTP_USER', '')
    password = os.environ.get('GENZ_SMTP_PASSWORD', '')
    msg = app.EmailMessage()
    msg['From'] = sender
    msg['To'] = to
    msg['Subject'] = subject
    msg.set_content(body)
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

def process_tenant(c, sender=None, dry_run=False, limit=50):
    sender = sender or send_email
    counts = {'pending': 0, 'sent': 0, 'failed': 0}
    rows = c.execute("SELECT * FROM outbound_notifications WHERE channel='email' AND status='Pending' ORDER BY id LIMIT ?", (limit,)).fetchall()
    counts['pending'] = len(rows)
    for row in rows:
        try:
            payload = json.loads(row['payload'] or '{}')
        except Exception:
            payload = {}
        to = payload.get('to')
        if not to:
            usr = c.execute('SELECT recovery_email FROM users WHERE id=?', (row['recipient_user_id'],)).fetchone()
            to = usr['recovery_email'] if usr else None
        if not to:
            counts['failed'] += 1
            if not dry_run:
                c.execute("UPDATE outbound_notifications SET status='Failed' WHERE id=?", (row['id'],))
            continue
        if dry_run:
            counts['sent'] += 1  # would-send count in dry-run mode
            continue
        try:
            sender(to, payload.get('subject') or 'Genz ITSM notification', payload.get('body') or '')
            c.execute("UPDATE outbound_notifications SET status='Sent' WHERE id=?", (row['id'],))
            counts['sent'] += 1
        except Exception:
            c.execute("UPDATE outbound_notifications SET status='Failed' WHERE id=?", (row['id'],))
            counts['failed'] += 1
    return counts

def run(sender=None, dry_run=False, limit=50):
    totals = {'pending': 0, 'sent': 0, 'failed': 0}
    for cand in app.tenant_candidates():
        app.set_tenant_context(path=cand)
        with app.conn() as c:
            counts = process_tenant(c, sender=sender, dry_run=dry_run, limit=limit)
        for k in totals:
            totals[k] += counts[k]
        print(f'{cand}: {counts}')
    return totals

def main():
    p = argparse.ArgumentParser(description='Send queued outbound notification emails')
    p.add_argument('--dry-run', action='store_true', help='list pending counts without sending or updating rows')
    p.add_argument('--limit', type=int, default=50, help='max rows per tenant per run (default 50)')
    args = p.parse_args()
    app.init_registry()
    try:
        totals = run(dry_run=args.dry_run, limit=args.limit)
    except Exception as e:
        print(f'outbound notifications failed: {e}', file=sys.stderr)
        return 1
    print(f"done: pending={totals['pending']} sent={totals['sent']} failed={totals['failed']}" + (' (dry run)' if args.dry_run else ''))
    return 0

if __name__ == '__main__':
    sys.exit(main())
