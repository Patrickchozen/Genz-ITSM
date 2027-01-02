"""Deliver queued webhook notifications (ticket/comment/asset events).

Events are queued by app.emit_event into each tenant's webhook_deliveries
table. This sender POSTs each pending delivery as JSON with headers:
  X-Genz-Event, X-Genz-Delivery, X-Genz-Signature: sha256=HMAC(secret, body)
Run every few minutes from cron, e.g. alongside send_outbound_notifications.py.
2xx responses mark deliveries Delivered; everything else marks them Failed.
"""
import argparse, hashlib, hmac, json, sys, urllib.error, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import app

def send_webhook(url, secret, event, delivery_id, body):
    sig = hmac.new(str(secret).encode(), body, hashlib.sha256).hexdigest()
    req = urllib.request.Request(url, data=body, method='POST', headers={
        'Content-Type': 'application/json',
        'X-Genz-Event': event,
        'X-Genz-Delivery': str(delivery_id),
        'X-Genz-Signature': 'sha256=' + sig})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code

def process_tenant(c, poster=None, dry_run=False, limit=50):
    poster = poster or send_webhook
    counts = {'pending': 0, 'sent': 0, 'failed': 0}
    rows = c.execute("SELECT d.*,w.url,w.secret,w.active FROM webhook_deliveries d LEFT JOIN webhooks w ON w.id=d.webhook_id WHERE d.status='Pending' ORDER BY d.id LIMIT ?", (limit,)).fetchall()
    counts['pending'] = len(rows)
    for row in rows:
        if not row['url'] or not row['active']:
            counts['failed'] += 1
            if not dry_run:
                c.execute("UPDATE webhook_deliveries SET status='Failed' WHERE id=?", (row['id'],))
            continue
        if dry_run:
            counts['sent'] += 1
            continue
        body = (row['payload'] or '{}').encode()
        try:
            code = poster(row['url'], row['secret'], row['event'], row['id'], body)
        except Exception:
            code = None
        if code and 200 <= int(code) < 300:
            c.execute("UPDATE webhook_deliveries SET status='Delivered',response_code=?,delivered_at=? WHERE id=?", (int(code), app.now(), row['id']))
            counts['sent'] += 1
        else:
            c.execute("UPDATE webhook_deliveries SET status='Failed',response_code=? WHERE id=?", (int(code) if code else None, row['id']))
            counts['failed'] += 1
    return counts

def run(poster=None, dry_run=False, limit=50):
    totals = {'pending': 0, 'sent': 0, 'failed': 0}
    for cand in app.tenant_candidates():
        app.set_tenant_context(path=cand)
        with app.conn() as c:
            counts = process_tenant(c, poster=poster, dry_run=dry_run, limit=limit)
        for k in totals:
            totals[k] += counts[k]
        print(f'{cand}: {counts}')
    return totals

def main():
    p = argparse.ArgumentParser(description='Deliver queued webhook notifications')
    p.add_argument('--dry-run', action='store_true', help='count pending deliveries without sending or updating rows')
    p.add_argument('--limit', type=int, default=50, help='max rows per tenant per run (default 50)')
    args = p.parse_args()
    app.init_registry()
    try:
        totals = run(dry_run=args.dry_run, limit=args.limit)
    except Exception as e:
        print(f'webhook delivery failed: {e}', file=sys.stderr)
        return 1
    print(f"done: pending={totals['pending']} sent={totals['sent']} failed={totals['failed']}" + (' (dry run)' if args.dry_run else ''))
    return 0

if __name__ == '__main__':
    sys.exit(main())
