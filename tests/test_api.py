import hashlib, hmac, importlib.util, json, os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.pop('GENZ_DATABASE_URL', None)
import app

def load_sender():
    spec = importlib.util.spec_from_file_location('send_webhooks', Path(__file__).resolve().parent.parent / 'send_webhooks.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

class WebhookTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        app.REGISTRY_DB = Path(self.tmp.name) / 'registry.sqlite3'
        app.TENANT_DIR = Path(self.tmp.name) / 'tenant_dbs'
        app.ROUTES.clear()
        app.clear_tenant_context()
        app.init_registry()
        self.tid, _ = app._provision_signup('apitest', 'API Test Co', 'General', 'Trial', 'boss@api.test', 'boss', 'active', '2027-02-01', make_admin=True)
        app.set_tenant_context(tid=self.tid)
        with app.conn() as c:
            self.hook_id = c.execute("INSERT INTO webhooks(tenant_id,url,events,secret,active,created_at) VALUES(?,?,?, ?,1,?)",
                                     (self.tid, 'https://hooks.example.com/x', json.dumps(['ticket.created']), 'test-secret', app.now())).lastrowid
        self.mod = load_sender()

    def tearDown(self):
        self.tmp.cleanup()

    def test_emit_queues_only_subscribed_events(self):
        with app.conn() as c:
            app.emit_event(c, self.tid, 'ticket.created', {'event': 'ticket.created', 'ticket_id': 7})
            app.emit_event(c, self.tid, 'asset.created', {'event': 'asset.created', 'asset_id': 3})
            rows = c.execute('SELECT event,status FROM webhook_deliveries').fetchall()
            self.assertEqual([(r['event'], r['status']) for r in rows], [('ticket.created', 'Pending')])

    def test_process_delivers_and_signs(self):
        with app.conn() as c:
            app.emit_event(c, self.tid, 'ticket.created', {'event': 'ticket.created', 'ticket_id': 7})
        captured = {}
        def fake_poster(url, secret, event, delivery_id, body):
            captured['url'] = url
            captured['event'] = event
            captured['sig'] = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
            captured['body'] = body
            return 200
        with app.conn() as c:
            counts = self.mod.process_tenant(c, poster=fake_poster)
            self.assertEqual(counts, {'pending': 1, 'sent': 1, 'failed': 0})
            row = c.execute('SELECT status,response_code FROM webhook_deliveries').fetchone()
            self.assertEqual((row['status'], row['response_code']), ('Delivered', 200))
        self.assertEqual(captured['event'], 'ticket.created')
        self.assertEqual(json.loads(captured['body'])['ticket_id'], 7)

    def test_process_failure_and_dry_run(self):
        with app.conn() as c:
            app.emit_event(c, self.tid, 'ticket.created', {'event': 'ticket.created', 'ticket_id': 8})
            counts = self.mod.process_tenant(c, poster=lambda *a: 500)
            self.assertEqual(counts['failed'], 1)
            self.assertEqual(c.execute('SELECT status FROM webhook_deliveries').fetchone()[0], 'Failed')

if __name__ == '__main__':
    unittest.main()
