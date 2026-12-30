import importlib.util, json, os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.pop('GENZ_DATABASE_URL', None)
import app

def load_sender():
    spec = importlib.util.spec_from_file_location('send_outbound_notifications', Path(__file__).resolve().parent.parent / 'send_outbound_notifications.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

class OutboundTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        app.REGISTRY_DB = Path(self.tmp.name) / 'registry.sqlite3'
        app.TENANT_DIR = Path(self.tmp.name) / 'tenant_dbs'
        app.ROUTES.clear()
        app.init_registry()
        app.init_tenant_db(app.TENANT_DIR / 'tenant_1.sqlite3', 1, 'genz')
        with app.registry_conn() as c:
            c.execute("INSERT INTO tenants(id,code,display_name,plan,status,db_file,created_at) VALUES(1,'genz','Genz','Trial','active','tenant_1.sqlite3',?)", (app.now(),))
        app.set_tenant_context(tid=1)
        with app.conn() as c:
            c.execute("INSERT INTO users(id,tenant_id,username,role,password,active,recovery_email,email_verified) VALUES(1,1,'req','requester','x',1,'req@example.com',1)")
            c.execute("INSERT INTO users(id,tenant_id,username,role,password,active) VALUES(2,1,'noemail','agent','x',1)")
        self.mod = load_sender()

    def tearDown(self):
        self.tmp.cleanup()

    def _queue(self):
        with app.conn() as c:
            app.queue_email(c, 1, 1, 'Subj', 'Body')
            app.queue_email(c, 1, 2, 'NoEmail', 'Body')  # skipped: no recovery email
            app.queue_email(c, 1, None, 'Nobody', 'Body')  # skipped: no recipient

    def test_queue_and_send(self):
        self._queue()
        sent = []
        with app.conn() as c:
            rows = c.execute("SELECT status,payload FROM outbound_notifications").fetchall()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['status'], 'Pending')
            self.assertEqual(json.loads(rows[0]['payload'])['to'], 'req@example.com')
            counts = self.mod.process_tenant(c, sender=lambda to, s, b: sent.append((to, s, b)))
            self.assertEqual(counts, {'pending': 1, 'sent': 1, 'failed': 0})
            self.assertEqual(sent[0][0], 'req@example.com')
            self.assertEqual(c.execute("SELECT status FROM outbound_notifications").fetchone()[0], 'Sent')

    def test_failed_delivery_marks_failed(self):
        self._queue()
        def boom(*a):
            raise RuntimeError('smtp down')
        with app.conn() as c:
            counts = self.mod.process_tenant(c, sender=boom)
            self.assertEqual(counts['failed'], 1)
            self.assertEqual(c.execute("SELECT status FROM outbound_notifications").fetchone()[0], 'Failed')

    def test_missing_recipient_email_fails_row(self):
        with app.conn() as c:
            c.execute("INSERT INTO outbound_notifications(tenant_id,recipient_user_id,channel,payload,status,created_at) VALUES(1,2,'email','{}','Pending',?)", (app.now(),))
            counts = self.mod.process_tenant(c, sender=lambda *a: None)
            self.assertEqual(counts['failed'], 1)

    def test_dry_run_leaves_pending(self):
        self._queue()
        with app.conn() as c:
            counts = self.mod.process_tenant(c, sender=lambda *a: (_ for _ in ()).throw(AssertionError('must not send')), dry_run=True)
            self.assertEqual(counts['pending'], 1)
            self.assertEqual(c.execute("SELECT status FROM outbound_notifications").fetchone()[0], 'Pending')

if __name__ == '__main__':
    unittest.main()
