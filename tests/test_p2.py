import importlib.util, os, sys, tempfile, unittest
from datetime import date, timedelta
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.pop('GENZ_DATABASE_URL', None)
import app

def load_reminders():
    spec = importlib.util.spec_from_file_location('send_renewal_reminders', Path(__file__).resolve().parent.parent / 'send_renewal_reminders.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

class FakeConn:
    def __init__(self, users=0, assets=0):
        self.users, self.assets = users, assets
    def execute(self, sql, params=()):
        n = self.users if 'FROM users' in sql else self.assets
        outer = self
        class Cur:
            def fetchone(self):
                return [n]
        return Cur()

class PlanLimitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        app.REGISTRY_DB = Path(self.tmp.name) / 'registry.sqlite3'
        app.ROUTES.clear()
        app.init_registry()
        with app.registry_conn() as c:
            c.execute("INSERT INTO tenants(id,code,display_name,plan,status,db_file,created_at) VALUES(1,'demo','Demo','Demo','active','tenant_1.sqlite3',?)", (app.now(),))
            c.execute("INSERT INTO tenants(id,code,display_name,plan,status,db_file,created_at) VALUES(2,'ent','Ent','Enterprise','active','tenant_2.sqlite3',?)", (app.now(),))
    def tearDown(self):
        self.tmp.cleanup()
    def test_demo_user_limit(self):
        self.assertIsNone(app.plan_limit_message(FakeConn(users=4), 1, 'users'))
        msg = app.plan_limit_message(FakeConn(users=5), 1, 'users')
        self.assertIn('Demo', msg); self.assertIn('5 users', msg)
    def test_asset_limit_with_additional(self):
        self.assertIsNone(app.plan_limit_message(FakeConn(assets=49), 1, 'assets', 0))
        self.assertIsNotNone(app.plan_limit_message(FakeConn(assets=49), 1, 'assets', 1))
        self.assertIsNotNone(app.plan_limit_message(FakeConn(assets=50), 1, 'assets', 0))
    def test_enterprise_unlimited_and_unknown_tenant(self):
        self.assertIsNone(app.plan_limit_message(FakeConn(users=9999), 2, 'users'))
        self.assertIsNone(app.plan_limit_message(FakeConn(users=9999), 999, 'users'))

class RenewalReminderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        app.REGISTRY_DB = Path(self.tmp.name) / 'registry.sqlite3'
        app.ROUTES.clear()
        app.init_registry()
        self.today = date(2026, 12, 1)
        def add(tid, code, days, email='a@b.com', status='active'):
            with app.registry_conn() as c:
                c.execute("INSERT INTO tenants(id,code,display_name,plan,status,contact_email,renewal_date,db_file,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                          (tid, code, code.title(), 'Trial', status, email, (self.today + timedelta(days=days)).isoformat() if days is not None else None, f'tenant_{tid}.sqlite3', app.now()))
        add(1, 'due30', 30); add(2, 'due7', 7); add(3, 'due8', 8); add(4, 'past', -1)
        add(5, 'suspended', 30, status='suspended'); add(6, 'noemail', 30, email=None)
        self.mod = load_reminders()
    def tearDown(self):
        self.tmp.cleanup()
    def test_sends_only_due_thresholds_once(self):
        sent = []
        fake = lambda to, org, days, renewal: sent.append((to, org, days, renewal))
        out = self.mod.run_reminders(today=self.today, sender=fake)
        self.assertEqual(sorted(x[4] for x in out), [7, 30])
        self.assertEqual(len(sent), 2)
        out2 = self.mod.run_reminders(today=self.today, sender=fake)
        self.assertEqual(out2, [])
        self.assertEqual(len(sent), 2)
    def test_dry_run_records_nothing(self):
        fake = lambda *a: (_ for _ in ()).throw(AssertionError('must not send in dry run'))
        out = self.mod.run_reminders(today=self.today, dry_run=True, sender=fake)
        self.assertEqual(len(out), 2)
        sent = []
        out2 = self.mod.run_reminders(today=self.today, sender=lambda *a: sent.append(a))
        self.assertEqual(len(out2), 2)

if __name__ == '__main__':
    unittest.main()
