import os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.pop('GENZ_DATABASE_URL', None)
import app

class ComplianceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        app.REGISTRY_DB = Path(self.tmp.name) / 'registry.sqlite3'
        app.TENANT_DIR = Path(self.tmp.name) / 'tenant_dbs'
        app.ROUTES.clear()
        app.clear_tenant_context()
        app.init_registry()
        self.tid, _ = app._provision_signup('compco', 'Comp Co', 'General', 'Trial', 'boss@comp.test', 'boss', 'active', '2027-02-01', make_admin=True)
        app.set_tenant_context(tid=self.tid)

    def tearDown(self):
        self.tmp.cleanup()

    def test_policy_defaults_and_stored(self):
        with app.conn() as c:
            self.assertEqual(app.org_setting_int(c, self.tid, 'password_min_length', 12), 12)
            self.assertEqual(app.org_setting_int(c, self.tid, 'session_hours', 8), 8)
            self.assertEqual(app.org_setting_int(c, self.tid, 'audit_retention_days', 365), 365)
            c.execute("UPDATE organization_settings SET password_min_length=8,session_hours=4,audit_retention_days=90 WHERE tenant_id=?", (self.tid,))
            self.assertEqual(app.org_setting_int(c, self.tid, 'password_min_length', 12), 8)
            self.assertEqual(app.org_setting_int(c, self.tid, 'session_hours', 8), 4)

    def test_prune_audit_respects_retention(self):
        with app.conn() as c:
            c.execute("INSERT INTO audit(tenant_id,actor_id,action,object_type,object_id,at) VALUES(?,?,?,?,?,?)", (self.tid, 1, 'old', 'ticket', 1, '2020-01-01T00:00:00+00:00'))
            c.execute("INSERT INTO audit(tenant_id,actor_id,action,object_type,object_id,at) VALUES(?,?,?,?,?,?)", (self.tid, 1, 'recent', 'ticket', 2, app.now()))
            c.execute("UPDATE organization_settings SET audit_retention_days=365 WHERE tenant_id=?", (self.tid,))
            app.prune_audit(c, self.tid)
            actions = [r[0] for r in c.execute("SELECT action FROM audit WHERE tenant_id=? ORDER BY id", (self.tid,)).fetchall()]
            self.assertEqual(actions, ['recent'])
            c.execute("UPDATE organization_settings SET audit_retention_days=0 WHERE tenant_id=?", (self.tid,))
            c.execute("INSERT INTO audit(tenant_id,actor_id,action,object_type,object_id,at) VALUES(?,?,?,?,?,?)", (self.tid, 1, 'old2', 'ticket', 3, '2020-01-01T00:00:00+00:00'))
            app.prune_audit(c, self.tid)
            self.assertEqual(c.execute("SELECT count(*) FROM audit WHERE action='old2'").fetchone()[0], 1)

    def test_erase_tenant_removes_registry_and_db(self):
        db_file = app.TENANT_DIR / f'tenant_{self.tid}.sqlite3'
        self.assertTrue(db_file.exists())
        app.erase_tenant(self.tid)
        if db_file.exists():  # Windows may keep the file open; erasure truncates it instead
            import sqlite3 as _sq
            _c = _sq.connect(db_file)
            self.assertEqual(_c.execute('SELECT count(*) FROM users').fetchone()[0], 0)
            self.assertEqual(_c.execute('SELECT count(*) FROM tenants').fetchone()[0], 0)
            _c.close()
        with app.registry_conn() as c:
            self.assertIsNone(c.execute('SELECT 1 FROM tenants WHERE id=?', (self.tid,)).fetchone())
            self.assertEqual(c.execute('SELECT count(*) FROM memberships WHERE tenant_id=?', (self.tid,)).fetchone()[0], 0)
            self.assertEqual(c.execute('SELECT count(*) FROM sessions WHERE tenant_id=?', (self.tid,)).fetchone()[0], 0)
        self.assertIsNone(app.tenant_db_path(self.tid))

if __name__ == '__main__':
    unittest.main()
