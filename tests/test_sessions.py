import os, sys, tempfile, time, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.pop('GENZ_DATABASE_URL', None)
import app

class SessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        app.REGISTRY_DB = Path(self.tmp.name) / 'registry.sqlite3'
        app.TENANT_DIR = Path(self.tmp.name) / 'tenant_dbs'
        app.ROUTES.clear()
        app.clear_tenant_context()
        app.init_registry()

    def tearDown(self):
        self.tmp.cleanup()

    def test_create_and_get_roundtrip(self):
        sid = app.create_session(7, 42)
        row = app.get_session(sid)
        self.assertIsNotNone(row)
        self.assertEqual(row['user_id'], 7)
        self.assertEqual(row['tenant_id'], 42)
        self.assertTrue(row['csrf'])

    def test_sid_stored_hashed(self):
        sid = app.create_session(1, 1)
        with app.registry_conn() as c:
            rows = c.execute('SELECT sid_hash FROM sessions').fetchall()
        self.assertEqual(rows[0]['sid_hash'], app._sid_hash(sid))
        self.assertNotEqual(rows[0]['sid_hash'], sid)

    def test_revoke_keeps_current(self):
        keep = app.create_session(5, 9)
        app.create_session(5, 9)
        app.create_session(6, 9)
        app.revoke_user_sessions(5, 9, keep_sid=keep)
        self.assertIsNotNone(app.get_session(keep))
        with app.registry_conn() as c:
            self.assertEqual(c.execute('SELECT count(*) FROM sessions WHERE user_id=5').fetchone()[0], 1)
            self.assertEqual(c.execute('SELECT count(*) FROM sessions WHERE user_id=6').fetchone()[0], 1)

    def test_delete_and_expired_cleanup_on_create(self):
        sid = app.create_session(1, 1, ttl=-1)
        self.assertIsNotNone(app.get_session(sid))  # expired rows are cleaned on next create
        app.create_session(2, 1)
        self.assertIsNone(app.get_session(sid))

    def test_unknown_sid(self):
        self.assertIsNone(app.get_session('nope'))
        self.assertIsNone(app.get_session(None))

if __name__ == '__main__':
    unittest.main()
