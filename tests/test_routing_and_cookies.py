import os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.pop('GENZ_DATABASE_URL', None)
os.environ.pop('GENZ_PUBLIC_BASE_URL', None)
os.environ.pop('GENZ_SECURE_COOKIES', None)
import app

class SecureCookieTests(unittest.TestCase):
    def setUp(self):
        os.environ.pop('GENZ_PUBLIC_BASE_URL', None)
        os.environ.pop('GENZ_SECURE_COOKIES', None)
    def tearDown(self):
        os.environ.pop('GENZ_PUBLIC_BASE_URL', None)
        os.environ.pop('GENZ_SECURE_COOKIES', None)
    def test_none_by_default(self):
        self.assertEqual(app.secure_cookie(), '')
    def test_https_base_url(self):
        os.environ['GENZ_PUBLIC_BASE_URL'] = 'https://app.example.com'
        self.assertEqual(app.secure_cookie(), '; Secure')
    def test_http_base_url(self):
        os.environ['GENZ_PUBLIC_BASE_URL'] = 'http://127.0.0.1:8080'
        self.assertEqual(app.secure_cookie(), '')
    def test_explicit_flag(self):
        os.environ['GENZ_SECURE_COOKIES'] = '1'
        self.assertEqual(app.secure_cookie(), '; Secure')

class RoutingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        app.REGISTRY_DB = Path(self.tmp.name) / 'registry.sqlite3'
        app.TENANT_DIR = Path(self.tmp.name) / 'tenant_dbs'
        app.ROUTES.clear()
        app.clear_tenant_context()
        app.init_registry()
        with app.registry_conn() as c:
            c.execute("INSERT INTO tenants(id,code,display_name,status,db_file,created_at) VALUES(7,'acme','Acme Ltd','active','tenant_7.sqlite3',?)", (app.now(),))

    def tearDown(self):
        self.tmp.cleanup()

    def test_tenant_db_path_and_context(self):
        app.init_tenant_db(app.TENANT_DIR / 'tenant_7.sqlite3', 7, 'acme')
        self.assertEqual(app.tenant_db_path(7), app.TENANT_DIR / 'tenant_7.sqlite3')
        app.clear_tenant_context()
        found = app.set_tenant_context(code='acme')
        self.assertEqual(found, app.TENANT_DIR / 'tenant_7.sqlite3')
        with app.conn() as c:
            self.assertEqual(c.execute('SELECT name FROM tenants WHERE id=7').fetchone()['name'], 'acme')
            self.assertEqual(c.execute('SELECT count(*) FROM tickets').fetchone()[0], 0)

    def test_unknown_code_fallback_none(self):
        self.assertIsNone(app.tenant_path_by_code('missing'))

    def test_tenant_options_lists_active(self):
        html = app.tenant_options()
        self.assertIn('acme', html)
        self.assertIn('Acme Ltd', html)

if __name__ == '__main__':
    unittest.main()
