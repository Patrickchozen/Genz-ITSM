import hashlib, hmac, io, json, os, sys, tempfile, time, unittest, urllib.parse, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.pop('GENZ_DATABASE_URL', None)
import app

class SignupEnabledTests(unittest.TestCase):
    def setUp(self):
        self.old = os.environ.pop('GENZ_SIGNUP_ENABLED', None)
    def tearDown(self):
        os.environ.pop('GENZ_SIGNUP_ENABLED', None)
        if self.old is not None:
            os.environ['GENZ_SIGNUP_ENABLED'] = self.old
    def test_enabled_by_default(self):
        self.assertTrue(app.signup_enabled())
    def test_disabled_only_when_zero(self):
        os.environ['GENZ_SIGNUP_ENABLED'] = '0'
        self.assertFalse(app.signup_enabled())
        os.environ['GENZ_SIGNUP_ENABLED'] = '1'
        self.assertTrue(app.signup_enabled())

class SignupValidationTests(unittest.TestCase):
    def test_valid(self):
        self.assertIsNone(app._signup_error('acme-ltd', 'Acme Ltd', 'a@b.com', 'boss', 'Retail', 'Trial'))
    def test_bad_code(self):
        self.assertIsNotNone(app._signup_error('Bad Code', 'Acme', 'a@b.com', 'boss', 'Retail', 'Trial'))
        self.assertIsNotNone(app._signup_error('x' * 41, 'Acme', 'a@b.com', 'boss', 'Retail', 'Trial'))
    def test_bad_email_and_plan(self):
        self.assertIsNotNone(app._signup_error('acme', 'Acme', 'nope', 'boss', 'Retail', 'Trial'))
        self.assertIsNotNone(app._signup_error('acme', 'Acme', 'a@b.com', 'boss', 'Retail', 'Gold'))
        self.assertIsNotNone(app._signup_error('acme', 'Acme', 'a@b.com', 'boss', 'Moon', 'Trial'))

class StripeSignatureTests(unittest.TestCase):
    def _sign(self, body, secret='whsec_test', t=None):
        t = t or int(time.time())
        sig = hmac.new(secret.encode(), f'{t}.'.encode() + body, hashlib.sha256).hexdigest()
        return f't={t},v1={sig}'
    def test_valid(self):
        body = b'{"type":"checkout.session.completed"}'
        self.assertTrue(app._stripe_signature_ok(body, self._sign(body), 'whsec_test'))
    def test_tampered_and_old(self):
        body = b'{"a":1}'
        self.assertFalse(app._stripe_signature_ok(body + b'x', self._sign(body), 'whsec_test'))
        self.assertFalse(app._stripe_signature_ok(body, self._sign(body, t=int(time.time()) - 1000), 'whsec_test'))
        self.assertFalse(app._stripe_signature_ok(body, 'garbage', 'whsec_test'))

class StripeCheckoutTests(unittest.TestCase):
    def test_checkout_url_and_payload(self):
        captured = {}
        class FakeResp(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *a): return False
        orig = urllib.request.urlopen
        def fake_urlopen(req, timeout=None):
            captured['url'] = req.full_url
            captured['auth'] = req.headers.get('Authorization')
            captured['data'] = urllib.parse.parse_qs(req.data.decode())
            return FakeResp(json.dumps({'url': 'https://checkout.stripe.com/test123'}).encode())
        os.environ['GENZ_STRIPE_SECRET_KEY'] = 'sk_test_123'
        try:
            urllib.request.urlopen = fake_urlopen
            url = app._stripe_checkout_url('acme', 'Starter', 'https://app.example.com')
        finally:
            urllib.request.urlopen = orig
            os.environ.pop('GENZ_STRIPE_SECRET_KEY', None)
        self.assertEqual(url, 'https://checkout.stripe.com/test123')
        self.assertEqual(captured['auth'], 'Bearer sk_test_123')
        self.assertEqual(captured['data']['line_items[0][price_data][unit_amount]'], ['2900'])
        self.assertEqual(captured['data']['metadata[tenant_code]'], ['acme'])
        self.assertEqual(captured['data']['success_url'], ['https://app.example.com/signup/success?tenant=acme'])

class ProvisionSignupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        app.REGISTRY_DB = Path(self.tmp.name) / 'registry.sqlite3'
        app.TENANT_DIR = Path(self.tmp.name) / 'tenant_dbs'
        app.ROUTES.clear()
        app.clear_tenant_context()
        app.init_registry()
    def tearDown(self):
        self.tmp.cleanup()
    def test_trial_provision_creates_admin_and_invitation(self):
        tid, token = app._provision_signup('newco', 'New Co', 'Retail', 'Trial', 'boss@newco.test', 'boss', 'active', '2027-01-01', make_admin=True)
        self.assertTrue(token)
        with app.registry_conn() as c:
            row = c.execute('SELECT status,plan,db_file FROM tenants WHERE id=?', (tid,)).fetchone()
            self.assertEqual((row['status'], row['plan'], row['db_file']), ('active', 'Trial', f'tenant_{tid}.sqlite3'))
            self.assertEqual(c.execute('SELECT username,role,active FROM memberships').fetchone()[0], 'boss')
        app.set_tenant_context(tid=tid)
        with app.conn() as c:
            usr = c.execute('SELECT username,role,active FROM users').fetchone()
            self.assertEqual((usr['username'], usr['role'], usr['active']), ('boss', 'admin', 0))
            inv = c.execute('SELECT token_hash FROM tenant_invitations').fetchone()
            self.assertEqual(inv[0], hashlib.sha256(token.encode()).hexdigest())
            self.assertIsNotNone(c.execute("SELECT service_name FROM service_catalogue WHERE service_name='POS Support'").fetchone())
    def test_paid_provision_without_admin(self):
        tid, token = app._provision_signup('paidco', 'Paid Co', 'General', 'Starter', 'a@paid.test', 'boss', 'suspended', '2027-01-01', make_admin=False)
        self.assertIsNone(token)
        app.set_tenant_context(tid=tid)
        with app.conn() as c:
            self.assertEqual(c.execute('SELECT count(*) FROM users').fetchone()[0], 0)

if __name__ == '__main__':
    unittest.main()
