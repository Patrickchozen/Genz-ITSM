import base64, hashlib, hmac, os, sys, time, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.pop('GENZ_DATABASE_URL', None)
import app

SECRET = 'JBSWY3DPEHPK3PXP'

def hotp(secret_b32, counter):
    key = base64.b32decode(secret_b32)
    h = hmac.new(key, counter.to_bytes(8, 'big'), hashlib.sha1).digest()
    o = h[-1] & 15
    return str((int.from_bytes(h[o:o+4], 'big') & 0x7fffffff) % 1000000).zfill(6)

class TotpTests(unittest.TestCase):
    def test_valid_code_and_window(self):
        now = int(time.time()) // 30
        self.assertTrue(app.verify_totp(SECRET, hotp(SECRET, now)))
        self.assertTrue(app.verify_totp(SECRET, hotp(SECRET, now - 1)))
        bad = '000000' if hotp(SECRET, now) != '000000' else '111111'
        self.assertFalse(app.verify_totp(SECRET, bad))
    def test_malformed(self):
        self.assertFalse(app.verify_totp(SECRET, '12345'))
        self.assertFalse(app.verify_totp(SECRET, 'abcdef'))
        self.assertFalse(app.verify_totp('!!!', '123456'))
        self.assertFalse(app.verify_totp(SECRET, None))
    def test_generated_secret_verifies(self):
        s = app.totp_generate_secret()
        self.assertTrue(app.verify_totp(s, hotp(s, int(time.time()) // 30)))
    def test_uri(self):
        uri = app.totp_uri('a@b.com', SECRET)
        self.assertTrue(uri.startswith('otpauth://totp/'))
        self.assertIn('secret=' + SECRET, uri)
        self.assertIn('issuer=Genz%20ITSM', uri)

class EncryptSecretTests(unittest.TestCase):
    def setUp(self):
        self.key = os.environ.get('GENZ_MFA_KEY')
        os.environ['GENZ_MFA_KEY'] = 'unit-test-mfa-key-1234567890'
    def tearDown(self):
        if self.key is None:
            os.environ.pop('GENZ_MFA_KEY', None)
        else:
            os.environ['GENZ_MFA_KEY'] = self.key
    def test_roundtrip(self):
        enc = app.encrypt_secret(SECRET)
        self.assertNotIn(SECRET, enc)
        self.assertEqual(app.decrypt_secret(enc), SECRET)
    def test_tamper_detected(self):
        enc = app.encrypt_secret(SECRET)
        raw = bytearray(base64.b64decode(enc))
        raw[-1] ^= 1
        with self.assertRaises(Exception):
            app.decrypt_secret(base64.b64encode(bytes(raw)).decode())
    def test_missing_key_raises(self):
        os.environ.pop('GENZ_MFA_KEY', None)
        with self.assertRaises(RuntimeError):
            app.encrypt_secret(SECRET)

class RecoveryCodeTests(unittest.TestCase):
    def test_format_and_hash_normalization(self):
        code = app.generate_recovery_code()
        self.assertRegex(code, r'^[A-Z2-9]{4}-[A-Z2-9]{4}$')
        self.assertEqual(app.recovery_hash(code), app.recovery_hash(code.replace('-', '').lower()))

if __name__ == '__main__':
    unittest.main()
