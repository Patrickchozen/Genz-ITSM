import os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.pop('GENZ_DATABASE_URL', None)
import app

class IndustryPackTests(unittest.TestCase):
    def test_retail_pack(self):
        pack = app.industry_pack('Retail')
        self.assertIn('POS Support', pack['categories'])
        self.assertIn('POS Terminal', pack['asset_types'])
        self.assertIn('Store', pack['locations'])
        self.assertEqual(pack['sla_hours']['Critical'], 2)
    def test_healthcare_and_education_and_ngo(self):
        self.assertIn('Medical Device IT', app.industry_pack('Healthcare')['categories'])
        self.assertIn('Patient Monitor', app.industry_pack('Healthcare')['asset_types'])
        self.assertEqual(app.industry_pack('Education')['sla_hours']['Critical'], 4)
        self.assertIn('Field Office', app.industry_pack('NGO')['locations'])
    def test_unknown_industry_falls_back_to_general(self):
        self.assertEqual(app.industry_pack('Moon Colony'), app.INDUSTRY_PACKS['General'])
        self.assertIn('General', app.pack_categories('Retail'))
    def test_pack_services_match_signup_industries(self):
        for ind in app.SIGNUP_INDUSTRIES:
            self.assertEqual(app.industry_pack(ind)['services'], app.SIGNUP_INDUSTRIES[ind])

class LocaleFormatTests(unittest.TestCase):
    def test_fmt_money(self):
        self.assertEqual(app.fmt_money(2900, 'USD'), '$29.00')
        self.assertIn('1,234.00', app.fmt_money(123400, 'EUR'))
        self.assertTrue(app.fmt_money(500, 'UGX').endswith('5.00'))
    def test_fmt_datetime_timezone_conversion(self):
        loc = {'timezone': 'Africa/Kampala', 'date_format': 'DD/MM/YYYY'}
        self.assertEqual(app.fmt_datetime('2027-01-01T00:00:00+00:00', loc), '01/01/2027 03:00')
        loc_utc = {'timezone': 'UTC', 'date_format': 'YYYY-MM-DD'}
        self.assertEqual(app.fmt_datetime('2027-01-01T00:00:00+00:00', loc_utc), '2027-01-01 00:00')
        self.assertEqual(app.fmt_datetime('', loc_utc), '')
        self.assertEqual(app.fmt_datetime('not-a-date', loc_utc), 'not-a-date')
    def test_locale_strings(self):
        self.assertEqual(app.locale_strings('fr')['welcome_back'], 'Bon retour')
        self.assertEqual(app.locale_strings('sw')['signup'], 'Jisajili')
        self.assertEqual(app.locale_strings('xx'), app.LOCALES['en'])

class TenantLocaleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        app.REGISTRY_DB = Path(self.tmp.name) / 'registry.sqlite3'
        app.TENANT_DIR = Path(self.tmp.name) / 'tenant_dbs'
        app.ROUTES.clear()
        app.clear_tenant_context()
        app.init_registry()
        with app.registry_conn() as c:
            c.execute("INSERT INTO tenants(id,code,display_name,status,db_file,created_at) VALUES(9,'nine','Nine','active','tenant_9.sqlite3',?)", (app.now(),))
        app.init_tenant_db(app.TENANT_DIR / 'tenant_9.sqlite3', 9, 'nine')
    def tearDown(self):
        self.tmp.cleanup()
    def test_locale_defaults_and_stored_values(self):
        app.set_tenant_context(tid=9)
        with app.conn() as c:
            c.execute("INSERT INTO organization_settings(tenant_id,display_name,industry) VALUES(9,'Nine','Retail')")
            loc = app.tenant_locale(c, 9)
            self.assertEqual(loc['timezone'], 'UTC')
            self.assertEqual(loc['industry'], 'Retail')
            c.execute("UPDATE organization_settings SET language='sw',timezone='Africa/Kampala',currency='UGX',date_format='DD/MM/YYYY' WHERE tenant_id=9")
            loc = app.tenant_locale(c, 9)
            self.assertEqual((loc['language'], loc['timezone'], loc['currency'], loc['date_format']), ('sw', 'Africa/Kampala', 'UGX', 'DD/MM/YYYY'))
    def test_retail_signup_seeds_pack_types_and_kb(self):
        tid, token = app._provision_signup('shopco', 'Shop Co', 'Retail', 'Trial', 'boss@shop.test', 'boss', 'active', '2027-02-01', make_admin=True)
        app.set_tenant_context(tid=tid)
        with app.conn() as c:
            self.assertIsNotNone(c.execute("SELECT 1 FROM asset_types WHERE name='POS Terminal'").fetchone())
            self.assertIsNotNone(c.execute("SELECT 1 FROM asset_locations WHERE name='Store'").fetchone())
            self.assertIsNotNone(c.execute("SELECT 1 FROM knowledge_articles WHERE title LIKE '%POS%'").fetchone())
            self.assertIsNotNone(c.execute("SELECT 1 FROM service_catalogue WHERE service_name='POS Support'").fetchone())

if __name__ == '__main__':
    unittest.main()
