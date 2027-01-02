"""HTTP integration tests for the v1.12-v1.20 surface (announcements lifecycle,
Notification Action Centre, service catalogue + request engine, global search,
my-reports). Runs the real handler in-process against a throwaway tenant DB.
"""
import http.cookiejar, os, re, sys, tempfile, threading, unittest, urllib.error, urllib.parse, urllib.request
from datetime import date, timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.pop('GENZ_DATABASE_URL', None)
import app

def today(days=0):
    from datetime import datetime, timezone
    return (datetime.now(timezone.utc).date() + timedelta(days=days)).isoformat()

class V12FeatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        root = Path(cls.tmp.name)
        app.REGISTRY_DB = root / 'registry.sqlite3'
        app.TENANT_DIR = root / 'tenant_dbs'
        app.ROUTES.clear()
        app.clear_tenant_context()
        app.init_registry()
        with app.registry_conn() as c:
            c.execute("INSERT INTO tenants(id,code,display_name,plan,status,db_file,created_at) VALUES(1,'testco','Test Co','Enterprise','active','tenant_1.sqlite3',?)", (app.now(),))
        app.init_tenant_db(app.TENANT_DIR / 'tenant_1.sqlite3', 1, 'testco')
        app.set_tenant_context(tid=1)
        with app.conn() as c:
            for uid, uname, role in [(1, 'admin', 'admin'), (2, 'agent', 'agent'), (3, 'requester', 'requester')]:
                c.execute("INSERT INTO users(id,tenant_id,username,role,password,active,recovery_email) VALUES(?,?,?,?,?,1,?)",
                          (uid, 1, uname, role, app.hashpw(f'{uname}-password-123'), f'{uname}@example.com'))
            cls.service_id = c.execute("INSERT INTO service_catalogue(tenant_id,service_name,description,active) VALUES(1,'Laptop Provisioning','New laptop service',1)").lastrowid
            c.execute("INSERT INTO knowledge_articles(tenant_id,title,body,visibility,status,created_by,created_at) VALUES(1,'Printer Fix Guide','Unjam the printer tray','Internal','Published',1,?)", (app.now(),))
            c.execute("INSERT INTO assets(id,tenant_id,tag,name,kind,location,status) VALUES(1,1,'PC-900','Old Name Desktop','Computer','Main office','Active')")
            cls.change_id = c.execute("INSERT INTO asset_change_requests(tenant_id,asset_id,requested_by,proposed_json,old_json,state,reason,created_at) VALUES(1,1,2,?,?,?,?,?)",
                                      ('{"name": "New Name Desktop"}', '{"name": "Old Name Desktop"}', 'Pending', 'Upgrade', app.now())).lastrowid
            c.execute("INSERT INTO notifications(tenant_id,user_id,message,target_url,created_at) VALUES(1,3,?,?,?)", (f'Asset change request #{cls.change_id} requires approval', '/change-requests', app.now()))
            c.execute("INSERT INTO notifications(tenant_id,user_id,message,target_url,created_at,read_at) VALUES(1,3,'Ticket approval pending','/approvals',?,?)", (app.now(), app.now()))
            now = app.now()
            c.execute("INSERT INTO tickets(tenant_id,title,description,category,priority,status,requester_id,created_at,updated_at,due_at) VALUES(1,'Zebra printer broken','Paper jam','General','Low','New',3,?,?,?)", (now, now, now))
            c.execute("INSERT INTO tickets(tenant_id,title,description,category,priority,status,requester_id,created_at,updated_at,due_at) VALUES(1,'Zebra admin ticket','Other','General','Low','New',1,?,?,?)", (now, now, now))
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), app.H)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    # -- HTTP helpers ------------------------------------------------------
    def opener(self):
        cj = http.cookiejar.CookieJar()
        return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

    def call(self, op, method_path, data=None):
        url = f'http://127.0.0.1:{self.port}{method_path}'
        if data is None:
            req = urllib.request.Request(url, method='GET')
        else:
            req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode(), method='POST')
        try:
            with op.open(req, timeout=10) as r:
                return r.status, r.geturl(), r.read().decode(errors='ignore')
        except urllib.error.HTTPError as e:
            return e.code, method_path, e.read().decode(errors='ignore')

    def login(self, username):
        op = self.opener()
        s, _, _ = self.call(op, '/login', {'tenant': 'testco', 'username': username, 'password': f'{username}-password-123'})
        self.assertEqual(s, 200)
        return op

    @staticmethod
    def csrf(body):
        m = re.search(r'name="csrf" value="([^"]+)"', body)
        return m.group(1) if m else ''

    def test_login_page_does_not_enumerate_tenants(self):
        op = self.opener()  # unauthenticated
        _, _, b = self.call(op, '/')
        self.assertNotIn('Test Co', b)
        self.assertNotIn('<select id="login-tenant"', b)
        self.assertIn('Organization code', b)
        self.assertIn('name="tenant"', b)
        _, _, b = self.call(op, '/forgot-password')
        self.assertNotIn('Test Co', b)
        # typed code is case-insensitive and previous tenants still log in
        op2 = self.opener()
        s, _, _ = self.call(op2, '/login', {'tenant': 'TESTCO', 'username': 'admin', 'password': 'admin-password-123'})
        self.assertEqual(s, 200)
        _, _, b = self.call(op2, '/')
        self.assertIn('admin', b)

    # -- announcements lifecycle ------------------------------------------
    def test_announcement_lifecycle_banner_and_read(self):
        admin = self.login('admin')
        _, _, b = self.call(admin, '/announcements')
        csrf = self.csrf(b)
        s, _, _ = self.call(admin, '/announcements/create', {'csrf': csrf, 'title': 'Wave Announcement', 'body': 'Hello wave', 'starts': today(0), 'expires': today(7)})
        self.assertEqual(s, 200)
        s, _, _ = self.call(admin, '/announcements/create', {'csrf': csrf, 'title': 'Future Announcement', 'body': 'Not yet', 'starts': today(3), 'expires': today(9)})
        self.assertEqual(s, 200)

        req = self.login('requester')
        _, _, b = self.call(req, '/')
        self.assertIn('Wave Announcement', b)          # banner on dashboard
        _, _, b = self.call(req, '/announcements')
        self.assertIn('Wave Announcement', b)
        self.assertNotIn('Future Announcement', b)     # not yet active for requester

        # mark read -> banner goes away for this user
        _, _, b = self.call(req, '/announcements')
        aid = None
        m = re.search(r'name="id" value="(\d+)"><button>Mark read', b)
        # find the id tied to our announcement by listing via admin page instead
        _, _, ab = self.call(admin, '/announcements')
        # admin rows contain update forms with ids; resolve via DB
        with app.registry_conn() as _rc:
            pass
        app.set_tenant_context(tid=1)
        with app.conn() as c:
            aid = c.execute("SELECT id FROM announcements WHERE title='Wave Announcement'").fetchone()[0]
        csrf = self.csrf(b)
        s, _, rb = self.call(req, '/announcements/read', {'csrf': csrf, 'id': str(aid)})
        self.assertEqual(s, 200, rb[:300])
        with app.conn() as c:
            self.assertEqual(c.execute('SELECT count(*) FROM announcement_reads WHERE announcement_id=? AND user_id=3', (aid,)).fetchone()[0], 1)
        _, _, b = self.call(req, '/')
        self.assertNotIn('Wave Announcement', b)

        # deactivate -> disappears for requester, still listed for admin (manage)
        _, _, ab = self.call(admin, '/announcements')
        csrf = self.csrf(ab)
        s, _, _ = self.call(admin, '/announcements/update', {'csrf': csrf, 'id': str(aid), 'title': 'Wave Announcement', 'body': 'Hello wave', 'starts': today(0), 'expires': today(7), 'active': '0'})
        self.assertEqual(s, 200)
        _, _, b = self.call(req, '/announcements')
        self.assertNotIn('Wave Announcement', b)
        _, _, ab = self.call(admin, '/announcements')
        self.assertIn('Wave Announcement', ab)

    # -- notification action centre ---------------------------------------
    def test_notification_filters_and_preview(self):
        req = self.login('requester')
        _, _, b = self.call(req, '/notifications?view=unread&type=asset_change')
        self.assertIn('Asset change request', b)
        self.assertNotIn('Ticket approval pending', b)
        _, _, b = self.call(req, '/notifications?view=read&type=ticket')
        self.assertIn('Ticket approval pending', b)
        # preview resolves the change request detail inside the tenant
        app.set_tenant_context(tid=1)
        with app.conn() as c:
            nid = c.execute("SELECT id FROM notifications WHERE target_url='/change-requests'").fetchone()[0]
        s, _, b = self.call(req, f'/notifications/preview/{nid}')
        self.assertEqual(s, 200)
        self.assertIn('New Name Desktop', b)
        self.assertIn('Old Name Desktop', b)
        # another user cannot preview someone else's notification
        admin = self.login('admin')
        s, _, _ = self.call(admin, f'/notifications/preview/{nid}')
        self.assertEqual(s, 404)

    # -- service catalogue detail + request engine -------------------------
    def test_service_detail_edit_and_request_engine(self):
        admin = self.login('admin')
        sid = self.service_id
        _, _, b = self.call(admin, f'/catalogue/service/{sid}')
        self.assertIn('Laptop Provisioning', b)
        csrf = self.csrf(b)
        s, _, ub = self.call(admin, '/catalogue/service/update', {'csrf': csrf, 'id': str(sid), 'name': 'Laptop Provisioning', 'description': 'Updated description', 'active': '1'})
        self.assertEqual(s, 200, ub[:300])
        # configure a required text field
        _, _, b = self.call(admin, f'/catalogue/service/{sid}')
        csrf = self.csrf(b)
        s, _, cb = self.call(admin, '/catalogue/config', {'csrf': csrf, 'service_id': str(sid), 'fields': 'Location|text|required|', 'priority': 'High'})
        self.assertEqual(s, 200, cb[:300])
        req = self.login('requester')
        _, _, b = self.call(req, f'/catalogue/request/{sid}')
        self.assertIn('Location', b)
        csrf = self.csrf(b)
        s, _, b = self.call(req, '/catalogue/request', {'csrf': csrf, 'service_id': str(sid), 'details': 'Need a laptop'})
        self.assertEqual(s, 400)  # required field missing
        s, _, b = self.call(req, '/catalogue/request', {'csrf': csrf, 'service_id': str(sid), 'details': 'Need a laptop', 'field_f1': 'Head Office'})
        self.assertEqual(s, 200)
        app.set_tenant_context(tid=1)
        with app.conn() as c:
            link = c.execute('SELECT answers_json FROM service_request_links WHERE service_id=? ORDER BY ticket_id DESC LIMIT 1', (sid,)).fetchone()
            self.assertIn('Head Office', link[0])
            ticket = c.execute("SELECT priority FROM tickets WHERE title='Laptop Provisioning' ORDER BY id DESC LIMIT 1").fetchone()
            self.assertEqual(ticket[0], 'High')

    # -- global search + my reports ----------------------------------------
    def test_global_search_requester_scoping(self):
        req = self.login('requester')
        _, _, b = self.call(req, '/global-search?q=Zebra')
        self.assertIn('Zebra printer broken', b)
        self.assertNotIn('Zebra admin ticket', b)
        admin = self.login('admin')
        _, _, b = self.call(admin, '/global-search?q=Zebra')
        self.assertIn('Zebra admin ticket', b)
        _, _, b = self.call(req, '/global-search?q=Printer')
        self.assertIn('Printer Fix Guide', b)

    def test_my_reports_and_csv_export(self):
        req = self.login('requester')
        _, _, b = self.call(req, '/my-reports?type=tickets')
        self.assertIn('Zebra printer broken', b)
        self.assertNotIn('Zebra admin ticket', b)
        _, _, b = self.call(req, '/my-reports/export?type=tickets')
        self.assertIn('Zebra printer broken', b)
        self.assertNotIn('Zebra admin ticket', b)
        s, _, _ = self.call(req, '/my-reports?type=tickets&from=not-a-date')
        self.assertEqual(s, 400)

if __name__ == '__main__':
    unittest.main()
