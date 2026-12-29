import sqlite3, secrets, hashlib, hmac, html, urllib.parse, json, csv, io, os, smtplib, ssl, time, threading
from email.message import EmailMessage
from email.parser import BytesParser
from email.policy import default
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
from datetime import datetime, timezone, timedelta
from pathlib import Path
DB=Path(__file__).with_name('genz_v03.sqlite3')  # legacy shared DB (pre-migration fallback only)
REGISTRY_DB=Path(os.environ.get('GENZ_REGISTRY_DB') or Path(__file__).with_name('genz_registry.sqlite3'))
TENANT_DIR=Path(os.environ.get('GENZ_TENANT_DB_DIR') or Path(__file__).with_name('tenant_dbs'))
_ctx=threading.local()
ROUTES={}
LOGIN_FAILS={}
def secure_cookie():return '; Secure' if os.environ.get('GENZ_SECURE_COOKIES')=='1' or os.environ.get('GENZ_PUBLIC_BASE_URL','').startswith('https://') else ''
def login_throttled(key):
 hits=[t for t in LOGIN_FAILS.get(key,[]) if t>time.time()-300];LOGIN_FAILS[key]=hits;return len(hits)>=5
def login_failed(key):LOGIN_FAILS.setdefault(key,[]).append(time.time())
def _sid_hash(sid):return hashlib.sha256(str(sid).encode()).hexdigest()
def create_session(uid,tid,ttl=28800):
 sid=secrets.token_urlsafe(32);csrf=secrets.token_urlsafe(24);exp=int(time.time())+ttl
 c=None
 try:
  c=registry_conn();c.execute('DELETE FROM sessions WHERE expires_at<?',(int(time.time()),));c.execute('INSERT INTO sessions(sid_hash,user_id,tenant_id,csrf,expires_at,created_at) VALUES(?,?,?,?,?,?)',(_sid_hash(sid),uid,tid,csrf,exp,now()));c.commit()
 except DB_ERRORS:pass
 finally:
  if c:
   try:c.close()
   except Exception:pass
 return sid
def get_session(sid):
 if not sid:return None
 c=None
 try:
  c=registry_conn();return c.execute('SELECT * FROM sessions WHERE sid_hash=?',(_sid_hash(sid),)).fetchone()
 except DB_ERRORS:return None
 finally:
  if c:
   try:c.close()
   except Exception:pass
def delete_session(sid):
 if not sid:return
 c=None
 try:
  c=registry_conn();c.execute('DELETE FROM sessions WHERE sid_hash=?',(_sid_hash(sid),));c.commit()
 except DB_ERRORS:pass
 finally:
  if c:
   try:c.close()
   except Exception:pass
def revoke_user_sessions(uid,tid,keep_sid=None):
 c=None
 try:
  c=registry_conn()
  if keep_sid:c.execute('DELETE FROM sessions WHERE user_id=? AND tenant_id=? AND sid_hash<>?',(uid,tid,_sid_hash(keep_sid)))
  else:c.execute('DELETE FROM sessions WHERE user_id=? AND tenant_id=?',(uid,tid))
  c.commit()
 except DB_ERRORS:pass
 finally:
  if c:
   try:c.close()
   except Exception:pass
def _mfa_key():
 k=os.environ.get('GENZ_MFA_KEY','')
 if len(k)<12:raise RuntimeError('GENZ_MFA_KEY must be set (12+ characters) to use two-factor authentication')
 return hashlib.sha256(k.encode()).digest()
def encrypt_secret(plain):
 import base64
 key=_mfa_key();nonce=secrets.token_bytes(16);pt=str(plain).encode();ks=b'';ctr=0
 while len(ks)<len(pt):ks+=hmac.new(key,nonce+ctr.to_bytes(4,'big'),hashlib.sha256).digest();ctr+=1
 ct=bytes(a^b for a,b in zip(pt,ks));tag=hmac.new(key,nonce+ct,hashlib.sha256).digest();return base64.b64encode(nonce+tag+ct).decode()
def decrypt_secret(enc):
 import base64
 key=_mfa_key();raw=base64.b64decode(str(enc));nonce,tag,ct=raw[:16],raw[16:48],raw[48:]
 if not hmac.compare_digest(hmac.new(key,nonce+ct,hashlib.sha256).digest(),tag):raise RuntimeError('TOTP secret integrity check failed')
 ks=b'';ctr=0
 while len(ks)<len(ct):ks+=hmac.new(key,nonce+ctr.to_bytes(4,'big'),hashlib.sha256).digest();ctr+=1
 return bytes(a^b for a,b in zip(ct,ks)).decode()
def totp_generate_secret():
 import base64
 return base64.b32encode(secrets.token_bytes(20)).decode().rstrip('=')
def totp_uri(account,secret):
 import urllib.parse as _up
 return 'otpauth://totp/Genz%20ITSM:'+_up.quote(str(account),safe='')+'?secret='+secret+'&issuer=Genz%20ITSM'
def _hotp(secret_bytes,counter):
 msg=counter.to_bytes(8,'big');h=hmac.new(secret_bytes,msg,hashlib.sha1).digest();o=h[-1]&15;return str((int.from_bytes(h[o:o+4],'big')&0x7fffffff)%1000000).zfill(6)
def verify_totp(secret_b32,code):
 import base64
 code=str(code or '').replace(' ','')
 if len(code)!=6 or not code.isdigit():return False
 s=str(secret_b32 or '').strip().upper().replace(' ','');s+='='*(-len(s)%8)
 try:key=base64.b32decode(s)
 except Exception:return False
 now_c=int(time.time())//30
 return any(hmac.compare_digest(_hotp(key,now_c+d),code) for d in (-1,0,1))
def generate_recovery_code():
 alphabet='ABCDEFGHJKLMNPQRSTUVWXYZ23456789';raw=''.join(secrets.choice(alphabet) for _ in range(8));return raw[:4]+'-'+raw[4:]
def recovery_hash(code):return hashlib.sha256(str(code or '').replace(' ','').replace('-','').upper().encode()).hexdigest()
def consume_recovery_code(c,uid,tid,code):
 h=recovery_hash(code)
 if not str(code or '').strip():return False
 row=c.execute('SELECT recovery_codes FROM users WHERE id=? AND tenant_id=?',(uid,tid)).fetchone()
 if not row:return False
 try:codes=json.loads(row['recovery_codes'] or '[]')
 except Exception:codes=[]
 if h not in codes:return False
 codes.remove(h);c.execute('UPDATE users SET recovery_codes=? WHERE id=? AND tenant_id=?',(json.dumps(codes),uid,tid));return True
def now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')
def hashpw(p,s=None):
 s=s or secrets.token_hex(16);return s+'$'+hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(s),210000).hex()
def check(p,h):
 try:s,v=h.split('$');return hmac.compare_digest(hashpw(p,s),h)
 except:return False
PG_URL=os.environ.get('GENZ_DATABASE_URL','')
PG_MODE=bool(PG_URL)
PLATFORM_SCHEMA='genz_platform'
import pg_backend
psycopg=pg_backend.psycopg
PGRow=pg_backend.PGRow;PGCursor=pg_backend.PGCursor;PGConn=pg_backend.PGConn
INTEGRITY_ERRORS=(sqlite3.IntegrityError,)+(psycopg.errors.UniqueViolation,psycopg.errors.ForeignKeyViolation) if psycopg else (sqlite3.IntegrityError,)
DB_ERRORS=(sqlite3.Error,psycopg.Error) if psycopg else (sqlite3.Error,)
def _pg_connect(schema):return pg_backend.connect_pg(PG_URL,schema)
def _connect(p):
 p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);c=sqlite3.connect(p);c.row_factory=sqlite3.Row;c.execute('PRAGMA foreign_keys=ON');return c
def tenant_schema_name(tid=None,value=None):
 if value:
  v=str(value)
  import re as _re
  m=_re.fullmatch(r'(tenant_\d+)(\.sqlite3)?',v)
  if m:return m.group(1)
 if tid is not None:return f'tenant_{int(tid)}'
 return PLATFORM_SCHEMA
def tenant_file_name(tid):
 return tenant_schema_name(tid) if PG_MODE else f'tenant_{tid}.sqlite3'
def conn(path=None):
 # Tenant DB for this thread: SQLite file, or Postgres schema when GENZ_DATABASE_URL is set.
 if PG_MODE:
  if isinstance(path,str) and path.startswith('tenant_'):schema=path
  elif isinstance(path,int):schema=tenant_schema_name(path)
  else:schema=getattr(_ctx,'schema',None) or PLATFORM_SCHEMA
  return _pg_connect(schema)
 return _connect(path or getattr(_ctx,'db_path',None) or DB)
def registry_conn():
 return _pg_connect(PLATFORM_SCHEMA) if PG_MODE else _connect(REGISTRY_DB)
def tenant_db_path(tid):
 if tid in ROUTES:return ROUTES[tid]
 try:
  with registry_conn() as c:r=c.execute('SELECT db_file FROM tenants WHERE id=?',(tid,)).fetchone()
 except DB_ERRORS:r=None
 if PG_MODE:
  if r:p=tenant_schema_name(tid,r['db_file']);ROUTES[tid]=p;return p
  return None
 if r and r['db_file']:
  p=TENANT_DIR/r['db_file'] if not Path(r['db_file']).is_absolute() else Path(r['db_file']);ROUTES[tid]=p;return p
 return None
def tenant_path_by_code(code):
 try:
  with registry_conn() as c:r=c.execute('SELECT id,db_file FROM tenants WHERE code=?',(code,)).fetchone()
 except DB_ERRORS:r=None
 if PG_MODE:
  if r:p=tenant_schema_name(r['id'],r['db_file']);ROUTES[r['id']]=p;return p
  return None
 if r and r['db_file']:
  p=TENANT_DIR/r['db_file'] if not Path(r['db_file']).is_absolute() else Path(r['db_file']);ROUTES[r['id']]=p;return p
 return None
def set_tenant_context(tid=None,code=None,path=None):
 if PG_MODE:
  if isinstance(path,str) and path.startswith('tenant_'):schema=path
  elif tid is not None or code is not None:
   if tid is not None:
    path2=tenant_db_path(tid);schema=path2 or tenant_schema_name(tid)
   else:
    path2=tenant_path_by_code(code);schema=path2
  else:schema=None
  _ctx.schema=schema;return schema
 p=Path(path) if path else (tenant_db_path(tid) if tid else tenant_path_by_code(code) if code else None)
 _ctx.db_path=p;return p
def clear_tenant_context():_ctx.db_path=None;_ctx.schema=None
def tenant_candidates():
 if PG_MODE:
  if not psycopg:return []
  try:
   raw=psycopg.connect(PG_URL);cur=raw.cursor();cur.execute("SELECT schema_name FROM information_schema.schemata WHERE schema_name LIKE 'tenant_%' ORDER BY schema_name");out=[r[0] for r in cur.fetchall()];cur.close();raw.close();return out
  except Exception:return []
 paths=[]
 try:
  with registry_conn() as c:rows=c.execute('SELECT db_file FROM tenants WHERE db_file IS NOT NULL').fetchall()
  paths=[TENANT_DIR/r['db_file'] if not Path(r['db_file']).is_absolute() else Path(r['db_file']) for r in rows]
 except DB_ERRORS:pass
 if DB not in paths:paths.append(DB)
 return [p for p in paths if Path(p).exists()]
def locate_token_tenant(table,digest):
 # Invitation/reset tokens live in the tenant DB/schema; find which tenant owns this token, then set context to it.
 for p in tenant_candidates():
  try:
   c=conn(p) if PG_MODE else _connect(p);r=c.execute(f'SELECT tenant_id FROM {table} WHERE token_hash=?',(digest,)).fetchone()
   try:c.close()
   except Exception:pass
  except DB_ERRORS:r=None
  if r:
   if PG_MODE:_ctx.schema=p
   else:_ctx.db_path=Path(p)
   return r['tenant_id']
 return None
def registry_sync_member(tid,username,uid,role,active):
 try:
  with registry_conn() as c:c.execute('INSERT INTO memberships(tenant_id,user_id,username,role,active) VALUES(?,?,?,?,?) ON CONFLICT(tenant_id,username) DO UPDATE SET user_id=excluded.user_id,role=excluded.role,active=excluded.active',(tid,uid,username,role,int(active)))
 except DB_ERRORS:pass
def init_registry():
 if PG_MODE:
  with _pg_connect('public') as c:c.execute(f'CREATE SCHEMA IF NOT EXISTS {PLATFORM_SCHEMA}')
  with registry_conn() as c:c.executescript('''CREATE TABLE IF NOT EXISTS tenants(id INTEGER PRIMARY KEY,code TEXT UNIQUE NOT NULL,display_name TEXT NOT NULL,industry TEXT NOT NULL DEFAULT 'General',plan TEXT NOT NULL DEFAULT 'Trial',status TEXT NOT NULL DEFAULT 'active',contact_email TEXT,renewal_date TEXT,db_file TEXT,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS memberships(tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,username TEXT NOT NULL,role TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1,UNIQUE(tenant_id,username));
CREATE TABLE IF NOT EXISTS platform_audit(id INTEGER PRIMARY KEY,tenant_id INTEGER,action TEXT NOT NULL,detail TEXT,at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(sid_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL,tenant_id INTEGER NOT NULL,csrf TEXT NOT NULL,expires_at INTEGER NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tenant_invitations(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,username TEXT,token_hash TEXT NOT NULL UNIQUE,expires_at INTEGER NOT NULL,used_at INTEGER,created_at TEXT NOT NULL);''')
  return
 with registry_conn() as c:c.executescript('''CREATE TABLE IF NOT EXISTS tenants(id INTEGER PRIMARY KEY,code TEXT UNIQUE NOT NULL,display_name TEXT NOT NULL,industry TEXT NOT NULL DEFAULT 'General',plan TEXT NOT NULL DEFAULT 'Trial',status TEXT NOT NULL DEFAULT 'active',contact_email TEXT,renewal_date TEXT,db_file TEXT,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS memberships(tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,username TEXT NOT NULL,role TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1,UNIQUE(tenant_id,username));
CREATE TABLE IF NOT EXISTS platform_audit(id INTEGER PRIMARY KEY,tenant_id INTEGER,action TEXT NOT NULL,detail TEXT,at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(sid_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL,tenant_id INTEGER NOT NULL,csrf TEXT NOT NULL,expires_at INTEGER NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tenant_invitations(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,username TEXT,token_hash TEXT NOT NULL UNIQUE,expires_at INTEGER NOT NULL,used_at INTEGER,created_at TEXT NOT NULL);''')
PG_DDL="CREATE TABLE IF NOT EXISTS tenants(id INTEGER PRIMARY KEY,name TEXT UNIQUE);\nCREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL REFERENCES tenants(id),username TEXT NOT NULL,role TEXT NOT NULL,password TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, recovery_email TEXT, email_verified INTEGER NOT NULL DEFAULT 0,totp_secret TEXT,totp_enabled INTEGER NOT NULL DEFAULT 0,recovery_codes TEXT,UNIQUE(tenant_id,username));\nCREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL REFERENCES tenants(id),title TEXT NOT NULL,description TEXT,category TEXT NOT NULL DEFAULT 'General',priority TEXT NOT NULL DEFAULT 'Medium',status TEXT NOT NULL DEFAULT 'New',requester_id INTEGER NOT NULL REFERENCES users(id),assignee_id INTEGER REFERENCES users(id),asset_id INTEGER,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,due_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS comments(id INTEGER PRIMARY KEY,ticket_id INTEGER NOT NULL REFERENCES tickets(id),author_id INTEGER NOT NULL REFERENCES users(id),body TEXT NOT NULL,internal INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS assets(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL REFERENCES tenants(id),tag TEXT NOT NULL,name TEXT NOT NULL,kind TEXT NOT NULL,location TEXT,status TEXT NOT NULL DEFAULT 'Active', created_by INTEGER REFERENCES users(id), condition TEXT, issued_to TEXT, issue_date TEXT, return_date TEXT, serial_number TEXT,UNIQUE(tenant_id,tag));\nCREATE TABLE IF NOT EXISTS approvals(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL REFERENCES tenants(id),ticket_id INTEGER NOT NULL REFERENCES tickets(id),state TEXT NOT NULL DEFAULT 'Pending',decided_by INTEGER REFERENCES users(id),decided_at TEXT);\nCREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,actor_id INTEGER NOT NULL,action TEXT NOT NULL,object_type TEXT NOT NULL,object_id INTEGER NOT NULL,at TEXT NOT NULL);\nCREATE INDEX IF NOT EXISTS idx_ticket_tenant_status ON tickets(tenant_id,status);\nCREATE INDEX IF NOT EXISTS idx_asset_tenant ON assets(tenant_id);\nCREATE TABLE IF NOT EXISTS organization_settings(tenant_id INTEGER PRIMARY KEY REFERENCES tenants(id),display_name TEXT NOT NULL,industry TEXT NOT NULL DEFAULT 'General',approval_required INTEGER NOT NULL DEFAULT 1);\nCREATE TABLE IF NOT EXISTS tenant_subscriptions(tenant_id INTEGER PRIMARY KEY REFERENCES tenants(id),plan TEXT NOT NULL DEFAULT 'Trial',status TEXT NOT NULL DEFAULT 'active',contact_email TEXT,created_at TEXT NOT NULL,renewal_date TEXT);\nCREATE TABLE IF NOT EXISTS platform_audit(id INTEGER PRIMARY KEY,tenant_id INTEGER,action TEXT NOT NULL,detail TEXT,at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS tenant_invitations(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,token_hash TEXT NOT NULL UNIQUE,expires_at INTEGER NOT NULL,used_at INTEGER,created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS tenant_provisioning(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL UNIQUE,template TEXT NOT NULL,provisioned_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS asset_approvals(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,asset_id INTEGER NOT NULL REFERENCES assets(id),requested_by INTEGER NOT NULL REFERENCES users(id),state TEXT NOT NULL DEFAULT 'Pending',reason TEXT,decided_by INTEGER REFERENCES users(id),decided_at TEXT,created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS service_catalogue(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,service_name TEXT NOT NULL,description TEXT,active INTEGER NOT NULL DEFAULT 1);\nCREATE TABLE IF NOT EXISTS notifications(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL REFERENCES users(id),message TEXT NOT NULL,created_at TEXT NOT NULL,read_at TEXT, target_url TEXT);\nCREATE TABLE IF NOT EXISTS asset_types(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,name TEXT NOT NULL,UNIQUE(tenant_id,name));\nCREATE TABLE IF NOT EXISTS asset_locations(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,name TEXT NOT NULL,UNIQUE(tenant_id,name));\nCREATE TABLE IF NOT EXISTS asset_movements(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,asset_id INTEGER NOT NULL,actor_id INTEGER NOT NULL,old_status TEXT,new_status TEXT,issued_to TEXT,issue_date TEXT,return_date TEXT,condition TEXT,notes TEXT,created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS audit_details(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,actor_id INTEGER NOT NULL,action TEXT NOT NULL,object_type TEXT NOT NULL,object_id INTEGER NOT NULL,before_json TEXT,after_json TEXT,at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS departments(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,name TEXT NOT NULL,UNIQUE(tenant_id,name));\nCREATE TABLE IF NOT EXISTS employees(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,name TEXT NOT NULL,department_id INTEGER REFERENCES departments(id),active INTEGER NOT NULL DEFAULT 1);\nCREATE TABLE IF NOT EXISTS asset_change_requests(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,asset_id INTEGER NOT NULL,requested_by INTEGER NOT NULL,proposed_json TEXT NOT NULL,old_json TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'Pending',reason TEXT,decided_by INTEGER,decided_at TEXT,created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS handover_forms(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,asset_id INTEGER NOT NULL,created_by INTEGER NOT NULL,recipient TEXT NOT NULL,extra_fields TEXT NOT NULL,created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS user_permissions(tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,permission TEXT NOT NULL,allowed INTEGER NOT NULL,PRIMARY KEY(tenant_id,user_id,permission));\nCREATE TABLE IF NOT EXISTS knowledge_articles(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,visibility TEXT NOT NULL DEFAULT 'Internal',status TEXT NOT NULL DEFAULT 'Draft',created_by INTEGER NOT NULL,created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS canned_responses(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,created_by INTEGER NOT NULL);\nCREATE TABLE IF NOT EXISTS import_batches(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,actor_id INTEGER NOT NULL,created_at TEXT NOT NULL,imported INTEGER NOT NULL,errors TEXT);\nCREATE TABLE IF NOT EXISTS outbound_notifications(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,recipient_user_id INTEGER NOT NULL,channel TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'Pending',created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS serial_correction_requests(id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, requested_by INTEGER NOT NULL, old_serial TEXT, proposed_serial TEXT, reason TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'Pending', decided_by INTEGER, decided_at TEXT, created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS password_reset_requests(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,state TEXT NOT NULL DEFAULT 'Pending',requested_at TEXT NOT NULL,handled_by INTEGER,handled_at TEXT);\nCREATE TABLE IF NOT EXISTS email_reset_tokens(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,token_hash TEXT NOT NULL UNIQUE,expires_at INTEGER NOT NULL,used_at INTEGER,created_at INTEGER NOT NULL);"
def tenant_active(tid):
 # Registry is authoritative for subscription state; tenant DBs keep a mirror row for legacy queries.
 try:
  with registry_conn() as c:r=c.execute('SELECT status,renewal_date FROM tenants WHERE id=?',(tid,)).fetchone()
 except DB_ERRORS:r=None
 if not r:return True
 if r['status']!='active':return False
 if r['renewal_date']:
  try:
   from datetime import date
   return date.today()<=date.fromisoformat(r['renewal_date'])
  except ValueError:return False
 return True

def tenant_options():
 try:
  with registry_conn() as c:rows=c.execute('SELECT id,code,display_name FROM tenants ORDER BY display_name').fetchall()
 except DB_ERRORS:rows=[]
 if rows:return options([(r['code'],r['display_name']) for r in rows if tenant_active(r['id'])])
 if PG_MODE:return options([])
 with conn() as c:
  legacy=c.execute('SELECT t.id,t.name,COALESCE(o.display_name,t.name) label FROM tenants t LEFT JOIN organization_settings o ON o.tenant_id=t.id ORDER BY label').fetchall()
 return options([(r['name'],r['label']) for r in legacy if tenant_active(r['id'])])

PLAN_LIMITS={'Demo':(5,50),'Trial':(10,100),'Starter':(25,500),'Business':(100,2000),'Enterprise':(None,None)}
def tenant_plan(tid):
 c=None
 try:
  c=registry_conn();r=c.execute('SELECT plan FROM tenants WHERE id=?',(tid,)).fetchone()
 except DB_ERRORS:r=None
 finally:
  if c:
   try:c.close()
   except Exception:pass
 return r['plan'] if r and r['plan'] in PLAN_LIMITS else None
def plan_limit_message(c,tid,kind,additional=0):
 plan=tenant_plan(tid)
 if not plan:return None
 lim=PLAN_LIMITS[plan][0 if kind=='users' else 1]
 if lim is None:return None
 n=c.execute('SELECT count(*) FROM users WHERE tenant_id=? AND active=1',(tid,)).fetchone()[0] if kind=='users' else c.execute('SELECT count(*) FROM assets WHERE tenant_id=?',(tid,)).fetchone()[0]
 if n+additional>=lim:return f'Your {plan} plan limit of {lim} {kind} has been reached ({n} in use). Contact your administrator to upgrade.'
 return None
def init(seed_demo=True):
 if PG_MODE:
  init_registry()
  try:
   with registry_conn() as c:rows=c.execute('SELECT id,code FROM tenants ORDER BY id').fetchall()
  except DB_ERRORS:rows=[]
  for r in rows:init_tenant_db(None,r['id'],r['code'])
  return
 with conn() as c:
  c.executescript('''CREATE TABLE IF NOT EXISTS tenants(id INTEGER PRIMARY KEY,name TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL REFERENCES tenants(id),username TEXT NOT NULL,role TEXT NOT NULL,password TEXT NOT NULL,UNIQUE(tenant_id,username));
CREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL REFERENCES tenants(id),title TEXT NOT NULL,description TEXT,category TEXT NOT NULL DEFAULT 'General',priority TEXT NOT NULL DEFAULT 'Medium',status TEXT NOT NULL DEFAULT 'New',requester_id INTEGER NOT NULL REFERENCES users(id),assignee_id INTEGER REFERENCES users(id),asset_id INTEGER,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,due_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS comments(id INTEGER PRIMARY KEY,ticket_id INTEGER NOT NULL REFERENCES tickets(id),author_id INTEGER NOT NULL REFERENCES users(id),body TEXT NOT NULL,internal INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS assets(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL REFERENCES tenants(id),tag TEXT NOT NULL,name TEXT NOT NULL,kind TEXT NOT NULL,location TEXT,status TEXT NOT NULL DEFAULT 'Active',UNIQUE(tenant_id,tag));
CREATE TABLE IF NOT EXISTS approvals(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL REFERENCES tenants(id),ticket_id INTEGER NOT NULL REFERENCES tickets(id),state TEXT NOT NULL DEFAULT 'Pending',decided_by INTEGER REFERENCES users(id),decided_at TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,actor_id INTEGER NOT NULL,action TEXT NOT NULL,object_type TEXT NOT NULL,object_id INTEGER NOT NULL,at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_ticket_tenant_status ON tickets(tenant_id,status);CREATE INDEX IF NOT EXISTS idx_asset_tenant ON assets(tenant_id);''')
  # Additive v0.4 migration. Existing tickets, assets and users remain unchanged.
  c.executescript('''CREATE TABLE IF NOT EXISTS organization_settings(tenant_id INTEGER PRIMARY KEY REFERENCES tenants(id),display_name TEXT NOT NULL,industry TEXT NOT NULL DEFAULT 'General',approval_required INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS tenant_subscriptions(tenant_id INTEGER PRIMARY KEY REFERENCES tenants(id),plan TEXT NOT NULL DEFAULT 'Trial',status TEXT NOT NULL DEFAULT 'active',contact_email TEXT,created_at TEXT NOT NULL,renewal_date TEXT);
CREATE TABLE IF NOT EXISTS platform_audit(id INTEGER PRIMARY KEY,tenant_id INTEGER,action TEXT NOT NULL,detail TEXT,at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tenant_invitations(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,token_hash TEXT NOT NULL UNIQUE,expires_at INTEGER NOT NULL,used_at INTEGER,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tenant_provisioning(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL UNIQUE,template TEXT NOT NULL,provisioned_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS asset_approvals(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,asset_id INTEGER NOT NULL REFERENCES assets(id),requested_by INTEGER NOT NULL REFERENCES users(id),state TEXT NOT NULL DEFAULT 'Pending',reason TEXT,decided_by INTEGER REFERENCES users(id),decided_at TEXT,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS service_catalogue(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,service_name TEXT NOT NULL,description TEXT,active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS notifications(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL REFERENCES users(id),message TEXT NOT NULL,created_at TEXT NOT NULL,read_at TEXT);''')
  cols=[r[1] for r in c.execute('PRAGMA table_info(assets)')]
  if 'created_by' not in cols:c.execute('ALTER TABLE assets ADD COLUMN created_by INTEGER REFERENCES users(id)')
  for row in c.execute('SELECT id,name FROM tenants').fetchall():
   name={'genz':'Genz Technology Centre','retail':'Retail Supermarket (Demo)'}.get(row['name'],row['name'])
   c.execute('INSERT OR IGNORE INTO organization_settings(tenant_id,display_name,approval_required) VALUES(?,?,1)',(row['id'],name))
  # v0.4.1 additive schema changes
  c.executescript('''CREATE TABLE IF NOT EXISTS asset_types(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,name TEXT NOT NULL,UNIQUE(tenant_id,name));
CREATE TABLE IF NOT EXISTS asset_locations(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,name TEXT NOT NULL,UNIQUE(tenant_id,name));
CREATE TABLE IF NOT EXISTS asset_movements(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,asset_id INTEGER NOT NULL,actor_id INTEGER NOT NULL,old_status TEXT,new_status TEXT,issued_to TEXT,issue_date TEXT,return_date TEXT,condition TEXT,notes TEXT,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_details(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,actor_id INTEGER NOT NULL,action TEXT NOT NULL,object_type TEXT NOT NULL,object_id INTEGER NOT NULL,before_json TEXT,after_json TEXT,at TEXT NOT NULL);''')
  cols=[r[1] for r in c.execute('PRAGMA table_info(assets)')]
  for column in ['condition','issued_to','issue_date','return_date','serial_number']:
   if column not in cols:c.execute('ALTER TABLE assets ADD COLUMN '+column+' TEXT')
  for asset in c.execute('SELECT tenant_id,kind,location FROM assets').fetchall():
   if asset['kind']:c.execute('INSERT OR IGNORE INTO asset_types(tenant_id,name) VALUES(?,?)',(asset['tenant_id'],asset['kind']))
   if asset['location']:c.execute('INSERT OR IGNORE INTO asset_locations(tenant_id,name) VALUES(?,?)',(asset['tenant_id'],asset['location']))
  for tenant in c.execute('SELECT id FROM tenants').fetchall():
   for kind in ['Computer','Printer','Server','Network','POS','Television','CCTV','Projector','Other']:
    c.execute('INSERT OR IGNORE INTO asset_types(tenant_id,name) VALUES(?,?)',(tenant['id'],kind))
   for loc in ['Main office','Store','IT Department']:
    c.execute('INSERT OR IGNORE INTO asset_locations(tenant_id,name) VALUES(?,?)',(tenant['id'],loc))
  c.executescript('''CREATE TABLE IF NOT EXISTS departments(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,name TEXT NOT NULL,UNIQUE(tenant_id,name));
CREATE TABLE IF NOT EXISTS employees(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,name TEXT NOT NULL,department_id INTEGER REFERENCES departments(id),active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS asset_change_requests(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,asset_id INTEGER NOT NULL,requested_by INTEGER NOT NULL,proposed_json TEXT NOT NULL,old_json TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'Pending',reason TEXT,decided_by INTEGER,decided_at TEXT,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS handover_forms(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,asset_id INTEGER NOT NULL,created_by INTEGER NOT NULL,recipient TEXT NOT NULL,extra_fields TEXT NOT NULL,created_at TEXT NOT NULL);''')
  c.executescript('''CREATE TABLE IF NOT EXISTS user_permissions(tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,permission TEXT NOT NULL,allowed INTEGER NOT NULL,PRIMARY KEY(tenant_id,user_id,permission));
CREATE TABLE IF NOT EXISTS knowledge_articles(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,visibility TEXT NOT NULL DEFAULT 'Internal',status TEXT NOT NULL DEFAULT 'Draft',created_by INTEGER NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS canned_responses(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,created_by INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS import_batches(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,actor_id INTEGER NOT NULL,created_at TEXT NOT NULL,imported INTEGER NOT NULL,errors TEXT);
CREATE TABLE IF NOT EXISTS outbound_notifications(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,recipient_user_id INTEGER NOT NULL,channel TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'Pending',created_at TEXT NOT NULL);''')
  ncols=[r[1] for r in c.execute('PRAGMA table_info(notifications)')]
  if 'target_url' not in ncols:c.execute('ALTER TABLE notifications ADD COLUMN target_url TEXT')
  ucols=[r[1] for r in c.execute('PRAGMA table_info(users)')]
  if 'active' not in ucols:c.execute('ALTER TABLE users ADD COLUMN active INTEGER NOT NULL DEFAULT 1')
  c.execute("CREATE TABLE IF NOT EXISTS serial_correction_requests(id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, requested_by INTEGER NOT NULL, old_serial TEXT, proposed_serial TEXT, reason TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'Pending', decided_by INTEGER, decided_at TEXT, created_at TEXT NOT NULL)")
  c.execute("CREATE TABLE IF NOT EXISTS password_reset_requests(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,state TEXT NOT NULL DEFAULT 'Pending',requested_at TEXT NOT NULL,handled_by INTEGER,handled_at TEXT)")
  ucols={r[1] for r in c.execute('PRAGMA table_info(users)')}
  if 'recovery_email' not in ucols:c.execute('ALTER TABLE users ADD COLUMN recovery_email TEXT')
  if 'email_verified' not in ucols:c.execute('ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0')
  if 'totp_secret' not in ucols:c.execute('ALTER TABLE users ADD COLUMN totp_secret TEXT')
  if 'totp_enabled' not in ucols:c.execute('ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0')
  if 'recovery_codes' not in ucols:c.execute('ALTER TABLE users ADD COLUMN recovery_codes TEXT')
  c.execute("CREATE TABLE IF NOT EXISTS email_reset_tokens(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,token_hash TEXT NOT NULL UNIQUE,expires_at INTEGER NOT NULL,used_at INTEGER,created_at INTEGER NOT NULL)")
  if seed_demo and not c.execute('SELECT 1 FROM tenants').fetchone():
   for tenant in ['genz','retail']:
    tid=c.execute('INSERT INTO tenants(name) VALUES(?)',(tenant,)).lastrowid
    for kind in ['Computer','Printer','Server','Network','POS','Television','CCTV','Projector','Other']:c.execute('INSERT OR IGNORE INTO asset_types(tenant_id,name) VALUES(?,?)',(tid,kind))
    for loc in ['Main office','Store','IT Department']:c.execute('INSERT OR IGNORE INTO asset_locations(tenant_id,name) VALUES(?,?)',(tid,loc))
    c.execute('INSERT OR IGNORE INTO organization_settings(tenant_id,display_name,approval_required) VALUES(?,?,1)',(tid,{'genz':'Genz Technology Centre','retail':'Retail Supermarket (Demo)'}.get(tenant,tenant)))
    for role in ['admin','agent','requester']:
     demo_pw=secrets.token_urlsafe(18);print(f'GENZ SEED LOGIN (shown once) tenant={tenant} user={role} password={demo_pw}')
     c.execute('INSERT INTO users(tenant_id,username,role,password) VALUES(?,?,?,?)',(tid,role,role,hashpw(demo_pw)))
    c.execute('INSERT INTO assets(tenant_id,tag,name,kind,location) VALUES(?,?,?,?,?)',(tid,'PC-001','Front Desk Computer','Computer','Main office'))
def _migrate_tenants():
 try:
  c=registry_conn()
  try:rows=c.execute('SELECT id,code FROM tenants ORDER BY id').fetchall()
  finally:c.close()
 except DB_ERRORS:return
 for r in rows:
  tp=tenant_db_path(r['id'])
  if tp:init_tenant_db(tp,r['id'],r['code'])
def init_tenant_db(path,tid,code):
 if PG_MODE:
  schema=tenant_schema_name(tid)
  with _pg_connect('public') as c:c.execute(f'CREATE SCHEMA IF NOT EXISTS {schema}')
  set_tenant_context(path=schema)
  with conn() as c:
   c.executescript(PG_DDL)
   c.execute('INSERT INTO tenants(id,name) VALUES(?,?) ON CONFLICT(id) DO NOTHING',(tid,code))
   for kind in ['Computer','Printer','Server','Network','POS','Television','CCTV','Projector','Other']:c.execute('INSERT OR IGNORE INTO asset_types(tenant_id,name) VALUES(?,?)',(tid,kind))
   for loc in ['Main office','Store','IT Department']:c.execute('INSERT OR IGNORE INTO asset_locations(tenant_id,name) VALUES(?,?)',(tid,loc))
  ROUTES[tid]=schema;return schema
 set_tenant_context(path=path);init(seed_demo=False)
 with conn() as c:c.execute('INSERT OR IGNORE INTO tenants(id,name) VALUES(?,?)',(tid,code))
 return Path(path)
def esc(s):return html.escape(str(s or ''),quote=True)
def options(items,selected=None):return ''.join(f'<option value="{esc(v)}" {"selected" if str(v)==str(selected) else ""}>{esc(label)}</option>' for v,label in items)
CSS='''<style>body{font-family:system-ui,Arial;background:#f2f5fa;color:#172b4d;margin:0}header{background:#142b52;color:white;padding:16px 5%;display:flex;justify-content:space-between}main{max-width:1120px;margin:24px auto;padding:0 18px}.card{background:white;border:1px solid #dae2ee;border-radius:12px;padding:20px;margin:16px 0;box-shadow:0 2px 8px #1a31500d}a{color:#1763bd}nav a{color:white;margin-left:18px}input,select,textarea{padding:10px;border:1px solid #aab9ce;border-radius:7px;max-width:100%;box-sizing:border-box}input,textarea{width:100%}label{display:block;margin:12px 0 5px;font-weight:600}button,.btn{background:#1763bd;color:white;border:0;border-radius:7px;padding:10px 16px;cursor:pointer;text-decoration:none;display:inline-block}table{border-collapse:collapse;width:100%;background:white}th,td{padding:11px;text-align:left;border-bottom:1px solid #e2e8f0}th{background:#eaf0f8}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}.metric{font-size:28px;font-weight:750}.widget-link{display:block;text-decoration:none;color:inherit}.widget-link:hover,.widget-link:focus-visible{outline:2px solid #1763bd;box-shadow:0 5px 15px #1234}.hint{color:#1763bd;font-size:13px}.muted{color:#52637b}.err{color:#a50020}.pill{background:#e8f0fc;padding:4px 9px;border-radius:12px}form.inline{display:inline}.small{font-size:13px}.dash-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(285px,1fr));gap:16px}.dash-panel{min-height:280px}.dash-panel h3{margin:0 0 12px}.donut{width:180px;height:180px;border-radius:50%;margin:25px auto;display:grid;place-items:center}.donut-hole{background:white;width:110px;height:110px;border-radius:50%;display:flex;align-items:center;justify-content:center;flex-direction:column}.donut-hole b{font-size:28px}.donut-hole small{font-size:12px}.legends{display:flex;gap:12px;flex-wrap:wrap}.legend{font-size:13px}.bar-row{display:block;text-decoration:none;color:inherit;margin:22px 0}.bar-row span:first-child{display:flex;justify-content:space-between}.bar-track{display:block;background:#e4e8ef;height:12px;border-radius:8px;overflow:hidden;margin-top:6px}.bar-track span{display:block;height:100%;border-radius:8px}.score{font-size:38px;color:#1763bd;font-weight:750;margin:40px 0 10px}.dash-actions{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:18px}@media print{header,nav,form,button,.dash-actions{display:none!important}main{margin:0;max-width:none}.card{box-shadow:none;border:0}}.dash-actions a{padding:8px 12px;background:#eaf0f8;border-radius:7px;text-decoration:none}/* Genz Universal ITSM | Modern enterprise design system */
:root{--navy:#081b3b;--blue:#1269d3;--cyan:#08b4d2;--ink:#172b4d;--muted:#63758b;--border:#dce7f4;--shadow:0 14px 35px #14376217}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{background:radial-gradient(circle at 92% 0%,#dcecff,transparent 32%),linear-gradient(145deg,#f3f7fe,#edf4fc 55%,#f9fbff);color:var(--ink);min-height:100vh;font-family:system-ui,'Segoe UI',Arial,sans-serif;line-height:1.5}
header{background:linear-gradient(110deg,#071b3c,#0a326b 75%,#0d4889);box-shadow:0 10px 30px #031b3d33;padding:12px clamp(15px,3vw,46px);position:sticky;top:0;z-index:50;display:flex;align-items:center;gap:15px;flex-wrap:wrap}
header .genz-brand img{max-height:60px;object-fit:contain;filter:drop-shadow(0 5px 12px #0005)}nav{display:flex;align-items:center;gap:5px;flex-wrap:wrap;flex:1;min-width:0}nav>a,nav>details>summary{color:#e5f1ff!important;font-weight:600;font-size:13px;text-decoration:none;display:inline-flex;align-items:center;padding:9px 12px;border-radius:9px;transition:background .18s,transform .18s;margin:0!important;white-space:nowrap}nav>a:hover,nav>a:focus-visible,nav>details>summary:hover,nav>details[open]>summary{background:#ffffff22;transform:translateY(-1px)}nav details{margin:0!important}nav details summary{list-style:none;cursor:pointer}nav details summary:after{content:'⌄';margin-left:7px;color:#70e4ff}nav details .asset-submenu{background:#fff!important;color:#142b52;box-shadow:0 18px 45px #061e4460;border:1px solid #dce8f6;border-radius:14px;min-width:215px;padding:10px!important;top:calc(100% + 6px)!important;max-height:65vh;overflow:auto}nav details .asset-submenu a{color:#173a70!important;display:block;border-radius:8px;padding:8px 10px;margin:2px!important;font-weight:600}nav details .asset-submenu a:hover{background:#eaf4ff}
main{max-width:1320px;margin:28px auto 60px;padding:0 clamp(16px,3vw,32px)}main>h1{font-size:clamp(25px,3vw,36px);font-weight:800;letter-spacing:-.035em;margin:8px 0 23px;color:#102a50}main>h1:after{content:'';display:block;width:58px;height:4px;border-radius:5px;background:linear-gradient(90deg,#1168d6,#06b6d4);margin-top:10px}
.card{border:1px solid #e0e9f5;background:linear-gradient(165deg,#fff,#fcfdff);border-radius:18px;box-shadow:var(--shadow);padding:clamp(16px,2vw,25px);margin:17px 0;transition:box-shadow .2s,transform .2s}.card:hover{box-shadow:0 19px 40px #0d32611a}.card h2,.card h3{letter-spacing:-.02em;color:#123462;margin-top:0}.grid,.dash-grid{gap:18px}.widget-link{border-top:4px solid #2b86e9!important;position:relative;overflow:hidden}.widget-link:hover,.widget-link:focus-visible{transform:translateY(-4px);box-shadow:0 22px 42px #134b8a29;outline:2px solid #a9d5ff}.metric{font-size:clamp(30px,4vw,43px);letter-spacing:-.045em;color:#1256ac}.muted{color:var(--muted)}.hint{font-weight:700}
button,.btn{background:linear-gradient(100deg,#1260c9,#079bd1);border:1px solid #087bbd;color:white;border-radius:10px;padding:11px 17px;font-weight:700;box-shadow:0 5px 12px #1260c929;transition:transform .16s,box-shadow .16s,filter .16s}button:hover,.btn:hover{transform:translateY(-2px);box-shadow:0 9px 19px #1260c93b;filter:brightness(1.05)}button:focus-visible,.btn:focus-visible,a:focus-visible{outline:3px solid #62c6f8;outline-offset:2px}button:disabled{opacity:.5;cursor:not-allowed;transform:none}
input,select,textarea{border:1px solid #c8d6e8;background:#f9fbff;color:#173252;border-radius:10px;min-height:42px;font-size:14px;transition:border-color .16s,box-shadow .16s}input:focus,select:focus,textarea:focus{outline:none;border-color:#2985df;box-shadow:0 0 0 4px #2588e51e;background:#fff}label{color:#234263;font-weight:700;font-size:13px;margin:13px 0 6px}input[type=checkbox],input[type=radio]{min-height:auto;accent-color:#176ad0}form{max-width:100%}textarea{min-height:95px;resize:vertical}
.card:has(table){overflow-x:auto}table{min-width:580px;border-collapse:separate;border-spacing:0;border:1px solid #e3ebf6;border-radius:12px;overflow:hidden}th{background:#edf5ff;color:#24446b;font-size:12px;text-transform:uppercase;letter-spacing:.04em}td,th{padding:13px 14px;border-bottom:1px solid #e7eef7}tr:nth-child(even) td{background:#f9fbff}tr:hover td{background:#edf7ff}td a{font-weight:700;text-decoration:none}td a:hover{text-decoration:underline}.pill{border:1px solid #cde2fb;color:#155ca8;background:#eaf4ff;font-weight:700}.err{color:#b4233d;background:#fff1f3;padding:9px 12px;border-radius:8px}.dash-actions{gap:9px}.dash-actions a{background:#fff;border:1px solid #dce7f4;color:#1655a4;font-weight:700;box-shadow:0 3px 9px #1234550c}.dash-panel{min-height:250px}.bar-track{height:13px}.score{font-size:42px;letter-spacing:-.04em}
main details{border:1px solid #dbe8f7;border-radius:10px;padding:11px 14px;margin:9px 0;background:#fbfdff}main details summary{font-weight:700;cursor:pointer}main a:hover{color:#008fc4}
@media(max-width:800px){header{position:relative}nav{width:100%;overflow-x:auto;flex-wrap:nowrap;padding-bottom:6px}nav details .asset-submenu{position:fixed!important;top:auto!important;left:12px!important;right:12px!important;max-height:50vh}main{margin-top:18px}.card{padding:17px}.dash-panel{min-height:unset}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{transition:none!important;animation:none!important;scroll-behavior:auto!important}}
@media print{header{display:none!important}body{background:#fff}.card{box-shadow:none!important;break-inside:avoid}main{margin:0;max-width:none}table{min-width:0}}

</style>'''
def donut(title,counts,colors,links):
 total=sum(counts.values());pos=0;stops=[]
 for v,color in zip(counts.values(),colors):
  pct=100*v/total if total else 0;stops.append(f'{color} {pos:.2f}% {pos+pct:.2f}%');pos+=pct
 gradient='conic-gradient('+','.join(stops)+')' if total else 'conic-gradient(#e2e8f0 0% 100%)'
 legend=''.join(f'<a class="legend" href="{esc(link)}"><span style="color:{color}">●</span> {esc(name)} ({value})</a>' for (name,value),color,link in zip(counts.items(),colors,links))
 return f'<section class="card dash-panel"><h3>{esc(title)}</h3><div class="donut" style="background:{gradient}"><div class="donut-hole"><b>{total}</b><small>tickets</small></div></div><div class="legends">{legend}</div></section>'
def dashboard_extra(c,u):
 t=u['tenant_id'];role=u['role'];uid=u['id'];scope=' AND requester_id=?' if role=='requester' else '';params=(t,uid) if role=='requester' else (t,)
 rows=c.execute("SELECT priority,status,assignee_id FROM tickets WHERE tenant_id=?"+scope,params).fetchall();openrows=[r for r in rows if r['status'] not in ('Resolved','Closed')]
 pc={k:sum(r['priority']==k for r in openrows) for k in ['Low','Medium','High','Critical']};sc={k:sum(r['status']==k for r in openrows) for k in ['New','In Progress','Pending']}
 left=donut('Unresolved Tickets by Priority',pc,['#1d5eac','#e35b19','#8c49ac','#54449a'],['/tickets?priority='+x for x in pc]);middle=donut('Unresolved Tickets by Status',sc,['#1d5eac','#e35b19','#8c49ac'],['/tickets?status='+urllib.parse.quote(x) for x in sc])
 maximum=max([1, *pc.values()]);bars=''.join(f'<a class="bar-row" href="/tickets?priority={k}"><span>{k} <b>{v}</b></span><span class="bar-track"><span style="width:{100*v/maximum}%;background:{color}"></span></span></a>' for (k,v),color in zip(pc.items(),['#9c52b5','#6277ce','#df8b2f','#cf3d4e']))
 right='<section class="card dash-panel"><h3>New & My Open Tickets</h3><p class="muted">Unresolved tickets by priority</p>'+bars+'</section>'
 month=datetime.now(timezone.utc).strftime('%Y-%m');resolved=c.execute("SELECT count(*) FROM tickets WHERE tenant_id=? AND status IN ('Resolved','Closed') AND updated_at LIKE ?"+(' AND assignee_id=?' if role!='requester' else ' AND requester_id=?'),(t,month+'%',uid)).fetchone()[0]
 ach=f'<section class="card dash-panel"><h3>Achievements</h3><p class="muted">This month</p><div class="score">{resolved*10} pts</div><p>{resolved} tickets completed this month</p><p class="muted">Illustrative scoring: 10 points per completed ticket.</p></section>'
 leaders=c.execute("SELECT u.username,count(t.id) n FROM users u LEFT JOIN tickets t ON t.assignee_id=u.id AND t.tenant_id=? AND t.status IN ('Resolved','Closed') AND t.updated_at LIKE ? WHERE u.tenant_id=? AND u.role IN ('admin','agent') GROUP BY u.id ORDER BY n DESC,u.username LIMIT 5",(t,month+'%',t)).fetchall()
 leaderboard='<section class="card dash-panel"><h3>Leaderboard</h3><p class="muted">Tickets completed this month</p>'+''.join(f'<p>🏅 {esc(r["username"])} <b style="float:right">{r["n"]}</b></p>' for r in leaders)+'</section>'
 off=c.execute("SELECT count(*) FROM tickets WHERE tenant_id=? AND category='Offboarding'"+scope,params).fetchone()[0]
 offboard=f'<section class="card dash-panel"><h3>Offboarding Requests Initiated</h3><div class="score">{off}</div><p><a href="/tickets?category=Offboarding">View requests</a></p><p class="muted">Create an Offboarding ticket to track an employee exit.</p></section>'
 return '<div class="dash-grid">'+left+middle+right+ach+leaderboard+offboard+'</div>'
def send_reset_email(recipient,link):
 host=os.environ.get('GENZ_SMTP_HOST','').strip()
 port=int(os.environ.get('GENZ_SMTP_PORT','587'))
 sender=os.environ.get('GENZ_SMTP_FROM','').strip()
 username=os.environ.get('GENZ_SMTP_USER','').strip()
 password=os.environ.get('GENZ_SMTP_PASSWORD','')
 if not host or not sender:raise RuntimeError('SMTP configuration missing')
 msg=EmailMessage();msg['From']=sender;msg['To']=recipient;msg['Subject']='Genz ITSM password reset'
 msg.set_content('A password reset was requested for your Genz ITSM account.\n\nUse this single-use link within 20 minutes:\n'+link+'\n\nIf you did not request this, ignore this message.')
 context=ssl.create_default_context()
 if os.environ.get('GENZ_SMTP_SSL','0')=='1':
  with smtplib.SMTP_SSL(host,port,timeout=12,context=context) as server:
   if username:server.login(username,password)
   server.send_message(msg)
 else:
  with smtplib.SMTP(host,port,timeout=12) as server:
   server.ehlo();server.starttls(context=context);server.ehlo()
   if username:server.login(username,password)
   server.send_message(msg)

class H(BaseHTTPRequestHandler):
 def log_message(self,*a):pass
 def send(self,body,status=200,ctype='text/html; charset=utf-8',headers=None):
  self.send_response(status);self.send_header('Content-Type',ctype);self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Content-Security-Policy',"default-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
  for k,v in (headers or []):self.send_header(k,v)
  self.end_headers();self.wfile.write(body.encode() if isinstance(body,str) else body)
 def redirect(self,path,headers=None):self.send('',303,headers=[('Location',path)]+(headers or []))
 def page(self,title,body,u=None):
  nav=(f'<nav><a href="/">Dashboard</a><a href="/tickets">Tickets</a><details><summary>Asset Registry</summary><div class="asset-submenu"><a href="/assets">Asset Register</a><a href="/asset-approvals">Asset Approvals</a><a href="/change-requests">Asset Changes</a><a href="/inventory-import">Inventory Import</a><a href="/asset-duplicates">Duplicate Review</a><a href="/serial-corrections">Serial Corrections</a></div></details><a href="/reports">Reports</a><details class="settings-menu"><summary>Administration Settings</summary><div class="asset-submenu"><a href="/settings">Organization Settings</a><a href="/users">Users</a><a href="/password-reset-requests">Password Reset Requests</a><a href="/canned">Canned Responses</a><a href="/knowledge">Knowledge</a><a href="/directory">Directory</a><a href="/audit-logs">Audit Logs</a><a href="/mfa/setup">Two-factor (MFA)</a><a href="/approvals">Approvals</a></div></details><a href="/catalogue">Services</a><a href="/notifications">Notifications</a><a href="/logout">Logout</a></nav>' if u else '')
  if u:
   with conn() as nc:unread=nc.execute('SELECT count(*) FROM notifications WHERE tenant_id=? AND user_id=? AND read_at IS NULL',(u['tenant_id'],u['id'])).fetchone()[0]
   nav=nav.replace('<a href="/notifications">Notifications</a>',f'<a href="/notifications">🔔 Notifications ({unread})</a>')
  self.send('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+esc(title)+' | Genz ITSM</title>'+CSS+'<style>.genz-brand{display:inline-flex;align-items:center;max-width:145px}.genz-brand img{max-width:100%;height:54px;object-fit:contain;transition:transform .2s ease}.genz-brand:hover img,.genz-brand:focus-visible img{transform:scale(1.12)}nav details{display:inline-block;position:relative;margin-left:12px}nav summary{cursor:pointer;color:white}nav details .asset-submenu{position:absolute;top:100%;left:0;background:#142b52;padding:10px;min-width:180px;z-index:5;box-shadow:0 3px 10px #0004}nav details .asset-submenu a{display:block;margin:8px 0;white-space:nowrap}</style><header><a class="genz-brand" href="/" aria-label="Genz ITSM home"><img src="/genz-logo.png" alt="Genz Technology Centre logo"></a>'+nav+'</header><main><h1>'+esc(title)+'</h1>'+body+'</main></html>')
 def user(self):
  ck=SimpleCookie()
  try:ck.load(self.headers.get('Cookie',''))
  except:return None
  token=ck.get('sid');sess=get_session(token.value) if token else None
  if not sess:return None
  if int(time.time())>sess['expires_at']:delete_session(token.value);return None
  set_tenant_context(tid=sess['tenant_id'])
  if not tenant_active(sess['tenant_id']):return None
  with conn() as c:return c.execute('SELECT * FROM users WHERE id=? AND tenant_id=? AND active=1',(sess['user_id'],sess['tenant_id'])).fetchone()
 def csrf(self):
  ck=SimpleCookie();ck.load(self.headers.get('Cookie',''));t=ck.get('sid');row=get_session(t.value) if t else None;return row['csrf'] if row else ''
 def form(self):
  n=int(self.headers.get('Content-Length','0'))
  if n<0 or n>5*1024*1024:raise ValueError('Upload too large')
  data=self.rfile.read(n)
  ct=self.headers.get('Content-Type','')
  if ct.lower().startswith('multipart/form-data'):
   message=BytesParser(policy=default).parsebytes(b'Content-Type: '+ct.encode()+b'\r\nMIME-Version: 1.0\r\n\r\n'+data)
   if not message.is_multipart():raise ValueError('Invalid upload')
   fields={}
   for part in message.iter_parts():
    key=part.get_param('name',header='content-disposition')
    if not key:continue
    payload=part.get_payload(decode=True) or b''
    filename=part.get_filename()
    if filename is not None:
     fields[key]=payload;fields[key+'_filename']=filename
    else:fields[key]=payload.decode('utf-8')
   return fields
  return {k:(v if k in ('grant','selected') else v[-1]) for k,v in urllib.parse.parse_qs(data.decode(),keep_blank_values=True).items()}
 def token(self):return '<input type="hidden" name="csrf" value="'+esc(self.csrf())+'">'
 def audit(self,c,u,action,kind,id):c.execute('INSERT INTO audit(tenant_id,actor_id,action,object_type,object_id,at) VALUES(?,?,?,?,?,?)',(u['tenant_id'],u['id'],action,kind,id,now()))
 def denied(self,function):
  return self.page('Access restricted','<div class="card"><h2>Access restricted</h2><p>You currently do not have access to '+esc(function)+'. Please contact your system administrator for further information.</p><a href="/">Return to dashboard</a></div>',self.user())
 def audit_change(self,c,u,action,kind,id,before,after):
  c.execute('INSERT INTO audit_details(tenant_id,actor_id,action,object_type,object_id,before_json,after_json,at) VALUES(?,?,?,?,?,?,?,?)',(u['tenant_id'],u['id'],action,kind,id,json.dumps(before),json.dumps(after),now()))
  self.audit(c,u,action,kind,id)
 def can(self,c,u,permission):
  row=c.execute('SELECT allowed FROM user_permissions WHERE tenant_id=? AND user_id=? AND permission=?',(u['tenant_id'],u['id'],permission)).fetchone()
  if row:return bool(row['allowed'])
  if u['role']=='admin':return True
  defaults={'agent':{'asset.view','asset.register','asset.propose','ticket.manage','directory.manage','knowledge.view','canned.use','reports.view','inventory.import'},'requester':{'ticket.create','knowledge.view','asset.view'}}
  return permission in defaults.get(u['role'],set())
 def do_GET(self):
  path=urllib.parse.urlparse(self.path);q=urllib.parse.parse_qs(path.query);u=self.user()
  if path.path=='/genz-logo.png':
   return self.send(Path(__file__).with_name('genz_logo.png').read_bytes(),ctype='image/png')
  if path.path=='/healthz':return self.send('ok',200,ctype='text/plain')
  if path.path=='/tenant-activate':
   token=q.get('token',[''])[0]
   digest=hashlib.sha256(token.encode()).hexdigest()
   locate_token_tenant('tenant_invitations',digest)
   with conn() as c:r=c.execute('SELECT id FROM tenant_invitations WHERE token_hash=? AND used_at IS NULL AND expires_at>?',(digest,int(time.time()))).fetchone()
   if not r:return self.page('Invitation expired','<div class="card"><p>Invitation is invalid or expired. Contact your platform administrator.</p></div>')
   return self.page('Activate tenant administrator','<div class="card" style="max-width:520px"><h2>Set your administrator password</h2><form method="post" action="/tenant-activate"><input type="hidden" name="token" value="'+esc(token)+'"><label>New password (12 characters minimum)</label><input type="password" name="password" minlength="12" required><label>Confirm password</label><input type="password" name="confirm" minlength="12" required><button>Activate account</button></form></div>')
  if path.path=='/forgot-password':
   body='<div class="card" style="max-width:470px;margin:48px auto"><h2>Reset your password</h2><p>Submit a request to your organization administrator. For security, your administrator will verify your identity before resetting your password.</p><form method="post" action="/forgot-password"><label>Organization</label><select name="tenant">'+tenant_options()+'</select><label>Username</label><input name="username" required maxlength="50" autocomplete="username"><p><button>Request password reset</button></p></form><p><a href="/login">Return to sign in</a></p></div>'
   return self.page('Password assistance',body)
  if path.path=='/reset-password':
   token=q.get('token',[''])[0]
   if len(token)>160:return self.send('Invalid reset link',400)
   digest=hashlib.sha256(token.encode()).hexdigest()
   locate_token_tenant('email_reset_tokens',digest)
   with conn() as rc:
    r=rc.execute('SELECT id FROM email_reset_tokens WHERE token_hash=? AND used_at IS NULL AND expires_at>?',(digest,int(time.time()))).fetchone()
   if not r:return self.page('Reset link expired','<div class="card"><p>This link is invalid or expired. Request a new one.</p><a href="/forgot-password">Forgot password</a></div>')
   body='<div class="card" style="max-width:470px;margin:30px auto"><h2>Set a new password</h2><form method="post" action="/reset-password"><input type="hidden" name="token" value="'+esc(token)+'"><label>New password (12 characters minimum)</label><input type="password" name="password" minlength="12" autocomplete="new-password" required><label>Confirm password</label><input type="password" name="confirm" minlength="12" autocomplete="new-password" required><p><button>Reset password</button></p></form></div>'
   return self.page('Reset password',body)
  if path.path=='/logout':
   ck=SimpleCookie();ck.load(self.headers.get('Cookie',''));s=ck.get('sid');delete_session(s.value) if s else None;return self.redirect('/login',[('Set-Cookie','sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0')])
  if not u:
   login_css="""<style>
   body{background:radial-gradient(circle at 10% 10%,#184c99 0%,transparent 38%),linear-gradient(135deg,#07132c,#0a2d62 55%,#07152f);min-height:100vh}
   header{display:none}main{max-width:1050px;margin:0 auto;padding:clamp(24px,5vw,70px) 20px}main>h1{display:none}
   .genz-login-shell{display:grid;grid-template-columns:1.1fr 0.9fr;min-height:560px;background:#fff;border-radius:24px;overflow:hidden;box-shadow:0 28px 80px #0006}
   .genz-login-hero{background:linear-gradient(145deg,#09295c,#07162f);color:white;padding:48px;display:flex;flex-direction:column;justify-content:center;position:relative}
   .genz-login-hero:after{content:'';position:absolute;right:-70px;bottom:-100px;width:280px;height:280px;border-radius:50%;background:#00d5ff1a;pointer-events:none}
   .genz-login-logo{display:block;width:min(100%,370px);height:auto;transition:transform .25s ease;filter:drop-shadow(0 10px 22px #0007)}
   .genz-login-logo:hover{transform:scale(1.05)}.genz-login-hero h2{font-size:clamp(26px,3vw,38px);line-height:1.18;margin:26px 0 12px;color:#fff}
   .genz-login-hero p{color:#d2e7ff;line-height:1.7}.genz-login-panel{padding:clamp(28px,4vw,60px);display:flex;flex-direction:column;justify-content:center}
   .genz-login-panel h2{font-size:30px;margin:0 0 6px}.genz-login-panel p{color:#52637b;margin:0 0 22px}
   .genz-login-panel input,.genz-login-panel select{width:100%;height:46px;background:#f8fbff}
   .genz-login-panel input:focus,.genz-login-panel select:focus{outline:2px solid #1577d4;outline-offset:2px}
   .genz-login-panel button{width:100%;padding:14px;margin-top:16px;background:linear-gradient(90deg,#1162cf,#009cd8);font-weight:700;font-size:16px}
   .genz-login-panel .login-note{font-size:12px;text-align:center;margin-top:18px}
   @media(max-width:720px){.genz-login-shell{grid-template-columns:1fr}.genz-login-hero{padding:26px}.genz-login-logo{width:220px}.genz-login-hero h2{font-size:25px;margin:10px 0 5px}.genz-login-panel{padding:30px}}
   @media(prefers-reduced-motion:reduce){.genz-login-logo{transition:none}}
   </style>"""
   body=login_css+'<div class="genz-login-shell"><section class="genz-login-hero"><a href="/" aria-label="Genz ITSM home"><img class="genz-login-logo" src="/genz-logo.png" alt="Genz Technology Centre logo"></a><h2>Smarter IT service management.</h2><p>Manage service requests, assets, approvals and knowledge securely in one place.</p></section><section class="genz-login-panel"><h2>Welcome back</h2><p>Sign in to your organization workspace.</p><form method="post" action="/login"><label for="login-tenant">Organization</label><select id="login-tenant" name="tenant" required>'+tenant_options()+'</select><label for="login-user">Username</label><input id="login-user" name="username" autocomplete="username" required maxlength="50"><label for="login-password">Password</label><input id="login-password" type="password" name="password" autocomplete="current-password" required><button type="submit">Sign in securely</button></form><p style="text-align:right;margin-top:14px"><a href="/forgot-password">Forgot password?</a></p><p class="login-note">Authorized users only · Genz Universal ITSM</p></section></div>'
   return self.page('Sign in',body)
  t=u['tenant_id'];role=u['role']
  with conn() as c:
   if path.path=='/':
    org_row=c.execute('SELECT name FROM tenants WHERE id=?',(t,)).fetchone()
    org_code=org_row['name'] if org_row else 'Unknown organization'
    setting=c.execute('SELECT display_name FROM organization_settings WHERE tenant_id=?',(t,)).fetchone()
    org_name=setting['display_name'] if setting else org_code
    rows=c.execute('SELECT status,count(*) n FROM tickets WHERE tenant_id=?'+(' AND requester_id=?' if role=='requester' else '')+' GROUP BY status',(t,u['id']) if role=='requester' else (t,)).fetchall();counts={r['status']:r['n'] for r in rows};assets=c.execute('SELECT count(*) FROM assets WHERE tenant_id=?',(t,)).fetchone()[0]
    return self.page('Service dashboard',f'<p>Signed in as <b>{esc(u["username"])}</b> ({esc(role)}) · {esc(org_name)}</p><div class="dash-actions"><a href="/tickets">⌕ Search</a><a href="/tickets/new">＋ Create</a><a href="/activity">Recent Activity</a><a href="/announcements">Announcements</a><span class="muted">Visible to: '+('Only me' if role=='requester' else 'My organization')+'</span></div><div class="grid">'+''.join(f'<a class="card widget-link" href="{link}"><div class="muted">{esc(k)}</div><div class="metric">{v}</div><div class="hint">View details →</div></a>' for k,v,link in [('Total tickets',sum(counts.values()),'/tickets'),('Open',sum(v for k,v in counts.items() if k not in ['Closed','Resolved']),'/tickets?status=Open'),('Resolved',counts.get('Resolved',0),'/tickets?status=Resolved'),('Assets',assets,'/assets')])+'</div>'+dashboard_extra(c,u)+'<div class="card"><h2>Quick actions</h2><a class="btn" href="/tickets/new">Create ticket</a> <a class="btn" href="/tickets">View tickets</a></div>',u)
   if path.path=='/activity':
    rows=c.execute('SELECT a.*,u.username FROM audit a JOIN users u ON u.id=a.actor_id WHERE a.tenant_id=? ORDER BY a.id DESC LIMIT 30',(t,)).fetchall()
    if role=='requester':
     rows=[r for r in rows if r['actor_id']==u['id']]
    return self.page('Recent Activity','<div class="card">'+''.join(f'<p><b>{esc(r["username"])}</b> {esc(r["action"])} {esc(r["object_type"])} #{r["object_id"]} <span class="muted">{esc(r["at"])}</span></p>' for r in rows)+'</div>',u)
   if path.path=='/announcements':
    return self.page('Announcements','<div class="card"><h2>Organization announcements</h2><p>No announcements have been published yet.</p><p class="muted">Publishing and notification management are planned for a future release.</p></div>',u)
   if path.path=='/asset-approvals':
    if role=='requester':return self.denied('this function')
    rows=c.execute('SELECT p.*,a.tag,a.name,u.username creator FROM asset_approvals p JOIN assets a ON a.id=p.asset_id JOIN users u ON u.id=p.requested_by WHERE p.tenant_id=? ORDER BY p.id DESC',(t,)).fetchall()
    body='<div class="card"><h2>Asset approval queue</h2><table><tr><th>Asset</th><th>Requested by</th><th>State</th><th>Decision</th></tr>'
    for a in rows:
     body+=f'<tr><td>{esc(a["tag"])}: {esc(a["name"])}</td><td>{esc(a["creator"])}</td><td>{esc(a["state"])} {esc(a["reason"] or "")}</td><td>'
     if role=='admin' and a['state']=='Pending' and a['requested_by']!=u['id']:
      body+='<form method="post" action="/asset-approvals/decide">'+self.token()+f'<input type="hidden" name="id" value="{a["id"]}"><label>Reason (required for rejection)</label><input name="reason" maxlength="500"><button name="decision" value="Approved">Approve</button> <button name="decision" value="Rejected">Reject</button></form>'
     if role!='requester' and a['state']=='Rejected' and a['requested_by']==u['id']:
      body+='<form method="post" action="/asset-approvals/resubmit">'+self.token()+f'<input type="hidden" name="id" value="{a["id"]}"><button>Resubmit</button></form>'
     body+='</td></tr>'
    return self.page('Asset Approvals',body+'</table></div>',u)
   if path.path=='/password-reset-requests':
    if role!='admin':return self.denied('Password Reset Requests')
    rows=c.execute('SELECT r.*,x.username FROM password_reset_requests r JOIN users x ON x.id=r.user_id AND x.tenant_id=r.tenant_id WHERE r.tenant_id=? ORDER BY r.id DESC LIMIT 100',(t,)).fetchall()
    body='<div class="card"><h2>Password reset requests</h2><p>Verify the user through an approved channel before resetting their password in User Administration.</p>'
    for r in rows:
     body+='<p>'+esc(r['username'])+' | '+esc(r['requested_at'])+' | '+esc(r['state'])+' <a href="/users/'+str(r['user_id'])+'">Manage user</a></p>'
     if r['state']=='Pending':body+='<form method="post" action="/password-reset-requests/close">'+self.token()+'<input type="hidden" name="id" value="'+str(r['id'])+'"><button>Mark handled</button></form>'
    return self.page('Password Reset Requests',body+'</div>',u)
   if path.path=='/settings':
    if role!='admin':return self.denied('this function')
    r=c.execute('SELECT * FROM organization_settings WHERE tenant_id=?',(t,)).fetchone()
    body='<div class="card"><form method="post" action="/settings">'+self.token()+'<label>Organization name</label><input name="display_name" required maxlength="160" value="'+esc(r['display_name'])+'"><label>Industry</label><input name="industry" maxlength="80" value="'+esc(r['industry'])+'"><label>Asset approval policy</label><select name="approval_required">'+options([('1','Approval required'),('0','Direct registration allowed')],r['approval_required'])+'</select><p><button>Save settings</button></p></form></div>'
    kinds=c.execute('SELECT name FROM asset_types WHERE tenant_id=? ORDER BY name',(t,)).fetchall();locs=c.execute('SELECT name FROM asset_locations WHERE tenant_id=? ORDER BY name',(t,)).fetchall()
    body+='<div class="grid"><div class="card"><h2>Asset Types</h2><p>'+', '.join(esc(x['name']) for x in kinds)+'</p><form method="post" action="/settings/type">'+self.token()+'<label>New asset type</label><input name="name" required maxlength="80"><p><button>Add type</button></p></form></div><div class="card"><h2>Locations</h2><p>'+', '.join(esc(x['name']) for x in locs)+'</p><form method="post" action="/settings/location">'+self.token()+'<label>New location</label><input name="name" required maxlength="100"><p><button>Add location</button></p></form></div></div>'
    return self.page('Organization Settings',body,u)
   if path.path=='/mfa/setup':
     if role!='admin':return self.denied('Two-factor authentication')
     me=c.execute('SELECT * FROM users WHERE id=? AND tenant_id=?',(u['id'],t)).fetchone()
     try:_en=bool(me['totp_enabled'])
     except Exception:_en=False
     if _en:
      _n=0
      try:_n=len(json.loads(me['recovery_codes'] or '[]'))
      except Exception:_n=0
      body='<div class="card"><h2>Two-factor authentication is ON</h2><p>You will be asked for an authenticator code after your password. Recovery codes remaining: '+str(_n)+'.</p><form method="post" action="/mfa/disable">'+self.token()+'<label>Current code (authenticator or recovery)</label><input name="code" required autocomplete="one-time-code"><p><button>Disable two-factor</button></p></form></div>'
     else:
      _secret=totp_generate_secret();_uri=totp_uri(me['username'],_secret)
      body='<div class="card"><h2>Set up two-factor authentication</h2><p>Add this secret to your authenticator app (manual key entry), then confirm a code:</p><p><code>'+esc(_secret)+'</code></p><p class="muted small">otpauth URI: '+esc(_uri)+'</p><form method="post" action="/mfa/enable">'+self.token()+'<input type="hidden" name="secret" value="'+esc(_secret)+'"><label>6-digit code</label><input name="code" required autocomplete="one-time-code"><p><button>Enable two-factor</button></p></form></div>'
     return self.page('Two-factor authentication',body,u)
   if path.path=='/users':
    if role!='admin':return self.denied('this function')
    rows=c.execute('SELECT id,username,role FROM users WHERE tenant_id=? ORDER BY id',(t,)).fetchall()
    body='<div class="card"><table><tr><th>Username</th><th>Role</th></tr>'+''.join(f'<tr><td><a href="/users/{x["id"]}">{esc(x["username"])}</a></td><td>{esc(x["role"])}</td></tr>' for x in rows)+'</table></div><div class="card"><h2>Add user</h2><form method="post" action="/users">'+self.token()+'<label>Username</label><input name="username" required maxlength="50"><label>Initial password</label><input type="password" name="password" required minlength="12"><label>Role</label><select name="role">'+options([(x,x) for x in ['requester','agent','admin']])+'</select><p><button>Create user</button></p></form></div>'
    return self.page('User Administration',body+'<p><a href="/permissions">Manage user-specific permissions</a></p>',u)
   if path.path.startswith('/users/') and path.path.split('/')[-1].isdigit():
    if role!='admin':return self.denied('User Administration')
    uid=int(path.path.split('/')[-1]);target=c.execute('SELECT * FROM users WHERE id=? AND tenant_id=?',(uid,t)).fetchone()
    if not target:return self.send('Not found',404)
    body='<div class="card"><form method="post" action="/users/update">'+self.token()+f'<input type="hidden" name="id" value="{uid}"><label>Username</label><input name="username" value="'+esc(target['username'])+'" required><label>Role</label><select name="role">'+options([(x,x) for x in ['admin','agent','requester']],target['role'])+'</select><label>Account status</label><select name="active">'+options([('1','Active'),('0','Disabled')],target['active'])+'</select><label>Recovery email (verified by administrator)</label><input type="email" name="recovery_email" value="'+esc(target['recovery_email'])+'" maxlength="254"><label><input type="checkbox" name="email_verified" value="1" style="width:auto" '+('checked' if target['email_verified'] else '')+'> Email address verified</label><label>New password (leave blank to retain)</label><input type="password" name="password"><p><button>Save user</button></p></form></div><p><a href="/permissions?user='+str(uid)+'">Configure permissions</a></p>'
    return self.page('Edit User',body,u)
   if path.path=='/catalogue':
    rows=c.execute('SELECT * FROM service_catalogue WHERE tenant_id=? ORDER BY id DESC',(t,)).fetchall()
    body='<div class="card"><table><tr><th>Service</th><th>Description</th></tr>'+''.join(f'<tr><td>{esc(x["service_name"])}</td><td>{esc(x["description"])}</td></tr>' for x in rows)+'</table></div>'
    if role=='admin':body+='<div class="card"><form method="post" action="/catalogue">'+self.token()+'<label>Service name</label><input name="service_name" required><label>Description</label><textarea name="description"></textarea><p><button>Add service</button></p></form></div>'
    return self.page('Service Catalogue',body,u)
   if path.path=='/notifications':
    rows=c.execute('SELECT * FROM notifications WHERE tenant_id=? AND user_id=? ORDER BY id DESC LIMIT 50',(t,u['id'])).fetchall()
    return self.page('Notifications','<div class="card">'+''.join(f'<p><a href="/notifications/open/{x["id"]}">{esc(x["message"])}</a> <span class="muted">{esc(x["created_at"])}</span></p>' for x in rows)+'</div>',u)
   if path.path.startswith('/notifications/open/') and path.path.split('/')[-1].isdigit():
    nid=int(path.path.split('/')[-1]);n=c.execute('SELECT * FROM notifications WHERE id=? AND tenant_id=? AND user_id=?',(nid,t,u['id'])).fetchone()
    if not n:return self.send('Not found',404)
    c.execute('UPDATE notifications SET read_at=COALESCE(read_at,?) WHERE id=?',(now(),nid))
    target=n['target_url'] or '/notifications'
    if not target.startswith('/') or target.startswith('//'):target='/notifications'
    return self.redirect(target)
   if path.path=='/permissions':
    if role!='admin':return self.denied('User Permissions')
    users=c.execute('SELECT id,username,role FROM users WHERE tenant_id=? ORDER BY username',(t,)).fetchall()
    selected=q.get('user',[''])[0]
    target=c.execute('SELECT * FROM users WHERE id=? AND tenant_id=?',(selected,t)).fetchone() if selected else None
    keys=['asset.view','asset.register','asset.propose','asset.approve','asset.issue','asset.dispose','inventory.import','ticket.manage','reports.view','directory.manage','knowledge.view','knowledge.edit','canned.use','canned.edit','users.manage','audit.view']
    body='<div class="card"><form method="get"><label>Choose user</label><select name="user">'+options([(x['id'],x['username']+' ('+x['role']+')') for x in users],selected)+'</select><button>Load permissions</button></form></div>'
    if target:
     body+='<div class="card"><h2>Permissions for '+esc(target['username'])+'</h2><form method="post" action="/permissions">'+self.token()+f'<input type="hidden" name="user_id" value="{target["id"]}">'
     for key in keys:
      value=self.can(c,target,key)
      body+=f'<label><input type="checkbox" style="width:auto" name="grant" value="{key}" {"checked" if value else ""}> {esc(key)}</label>'
     body+='<p><button>Save permissions</button></p></form></div>'
    return self.page('Fine-grained Permissions',body,u)
   if path.path=='/knowledge':
    rows=c.execute("SELECT * FROM knowledge_articles WHERE tenant_id=? AND (status='Published' OR created_by=?) ORDER BY id DESC",(t,u['id'])).fetchall()
    body='<div class="card"><h2>Knowledge articles</h2>'+''.join(f'<details><summary>{esc(x["title"])} · {esc(x["status"])}</summary><p>{esc(x["body"])}</p>'+('<a href="/knowledge/edit/'+str(x['id'])+'">Edit article</a>' if self.can(c,u,'knowledge.edit') else '')+'</details>' for x in rows)+'</div>'
    if self.can(c,u,'knowledge.edit'):body+='<div class="card"><h2>Add article</h2><form method="post" action="/knowledge">'+self.token()+'<label>Title</label><input name="title" required><label>Article</label><textarea name="body" required></textarea><label>Status</label><select name="status">'+options([('Draft','Draft'),('Published','Published')])+'</select><p><button>Save</button></p></form></div>'
    return self.page('Knowledge Base',body,u)
   if path.path.startswith('/knowledge/edit/') and path.path.rsplit('/',1)[-1].isdigit():
    if not self.can(c,u,'knowledge.edit'):return self.denied('Knowledge Editing')
    item=c.execute('SELECT * FROM knowledge_articles WHERE tenant_id=? AND id=?',(t,path.path.rsplit('/',1)[-1])).fetchone()
    if not item:return self.send('Not found',404)
    body='<div class="card"><form method="post" action="/knowledge/update">'+self.token()+'<input type="hidden" name="id" value="'+str(item['id'])+'"><label>Title</label><input name="title" maxlength="160" required value="'+esc(item['title'])+'"><label>Article</label><textarea name="body" required maxlength="8000">'+esc(item['body'])+'</textarea><label>Status</label><select name="status">'+options([(x,x) for x in ('Draft','Published')],item['status'])+'</select><button>Save changes</button></form></div>'
    return self.page('Edit Knowledge Article',body,u)
   if path.path.startswith('/canned/edit/') and path.path.rsplit('/',1)[-1].isdigit():
    if not self.can(c,u,'canned.edit'):return self.denied('Canned Response Editing')
    item=c.execute('SELECT * FROM canned_responses WHERE tenant_id=? AND id=?',(t,path.path.rsplit('/',1)[-1])).fetchone()
    if not item:return self.send('Not found',404)
    body='<div class="card"><form method="post" action="/canned/update">'+self.token()+'<input type="hidden" name="id" value="'+str(item['id'])+'"><label>Title</label><input name="title" required maxlength="160" value="'+esc(item['title'])+'"><label>Response</label><textarea name="body" required maxlength="4000">'+esc(item['body'])+'</textarea><button>Save changes</button></form></div>'
    return self.page('Edit Canned Response',body,u)
   if path.path=='/canned':
    if not self.can(c,u,'canned.use'):return self.denied('Canned Responses')
    rows=c.execute('SELECT * FROM canned_responses WHERE tenant_id=? ORDER BY title',(t,)).fetchall()
    body='<div class="card">'+''.join(f'<h3>{esc(x["title"])}</h3><p>{esc(x["body"])}</p>'+('<a href="/canned/edit/'+str(x['id'])+'">Edit response</a>' if self.can(c,u,'canned.edit') else '') for x in rows)+'</div>'
    if self.can(c,u,'canned.edit'):body+='<div class="card"><form method="post" action="/canned">'+self.token()+'<label>Title</label><input name="title" required><label>Response</label><textarea name="body" required></textarea><p><button>Save response</button></p></form></div>'
    return self.page('Canned Responses',body,u)
   if path.path=='/inventory-template.csv':
    if not self.can(c,u,'inventory.import'):return self.denied('Inventory Import')
    return self.send('tag,name,kind,location,condition,serial_number\r\n',ctype='text/csv; charset=utf-8',headers=[('Content-Disposition','attachment; filename="Genz_Asset_Import_Template.csv"')])
   if path.path=='/inventory-import':
    if not self.can(c,u,'inventory.import'):return self.denied('Inventory Import')
    body='<div class="card"><p>Download the CSV template, complete it, then upload the file. Accepted formats: CSV and Excel XLSX (up to 5 MB, maximum 100 assets).</p><p><a class="btn" href="/inventory-template.csv">Download CSV template</a></p><form method="post" action="/inventory-import" enctype="multipart/form-data">'+self.token()+'<label>Select inventory file</label><input type="file" name="inventory_file" accept=".csv,.xlsx" required><p><button>Validate and import file</button></p></form><p class="muted">Asset types and locations must already exist in Settings. No assets are imported if validation finds errors.</p></div>'
    return self.page('Inventory Import',body,u)
   if path.path=='/tickets/new':
    assets=c.execute("SELECT id,tag,name FROM assets WHERE tenant_id=? AND status='Active' ORDER BY tag",(t,)).fetchall()
    return self.page('New service ticket','<div class="card"><form method="post" action="/tickets/new">'+self.token()+'<label>Title</label><input name="title" maxlength="160" required><label>Description</label><textarea name="description" rows="4"></textarea><label>Category</label><select name="category">'+options([(x,x) for x in ['General','Hardware','Software','Network','ERP','POS','Access','Security','Offboarding']])+'</select><label>Priority</label><select name="priority">'+options([(x,x) for x in ['Low','Medium','High','Critical']],'Medium')+'</select><label>Related asset (optional)</label><select name="asset_id"><option value="">None</option>'+options([(a['id'],a['tag']+' · '+a['name']) for a in assets])+'</select><p><button>Create ticket</button></p></form></div>',u)
   if path.path=='/tickets':
    status=q.get('status',[''])[0];term=q.get('q',[''])[0][:100]
    sql='SELECT t.*,r.username requester,a.username assignee FROM tickets t JOIN users r ON r.id=t.requester_id LEFT JOIN users a ON a.id=t.assignee_id WHERE t.tenant_id=?';args=[t]
    if role=='requester':sql+=' AND t.requester_id=?';args.append(u['id'])
    if status=='Open':sql+=" AND t.status NOT IN ('Resolved','Closed')"
    elif status in ['New','In Progress','Pending','Resolved','Closed']:sql+=' AND t.status=?';args.append(status)
    if q.get('priority',[''])[0] in ['Low','Medium','High','Critical']:sql+=' AND t.priority=?';args.append(q['priority'][0])
    if q.get('category',[''])[0] in ['Offboarding']:sql+=' AND t.category=?';args.append(q['category'][0])
    if term:sql+=' AND (t.title LIKE ? OR t.description LIKE ?)';args.extend(['%'+term+'%']*2)
    page_num=max(1,min(100000,int(q.get('page',['1'])[0]) if q.get('page',['1'])[0].isdigit() else 1))
    total=c.execute('SELECT count(*) FROM ('+sql+')',args).fetchone()[0]
    page_count=max(1,(total+49)//50);page_num=min(page_num,page_count)
    rows=c.execute(sql+' ORDER BY t.id DESC LIMIT 50 OFFSET ?',args+[50*(page_num-1)]).fetchall()
    _qp=urllib.parse.urlencode([(k,v) for k,v in [('q',term),('status',status),('priority',q.get('priority',[''])[0]),('category',q.get('category',[''])[0])] if v])
    _base='/tickets?'+(_qp+'&' if _qp else '')
    nav=f'<p>Page {page_num} of {page_count} ({total} tickets) '+((f'<a href="{_base}page={page_num-1}">Previous</a>') if page_num>1 else 'Previous')+' | '+((f'<a href="{_base}page={page_num+1}">Next</a>') if page_num<page_count else 'Next')+'</p>'
    search='<form class="card" method="get"><label>Search tickets</label><input name="q" value="'+esc(term)+'" placeholder="Title or description"><label>Status</label><select name="status">'+options([('','All'),('Open','Open (all active)')]+[(x,x) for x in ['New','In Progress','Pending','Resolved','Closed']],status)+'</select><p><button>Filter</button> <a href="/tickets">Clear</a></p></form>'
    body=search+'<p><a class="btn" href="/tickets/new">New ticket</a></p><div class="card"><table><tr><th>ID</th><th>Title</th><th>Priority</th><th>Status</th><th>Assigned</th><th>SLA</th></tr>'+''.join(f'<tr><td><a href="/tickets/{r["id"]}">#{r["id"]}</a></td><td>{esc(r["title"])}</td><td>{esc(r["priority"])}</td><td>{esc(r["status"])}</td><td>{esc(r["assignee"] or "Unassigned")}</td><td>{"Overdue" if r["due_at"]<now() and r["status"] not in ("Closed","Resolved") else "Within target"}</td></tr>' for r in rows)+'</table></div>'
    body+=nav;return self.page('Tickets',body,u)
   if path.path.startswith('/tickets/') and path.path.split('/')[-1].isdigit():
    id=int(path.path.split('/')[-1]);r=c.execute('SELECT * FROM tickets WHERE id=? AND tenant_id=?',(id,t)).fetchone()
    if not r or (role=='requester' and r['requester_id']!=u['id']):return self.send('Not found',404)
    agents=c.execute("SELECT id,username FROM users WHERE tenant_id=? AND role IN ('admin','agent')",(t,)).fetchall();com=c.execute('SELECT c.*,u.username FROM comments c JOIN users u ON u.id=c.author_id WHERE c.ticket_id=? ORDER BY c.id',(id,)).fetchall()
    body=f'<div class="card"><p><b>Status:</b> {esc(r["status"])} · <b>Priority:</b> {esc(r["priority"])} · <b>Category:</b> {esc(r["category"])}</p><p>{esc(r["description"])}</p><p class="muted">Created {esc(r["created_at"])} · SLA target {esc(r["due_at"])}</p></div>'
    if role!='requester':
     body+='<div class="card"><h2>Manage ticket</h2><form method="post" action="/tickets/update">'+self.token()+f'<input type="hidden" name="id" value="{id}"><label>Status</label><select name="status">'+options([(x,x) for x in ['New','In Progress','Pending','Resolved','Closed']],r['status'])+'</select><label>Assign to</label><select name="assignee_id"><option value="">Unassigned</option>'+options([(a['id'],a['username']) for a in agents],r['assignee_id'])+'</select><p><button>Save changes</button></p></form><form method="post" action="/approvals/request">'+self.token()+f'<input type="hidden" name="ticket_id" value="{id}"><button>Request approval</button></form></div>'
    body+='<div class="card"><h2>Conversation</h2>'+''.join(f'<p><b>{esc(x["username"])}</b> <span class="muted">{esc(x["created_at"])} {"(internal)" if x["internal"] else ""}</span><p>{esc(x["body"])}</p></p><hr>' for x in com if role!='requester' or not x['internal'])+'<form method="post" action="/comments">'+self.token()+f'<input type="hidden" name="ticket_id" value="{id}"><label>Add comment</label><textarea name="body" required maxlength="4000"></textarea>'+('<label><input type="checkbox" name="internal" value="1" style="width:auto"> Internal note</label>' if role!='requester' else '')+'<p><button>Post comment</button></p></form></div>'
    return self.page(f'Ticket #{id}: {r["title"]}',body,u)
   if path.path=='/directory':
    if not self.can(c,u,'directory.manage'):return self.denied('Employee and Department Directory')
    deps=c.execute('SELECT * FROM departments WHERE tenant_id=? ORDER BY name',(t,)).fetchall();emps=c.execute('SELECT e.*,d.name department FROM employees e LEFT JOIN departments d ON d.id=e.department_id WHERE e.tenant_id=? ORDER BY e.name',(t,)).fetchall()
    body='<div class="card"><h2>Departments</h2><p>'+', '.join(esc(x['name']) for x in deps)+'</p><form method="post" action="/directory/department">'+self.token()+'<label>Department name</label><input name="name" required><p><button>Add department</button></p></form></div>'
    body+='<div class="card"><h2>Employees</h2><p>'+', '.join(esc(x['name'])+' ('+esc(x['department'])+')' for x in emps)+'</p><form method="post" action="/directory/employee">'+self.token()+'<label>Employee name</label><input name="name" required><label>Department</label><select name="department_id">'+options([(x['id'],x['name']) for x in deps])+'</select><p><button>Add employee</button></p></form></div>'
    return self.page('Employee and Department Directory',body,u)
   if path.path=='/change-requests':
    if role=='requester':return self.denied('Asset Change Requests')
    state=q.get('status',['Pending'])[0]
    if state not in ('Pending','Approved','Rejected','All'):state='Pending'
    search=q.get('q',[''])[0].strip()[:80]
    sql='SELECT r.*,a.tag,a.name asset_name,u.username requester FROM asset_change_requests r JOIN assets a ON a.id=r.asset_id AND a.tenant_id=r.tenant_id LEFT JOIN users u ON u.id=r.requested_by AND u.tenant_id=r.tenant_id WHERE r.tenant_id=?'
    args=[t]
    if state!='All':sql+=' AND r.state=?';args.append(state)
    if search:sql+=' AND (a.tag LIKE ? OR a.name LIKE ? OR u.username LIKE ?)';args.extend(['%'+search+'%']*3)
    page_num=max(1,min(100000,int(q.get('page',['1'])[0]) if q.get('page',['1'])[0].isdigit() else 1))
    total=c.execute('SELECT count(*) FROM ('+sql+')',args).fetchone()[0]
    page_count=max(1,(total+24)//25);page_num=min(page_num,page_count)
    rows=c.execute(sql+' ORDER BY r.id DESC LIMIT 25 OFFSET ?',args+[25*(page_num-1)]).fetchall()
    body='<style>.change-wrap{overflow-x:auto}.change-table{min-width:980px}.change-table td{vertical-align:top}.change-table details{min-width:180px}.change-table input{width:180px}.change-table button{padding:7px 10px;margin:3px;font-size:12px}.change-pill{border-radius:16px;padding:5px 10px;font-weight:700;background:#eaf2ff}.change-pill.Pending{background:#fff1ce;color:#805300}.change-pill.Approved{background:#dff7e9;color:#17643d}.change-pill.Rejected{background:#ffe2e8;color:#9d2541}.change-filters{display:flex;gap:12px;align-items:end;flex-wrap:wrap}.change-filters input{width:220px}</style>'
    body+='<div class="card"><h2>Asset change approval register</h2><p class="muted">Review proposed changes before approving or rejecting. 25 requests per page.</p><form method="get" class="change-filters"><div><label>Search asset or requester</label><input name="q" value="'+esc(search)+'" placeholder="Asset tag, name or user"></div><div><label>Status</label><select name="status">'+options([(x,x) for x in ('Pending','Approved','Rejected','All')],state)+'</select></div><button>Filter</button><a href="/change-requests">Clear</a></form></div>'
    if role=='admin':body+='<div class="card"><form id="bulk-change" method="post" action="/change-requests/bulk">'+self.token()+'<label>Bulk decision</label><select name="decision"><option value="Approved">Approve selected</option><option value="Rejected">Reject selected</option></select><label>Reason (required for rejection)</label><input name="reason" maxlength="500"><button type="submit">Apply to selected</button><p class="muted small">Only pending requests you did not create are eligible.</p></form></div>'
    body+='<div class="card change-wrap"><table class="change-table"><thead><tr><th>Select</th><th>Request</th><th>Asset</th><th>Requested by</th><th>Submitted</th><th>Changes (old to proposed)</th><th>Status</th><th>Decision</th></tr></thead><tbody>'
    for r in rows:
     old=json.loads(r['old_json']);new=json.loads(r['proposed_json'])
     changes=[(k,old.get(k),v) for k,v in new.items() if old.get(k)!=v]
     diff='<details><summary>View '+str(len(changes))+' changed fields</summary><table><tr><th>Field</th><th>Old</th><th>Proposed</th></tr>'+''.join('<tr><td>'+esc(k.replace('_',' ').title())+'</td><td>'+esc(before or 'Not set')+'</td><td>'+esc(after or 'Not set')+'</td></tr>' for k,before,after in changes)+'</table></details>' if changes else 'No changes'
     body+='<tr><td>'+('<input type="checkbox" name="selected" value="'+str(r['id'])+'" form="bulk-change" aria-label="Select request '+str(r['id'])+'">' if role=='admin' and r['state']=='Pending' and r['requested_by']!=u['id'] else '')+'</td><td>#'+str(r['id'])+'</td><td><a href="/assets/'+str(r['asset_id'])+'">'+esc(r['tag'])+'</a><div class="muted small">'+esc(r['asset_name'])+'</div></td><td>'+esc(r['requester'] or 'Unknown')+'</td><td>'+esc(r['created_at'])+'</td><td>'+diff+'</td><td><span class="change-pill '+esc(r['state'])+'">'+esc(r['state'])+'</span></td><td>'
     if role=='admin' and r['state']=='Pending' and r['requested_by']!=u['id']:
      body+='<form method="post" action="/change-requests/decide">'+self.token()+'<input type="hidden" name="id" value="'+str(r['id'])+'"><label>Decision reason</label><input name="reason" maxlength="500" placeholder="Required for rejection"><div><button name="decision" value="Approved">Approve</button><button name="decision" value="Rejected">Reject</button></div></form>'
     elif r['state']=='Pending':body+='Awaiting authorized reviewer'
     else:body+='Decided '+esc(r['decided_at'] or '')+'<div class="small muted">'+esc(r['reason'] or '')+'</div>'
     body+='</td></tr>'
    if not rows:body+='<tr><td colspan="8">No matching asset change requests.</td></tr>'
    base='/change-requests?status='+urllib.parse.quote(state)+'&q='+urllib.parse.quote(search)+'&page='
    body+='</tbody></table></div><p>Page '+str(page_num)+' of '+str(page_count)+' · '+str(total)+' matching requests. '+('<a href="'+base+str(page_num-1)+'">Previous</a> ' if page_num>1 else '')+('<a href="'+base+str(page_num+1)+'">Next</a>' if page_num<page_count else '')+'</p>'
    return self.page('Asset Change Requests',body,u)
   if path.path.startswith('/assets/handover/') and path.path.split('/')[-1].isdigit():
    if role=='requester':return self.denied('Asset Handover Forms')
    aid=int(path.path.split('/')[-1]);a=c.execute('SELECT * FROM assets WHERE id=? AND tenant_id=?',(aid,t)).fetchone()
    if not a:return self.send('Not found',404)
    org=c.execute('SELECT display_name FROM organization_settings WHERE tenant_id=?',(t,)).fetchone()
    fields=[('Asset tag',a['tag']),('Asset name',a['name']),('Serial number',a['serial_number']),('Type',a['kind']),('Condition',a['condition']),('Location',a['location']),('Recipient',a['issued_to']),('Issue date',a['issue_date'])]
    body='<div class="card"><h2>'+esc(org['display_name'] if org else 'Organization')+'</h2><h3>Asset Handover and Acknowledgement Form</h3><table>'+''.join('<tr><th>'+esc(k)+'</th><td>'+esc(v or '____________________')+'</td></tr>' for k,v in fields)+'</table><p>I acknowledge receipt of the above asset and accept responsibility for its proper use, care, and return according to organizational policy.</p><p>Recipient signature: ____________________ Date: __________</p><p>Issuing officer: ____________________ Signature: __________</p><p>Supervisor / witness: ____________________ Date: __________</p><p><button onclick="window.print()">Print form</button></p></div>'
    saved=c.execute('SELECT extra_fields FROM handover_forms WHERE tenant_id=? AND asset_id=? ORDER BY id DESC LIMIT 1',(t,aid)).fetchone()
    if saved:
     extra=json.loads(saved['extra_fields']);body+='<div class="card"><h3>Additional handover information</h3>'+''.join('<p><b>'+esc(k)+':</b> '+esc(v)+'</p>' for k,v in extra.items())+'</div>'
    body+='<div class="card"><h3>Additional fields for this handover</h3><form method="post" action="/handover/save">'+self.token()+f'<input type="hidden" name="asset_id" value="{aid}"><label>Additional field label</label><input name="extra_label" maxlength="100"><label>Additional field value</label><input name="extra_value" maxlength="500"><p><button>Save handover record</button></p></form></div>'
    return self.page('Asset Handover Form',body,u)
   if path.path=='/asset-duplicates':
    if role!='admin':return self.denied('Duplicate Asset Review')
    duplicates=c.execute("SELECT tenant_id,lower(trim(serial_number)) serial,count(*) n FROM assets WHERE tenant_id=? AND serial_number IS NOT NULL AND trim(serial_number)<>'' GROUP BY tenant_id,lower(trim(serial_number)) HAVING count(*)>1 ORDER BY serial",(t,)).fetchall()
    body='<div class="card"><h2>Duplicate serial number review</h2>'
    for d in duplicates:
     body+='<h3>'+esc(d['serial'])+' ('+str(d['n'])+' records)</h3>'
     matches=c.execute("SELECT id,tag,status,serial_number FROM assets WHERE tenant_id=? AND lower(trim(serial_number))=? ORDER BY id",(t,d['serial'])).fetchall()
     body+=''.join('<p><a href="/assets/'+str(a['id'])+'">'+esc(a['tag'])+'</a> | ID '+str(a['id'])+' | '+esc(a['status'])+'</p>' for a in matches)
    if not duplicates:body+='<p>No duplicate serial numbers found.</p>'
    return self.page('Duplicate Asset Review',body+'</div>',u)
   if path.path=='/serial-corrections':
    if role!='admin':return self.denied('Serial Correction Approvals')
    rows=c.execute('SELECT r.*,a.tag FROM serial_correction_requests r JOIN assets a ON a.id=r.asset_id WHERE r.tenant_id=? ORDER BY r.id DESC',(t,)).fetchall()
    body='<div class="card"><h2>Serial number correction requests</h2>'
    for r in rows:
     body+='<p><a href="/assets/'+str(r['asset_id'])+'">'+esc(r['tag'])+'</a> | '+esc(r['old_serial'])+' to '+esc(r['proposed_serial'])+' | '+esc(r['state'])+' | '+esc(r['reason'])+'</p>'
     if r['state']=='Pending' and r['requested_by']!=u['id']:
      body+='<form method="post" action="/serial-corrections/decide">'+self.token()+'<input type="hidden" name="id" value="'+str(r['id'])+'"><label>Decision reason</label><input name="reason" maxlength="500"><button name="decision" value="Approved">Approve</button> <button name="decision" value="Rejected">Reject</button></form>'
    return self.page('Serial Correction Approvals',body+'</div>',u)
   if path.path=='/assets':
    page_num=max(1,min(100000,int(q.get('page',['1'])[0]) if q.get('page',['1'])[0].isdigit() else 1))
    total=c.execute('SELECT count(*) FROM assets WHERE tenant_id=?',(t,)).fetchone()[0]
    page_count=max(1,(total+49)//50);page_num=min(page_num,page_count)
    rows=c.execute('SELECT * FROM assets WHERE tenant_id=? ORDER BY id DESC LIMIT 50 OFFSET ?',(t,50*(page_num-1))).fetchall()
    nav=f'<p>Page {page_num} of {page_count} ({total} assets) '+((f'<a href="/assets?page={page_num-1}">Previous</a>') if page_num>1 else 'Previous')+' | '+((f'<a href="/assets?page={page_num+1}">Next</a>') if page_num<page_count else 'Next')+'</p>'
    body='<div class="card"><table><tr><th>Asset Tag</th><th>Name</th><th>Type</th><th>Location</th><th>Status</th><th>Condition</th></tr>'+''.join(f'<tr><td><a href="/assets/{a["id"]}">{esc(a["tag"])}</a></td><td>{esc(a["name"])}</td><td>{esc(a["kind"])}</td><td>{esc(a["location"])}</td><td>{esc(a["status"])}</td><td>{esc(a["condition"] or "Not recorded")}</td></tr>' for a in rows)+'</table></div>'
    if role!='requester':
     kinds=c.execute('SELECT name FROM asset_types WHERE tenant_id=? ORDER BY name',(t,)).fetchall();locs=c.execute('SELECT name FROM asset_locations WHERE tenant_id=? ORDER BY name',(t,)).fetchall()
     body+='<div class="card"><h2>Register asset</h2><form method="post" action="/assets">'+self.token()+'<label>Asset tag</label><input name="tag" required maxlength="40"><label>Name</label><input name="name" required maxlength="160"><label>Serial number</label><input name="serial_number" maxlength="100"><label>Type</label><select name="kind">'+options([(x['name'],x['name']) for x in kinds])+'</select><label>Location</label><select name="location">'+options([(x['name'],x['name']) for x in locs])+'</select><label>Condition</label><select name="condition">'+options([(x,x) for x in ['New','Good','Fair','Poor']])+'</select><p><button>Add asset</button></p></form></div>'
    body+=nav;return self.page('IT assets',body,u)
   if path.path.startswith('/assets/') and path.path.split('/')[-1].isdigit():
    aid=int(path.path.split('/')[-1]);a=c.execute('SELECT * FROM assets WHERE id=? AND tenant_id=?',(aid,t)).fetchone()
    if not a:return self.send('Not found',404)
    previous=c.execute('SELECT id,tag FROM assets WHERE tenant_id=? AND id<? ORDER BY id DESC LIMIT 1',(t,aid)).fetchone()
    following=c.execute('SELECT id,tag FROM assets WHERE tenant_id=? AND id>? ORDER BY id ASC LIMIT 1',(t,aid)).fetchone()
    fields=['tag','name','serial_number','kind','location','status','condition','issued_to','issue_date','return_date']
    body='<div class="card"><table>'+''.join('<tr><th>'+esc(k.replace('_',' ').title())+'</th><td>'+esc(a[k] or 'Not recorded')+'</td></tr>' for k in fields)+'</table></div>'
    body+='<p><a href="/assets">All assets</a> &nbsp; '+(('<a href="/assets/'+str(previous['id'])+'">&larr; Previous: '+esc(previous['tag'])+'</a>') if previous else 'Previous')+' &nbsp; | &nbsp; '+(('<a href="/assets/'+str(following['id'])+'">Next: '+esc(following['tag'])+' &rarr;</a>') if following else 'Next')+'</p>'
    movements=c.execute('SELECT m.*,u.username FROM asset_movements m JOIN users u ON u.id=m.actor_id WHERE m.tenant_id=? AND m.asset_id=? ORDER BY m.id DESC',(t,aid)).fetchall()
    body+='<p><a class="btn" href="/assets/handover/'+str(aid)+'">Generate handover form</a></p><div class="card"><h2>Asset lifecycle history</h2>'+''.join(f'<p>{esc(x["created_at"])} · {esc(x["username"])} · {esc(x["old_status"])} → {esc(x["new_status"])} · {esc(x["issued_to"])} · {esc(x["notes"])}</p>' for x in movements)+'</div>'
    if role!='requester':
     kinds=c.execute('SELECT name FROM asset_types WHERE tenant_id=? ORDER BY name',(t,)).fetchall();locs=c.execute('SELECT name FROM asset_locations WHERE tenant_id=? ORDER BY name',(t,)).fetchall()
     body+='<div class="card"><h2>Update asset</h2><form method="post" action="/assets/update">'+self.token()+f'<input type="hidden" name="id" value="{aid}"><label>Asset name</label><input name="name" value="'+esc(a['name'])+'" required><label>Type</label><select name="kind">'+options([(x['name'],x['name']) for x in kinds],a['kind'])+'</select><label>Location</label><select name="location">'+options([(x['name'],x['name']) for x in locs],a['location'])+'</select><label>Condition</label><select name="condition">'+options([(x,x) for x in ['New','Good','Fair','Poor']],a['condition'])+'</select><label>State</label><select name="status">'+options([(x,x) for x in ['Available','Active','Issued','Returned','Under Maintenance','Damaged','Retired','Disposed']],a['status'])+'</select><label>Issued to</label><select name="issued_to"><option value="">Select recipient</option>'+options([(x['name'],x['name']) for x in c.execute("SELECT name FROM employees WHERE tenant_id=? AND active=1",(t,)).fetchall()]+[(x['name'],x['name']+" (Department)") for x in c.execute("SELECT name FROM departments WHERE tenant_id=?",(t,)).fetchall()],a['issued_to'])+'</select><label>Issue date (YYYY-MM-DD)</label><input type="date" name="issue_date" value="'+esc(a['issue_date'])+'"><label>Return date (YYYY-MM-DD)</label><input type="date" name="return_date" value="'+esc(a['return_date'])+'"><label>Notes</label><textarea name="notes"></textarea><p><button>Save changes</button></p></form></div>'
    if self.can(c,u,'asset.propose'):
     body+='<div class="card"><h2>Request serial number correction</h2><p>Current serial: '+esc(a['serial_number'])+'</p><form method="post" action="/serial-corrections/request">'+self.token()+'<input type="hidden" name="asset_id" value="'+str(aid)+'"><label>Correct serial number</label><input name="serial" maxlength="100" required><label>Reason for correction</label><textarea name="reason" required maxlength="500"></textarea><p><button>Submit for approval</button></p></form></div>'
    if role=='admin':
     body+='<div class="card"><h2>Archive asset</h2><p>Archiving retains the asset record, serial number, and linked history.</p><form method="post" action="/assets/archive">'+self.token()+'<input type="hidden" name="asset_id" value="'+str(aid)+'"><label>Reason</label><textarea name="reason" required maxlength="500"></textarea><p><button>Archive asset</button></p></form></div>'
    return self.page('Asset '+a['tag'],body,u)
   if path.path=='/approvals':
    rows=c.execute('SELECT p.*,t.title FROM approvals p JOIN tickets t ON t.id=p.ticket_id WHERE p.tenant_id=? ORDER BY p.id DESC',(t,)).fetchall();body='<div class="card"><table><tr><th>Ticket</th><th>State</th><th>Action</th></tr>'
    for a in rows:
     if role=='requester' and not c.execute('SELECT 1 FROM tickets WHERE id=? AND requester_id=?',(a['ticket_id'],u['id'])).fetchone():continue
     body+=f'<tr><td>#{a["ticket_id"]} {esc(a["title"])}</td><td>{esc(a["state"])}</td><td>'
     if role=='admin' and a['state']=='Pending':body+='<form method="post" action="/approvals/decide">'+self.token()+f'<input type="hidden" name="id" value="{a["id"]}"><button name="state" value="Approved">Approve</button> <button name="state" value="Rejected">Reject</button></form>'
     body+='</td></tr>'
    return self.page('Approval register',body+'</table></div>',u)
   if path.path=='/reports':
    if not self.can(c,u,'reports.view'):return self.denied('Reports')
    dataset=q.get('dataset',['tickets'])[0]
    if dataset not in ('tickets','assets'):dataset='tickets'
    columns={'tickets':[('id','Ticket ID'),('title','Title'),('category','Category'),('priority','Priority'),('status','Status'),('created_at','Created'),('due_at','SLA Due')], 'assets':[('tag','Asset Tag'),('name','Asset Name'),('serial_number','Serial Number'),('kind','Type'),('location','Location'),('status','Status'),('condition','Condition'),('issued_to','Issued To'),('issue_date','Issue Date'),('return_date','Return Date')]}
    available=columns[dataset];requested=q.get('field',[]);selected=[(key,label) for key,label in available if key in requested] if requested else available[:5]
    if q.get('format',[''])[0]=='csv':
     if not selected:return self.send('Select at least one field',400)
     out=io.StringIO();w=csv.writer(out);w.writerow([label for key,label in selected]);keys=','.join(key for key,label in selected)
     for r in c.execute('SELECT '+keys+' FROM '+dataset+' WHERE tenant_id=? ORDER BY id',(t,)).fetchall():w.writerow([str(r[key] or '') if not str(r[key] or '').startswith(('=','+','-','@')) else "'"+str(r[key]) for key,label in selected])
     self.audit_change(c,u,'export','report',t,{}, {'dataset':dataset,'fields':[key for key,label in selected]})
     return self.send(out.getvalue(),ctype='text/csv; charset=utf-8',headers=[('Content-Disposition','attachment; filename="genz_'+dataset+'_report.csv"')])
    body='<div class="card"><form method="get"><label>Report type</label><select name="dataset" onchange="this.form.submit()">'+options([('tickets','Tickets'),('assets','Assets')],dataset)+'</select><h2>Fields to include</h2>'+''.join(f'<label><input style="width:auto" type="checkbox" name="field" value="{key}" {"checked" if (key,label) in selected else ""}> {esc(label)}</label>' for key,label in available)+'<p><button name="format" value="csv">Export CSV</button></p></form></div>'
    return self.page('Custom Reports',body,u)
   if path.path=='/audit-logs':
    if role!='admin':return self.denied('Audit Logs')
    rows=c.execute('SELECT d.*,u.username FROM audit_details d JOIN users u ON u.id=d.actor_id WHERE d.tenant_id=? ORDER BY d.id DESC LIMIT 200',(t,)).fetchall()
    body='<div class="card"><table><tr><th>Time</th><th>User</th><th>Action</th><th>Record</th><th>Before</th><th>After</th></tr>'+''.join(f'<tr><td>{esc(r["at"])}</td><td>{esc(r["username"])}</td><td>{esc(r["action"])}</td><td>{esc(r["object_type"])} #{r["object_id"]}</td><td>{esc(r["before_json"])}</td><td>{esc(r["after_json"])}</td></tr>' for r in rows)+'</table></div>'
    return self.page('Audit Logs',body,u)
  self.send('Not found',404)
 def do_POST(self):
  path=urllib.parse.urlparse(self.path).path
  try:f=self.form()
  except:return self.send('Bad request',400)
  if path=='/tenant-activate':
   token=(f.get('token') or '')[:200];pw=f.get('password') or ''
   if len(pw)<12 or len(pw)>256 or pw!=f.get('confirm'):return self.send('Invalid password or confirmation',400)
   digest=hashlib.sha256(token.encode()).hexdigest()
   locate_token_tenant('tenant_invitations',digest)
   with conn() as c:
    c.execute('BEGIN IMMEDIATE')
    r=c.execute('SELECT * FROM tenant_invitations WHERE token_hash=? AND used_at IS NULL AND expires_at>?',(digest,int(time.time()))).fetchone()
    if not r:return self.send('Invalid or expired invitation',400)
    c.execute('UPDATE users SET password=?,active=1 WHERE id=? AND tenant_id=?',(hashpw(pw),r['user_id'],r['tenant_id']))
    c.execute('UPDATE tenant_invitations SET used_at=? WHERE id=?',(int(time.time()),r['id']))
    c.execute('UPDATE tenant_invitations SET used_at=? WHERE tenant_id=? AND user_id=? AND used_at IS NULL',(int(time.time()),r['tenant_id'],r['user_id']))
    c.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) VALUES(?,?,?,?)',(r['tenant_id'],'invitation_accepted','tenant admin activated',now()))
    with registry_conn() as _rc:_rc.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) VALUES(?,?,?,?)',(r['tenant_id'],'invitation_accepted','tenant admin activated',now()))
    _un=c.execute('SELECT username,role FROM users WHERE id=?',(r['user_id'],)).fetchone();registry_sync_member(r['tenant_id'],_un['username'],r['user_id'],_un['role'],1)
   return self.page('Account activated','<div class="card"><p>Your account is active.</p><a href="/login">Sign in</a></div>')
  if path=='/forgot-password':
   tenant=(f.get('tenant') or '').strip();username=(f.get('username') or '').strip()[:50]
   generic='<div class="card"><p>If an account with a verified email address exists, a reset link will be sent. Please check your email.</p><a href="/login">Return to sign in</a></div>'
   base=os.environ.get('GENZ_PUBLIC_BASE_URL','').rstrip('/')
   if not (base.startswith('https://') or base.startswith('http://127.0.0.1:') or base.startswith('http://localhost:')):
    return self.page('Request received',generic)
   set_tenant_context(code=tenant)
   if PG_MODE and not tenant_path_by_code(tenant):return self.page('Request received',generic)
   with conn() as c:
    user=c.execute('SELECT x.id,x.tenant_id,x.recovery_email FROM users x JOIN tenants t ON t.id=x.tenant_id WHERE t.name=? AND x.username=? AND x.active=1 AND x.email_verified=1 AND x.recovery_email IS NOT NULL',(tenant,username)).fetchone()
    if user:
     current=int(time.time())
     recent=c.execute('SELECT 1 FROM email_reset_tokens WHERE user_id=? AND tenant_id=? AND created_at>?',(user['id'],user['tenant_id'],current-300)).fetchone()
     if not recent:
      token=secrets.token_urlsafe(32);digest=hashlib.sha256(token.encode()).hexdigest()
      try:
       send_reset_email(user['recovery_email'],base+'/reset-password?token='+urllib.parse.quote(token))
      except Exception:
       pass  # Avoid exposing SMTP details or account existence to the browser.
      else:
       c.execute('INSERT INTO email_reset_tokens(tenant_id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)',(user['tenant_id'],user['id'],digest,current+1200,current))
   return self.page('Request received',generic)
  if path=='/reset-password':
   token=(f.get('token') or '').strip();pw=f.get('password') or '';confirm=f.get('confirm') or ''
   if len(token)>160 or len(pw)<12 or len(pw)>256 or pw!=confirm:return self.send('Invalid token or password. Passwords must match and contain at least 12 characters.',400)
   digest=hashlib.sha256(token.encode()).hexdigest();current=int(time.time())
   locate_token_tenant('email_reset_tokens',digest)
   with conn() as c:
    c.execute('BEGIN IMMEDIATE')
    r=c.execute('SELECT * FROM email_reset_tokens WHERE token_hash=? AND used_at IS NULL AND expires_at>?',(digest,current)).fetchone()
    if not r:return self.page('Reset link expired','<p>Invalid or expired reset link.</p><a href="/forgot-password">Request another link</a>')
    c.execute('UPDATE users SET password=? WHERE id=? AND tenant_id=?',(hashpw(pw),r['user_id'],r['tenant_id']))
    c.execute('UPDATE email_reset_tokens SET used_at=? WHERE user_id=? AND tenant_id=? AND used_at IS NULL',(current,r['user_id'],r['tenant_id']))
    c.execute('INSERT INTO audit_details(tenant_id,actor_id,action,object_type,object_id,before_json,after_json,at) VALUES(?,?,?,?,?,?,?,?)',(r['tenant_id'],r['user_id'],'password_reset','user',r['user_id'],'{}','{}',now()))
   revoke_user_sessions(r['user_id'],r['tenant_id'])
   return self.page('Password updated','<div class="card"><p>Your password has been updated. You can now sign in.</p><a href="/login">Sign in</a></div>')
  if path=='/login':
   throttle_key=(f.get('tenant') or '',f.get('username') or '',self.client_address[0] if self.client_address else '')
   if login_throttled(throttle_key):return self.page('Sign in failed','<p class="err">Too many sign-in attempts. Wait a few minutes and try again.</p><a href="/login">Try again</a>')
   set_tenant_context(code=f.get('tenant'))
   if PG_MODE and not tenant_path_by_code(f.get('tenant')):login_failed(throttle_key);return self.page('Sign in failed','<p class="err">Invalid credentials.</p><a href="/login">Try again</a>')
   with conn() as c:r=c.execute('SELECT u.* FROM users u JOIN tenants t ON t.id=u.tenant_id WHERE t.name=? AND u.username=? AND NOT EXISTS (SELECT 1 FROM tenant_subscriptions s WHERE s.tenant_id=t.id AND s.status<>?)',(f.get('tenant'),f.get('username'),'active')).fetchone()
   if not r or not tenant_active(r['tenant_id']) or not r['active'] or not check(f.get('password',''),r['password']):login_failed(throttle_key);return self.page('Sign in failed','<p class="err">Invalid credentials.</p><a href="/login">Try again</a>')
   LOGIN_FAILS.pop(throttle_key,None)
   _mfa=False
   try:_mfa=bool(r['totp_enabled'] and r['totp_secret'])
   except Exception:_mfa=False
   if _mfa:
    pending=create_session(r['id'],-r['tenant_id'],300);return self.page('Two-factor authentication','<div class="card" style="max-width:470px;margin:30px auto"><h2>Check your authenticator</h2><p>Enter the 6-digit code (or a recovery code).</p><form method="post" action="/login/mfa"><input type="hidden" name="pending" value="'+esc(pending)+'"><label>Code</label><input name="code" required autocomplete="one-time-code"><p><button>Verify</button></p></form></div>')
   with conn() as audit_conn:audit_conn.execute('INSERT INTO audit_details(tenant_id,actor_id,action,object_type,object_id,before_json,after_json,at) VALUES(?,?,?,?,?,?,?,?)',(r['tenant_id'],r['id'],'login','session',r['id'],'{}','{}',now()))
   sid=create_session(r['id'],r['tenant_id']);return self.redirect('/',[('Set-Cookie',f'sid={sid}; HttpOnly; SameSite=Lax; Path=/'+secure_cookie())])
  if path=='/login/mfa':
    pending=(f.get('pending') or '');prow=get_session(pending)

    if not prow or prow['tenant_id']>=0 or int(time.time())>prow['expires_at']:return self.page('Two-factor authentication expired','<p>Please sign in again.</p><a href="/login">Sign in</a>')

    _tid=-prow['tenant_id'];_uid=prow['user_id'];_mkey=('mfa',pending,self.client_address[0] if self.client_address else '')
    if login_throttled(_mkey):return self.page('Two-factor authentication','<p class="err">Too many attempts. Sign in again in a few minutes.</p><a href="/login">Sign in</a>')
    set_tenant_context(tid=_tid)
    with conn() as c:usr=c.execute('SELECT * FROM users WHERE id=? AND tenant_id=?',(_uid,_tid)).fetchone()

    _code=(f.get('code') or '').strip();_ok=False

    try:_enabled=bool(usr['totp_enabled'] and usr['totp_secret'])

    except Exception:_enabled=False

    if usr and _enabled:

     with conn() as c:_ok=consume_recovery_code(c,_uid,_tid,_code)

     if not _ok:

      try:_ok=verify_totp(decrypt_secret(usr['totp_secret']),_code)

      except Exception:_ok=False

    if not _ok:
     login_failed(_mkey);return self.page('Two-factor authentication','<p class="err">Invalid code.</p><form method="post" action="/login/mfa"><input type="hidden" name="pending" value="'+esc(pending)+'"><label>Code</label><input name="code" required autocomplete="one-time-code"><p><button>Verify</button></p></form>')

    LOGIN_FAILS.pop(_mkey,None);delete_session(pending)

    sid=create_session(_uid,_tid);return self.redirect('/',[('Set-Cookie',f'sid={sid}; HttpOnly; SameSite=Lax; Path=/'+secure_cookie())])

  u=self.user()
  if not u:return self.send('Unauthorized',401)
  if not hmac.compare_digest(f.get('csrf',''),self.csrf()):return self.send('Invalid CSRF token',403)
  t=u['tenant_id'];role=u['role']
  with conn() as c:
   if path=='/serial-corrections/request':
    if not self.can(c,u,'asset.propose'):return self.denied('Serial Number Correction')
    a=c.execute('SELECT * FROM assets WHERE tenant_id=? AND id=?',(t,f.get('asset_id'))).fetchone()
    serial=(f.get('serial') or '').strip();reason=(f.get('reason') or '').strip()[:500]
    if not a or not serial or len(serial)>100 or not reason:return self.send('Asset, serial and reason required',400)
    if serial.casefold()==(a['serial_number'] or '').strip().casefold():return self.send('Serial number is unchanged',400)
    if c.execute("SELECT 1 FROM assets WHERE tenant_id=? AND id<>? AND lower(trim(serial_number))=lower(?)",(t,a['id'],serial)).fetchone():return self.send('Proposed serial already belongs to another asset',409)
    if c.execute("SELECT 1 FROM serial_correction_requests WHERE tenant_id=? AND asset_id=? AND state='Pending'",(t,a['id'])).fetchone():return self.send('A correction request is already pending',409)
    rid=c.execute('INSERT INTO serial_correction_requests(tenant_id,asset_id,requested_by,old_serial,proposed_serial,reason,created_at) VALUES(?,?,?,?,?,?,?)',(t,a['id'],u['id'],a['serial_number'],serial,reason,now())).lastrowid
    self.audit_change(c,u,'request_serial_correction','asset',a['id'],{'serial_number':a['serial_number']},{'proposed_serial':serial,'request_id':rid,'reason':reason})
    for admin in c.execute("SELECT id FROM users WHERE tenant_id=? AND role='admin' AND active=1 AND id<>?",(t,u['id'])).fetchall():
     c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,admin['id'],'Serial correction requires approval: '+a['tag'],now(),'/serial-corrections'))
    return self.redirect('/assets/'+str(a['id']))
   if path=='/serial-corrections/decide':
    if role!='admin':return self.denied('Serial Correction Approval')
    r=c.execute("SELECT * FROM serial_correction_requests WHERE id=? AND tenant_id=? AND state='Pending'",(f.get('id'),t)).fetchone()
    decision=f.get('decision');reason=(f.get('reason') or '').strip()[:500]
    if not r or r['requested_by']==u['id'] or decision not in ('Approved','Rejected'):return self.denied('Serial Correction Approval')
    if decision=='Rejected' and not reason:return self.send('Rejection reason required',400)
    a=c.execute('SELECT * FROM assets WHERE tenant_id=? AND id=?',(t,r['asset_id'])).fetchone()
    if not a or (a['serial_number'] or '')!=(r['old_serial'] or ''):return self.send('Asset serial changed since request; review again',409)
    if decision=='Approved':
     if c.execute("SELECT 1 FROM assets WHERE tenant_id=? AND id<>? AND lower(trim(serial_number))=lower(?)",(t,a['id'],r['proposed_serial'])).fetchone():return self.send('Serial number now belongs to another asset',409)
     try:c.execute('UPDATE assets SET serial_number=? WHERE id=? AND tenant_id=?',(r['proposed_serial'],a['id'],t))
     except INTEGRITY_ERRORS:return self.send('Serial number conflicts with database uniqueness rule',409)
    c.execute('UPDATE serial_correction_requests SET state=?,decided_by=?,decided_at=? WHERE id=? AND tenant_id=?',(decision,u['id'],now(),r['id'],t))
    self.audit_change(c,u,'serial_correction_'+decision.lower(),'asset',a['id'],{'serial_number':a['serial_number']},{'serial_number':r['proposed_serial'] if decision=='Approved' else a['serial_number'],'reason':reason})
    return self.redirect('/serial-corrections')
   if path=='/assets/archive':
    if role!='admin':return self.denied('Asset Archiving')
    a=c.execute('SELECT * FROM assets WHERE tenant_id=? AND id=?',(t,f.get('asset_id'))).fetchone()
    reason=(f.get('reason') or '').strip()[:500]
    if not a or not reason:return self.send('Asset and reason required',400)
    if a['status']=='Issued':return self.send('Return the issued asset before archiving',409)
    if c.execute("SELECT 1 FROM asset_change_requests WHERE tenant_id=? AND asset_id=? AND state='Pending'",(t,a['id'])).fetchone():return self.send('Resolve pending asset changes first',409)
    if c.execute("SELECT 1 FROM serial_correction_requests WHERE tenant_id=? AND asset_id=? AND state='Pending'",(t,a['id'])).fetchone():return self.send('Resolve pending serial corrections first',409)
    c.execute("UPDATE assets SET status='Archived' WHERE tenant_id=? AND id=?",(t,a['id']))
    self.audit_change(c,u,'archive','asset',a['id'],{'status':a['status']},{'status':'Archived','reason':reason})
    return self.redirect('/assets/'+str(a['id']))
   if path=='/password-reset-requests/close':
    if role!='admin':return self.denied('Password Reset Requests')
    r=c.execute("SELECT * FROM password_reset_requests WHERE id=? AND tenant_id=? AND state='Pending'",(f.get('id'),t)).fetchone()
    if not r:return self.send('Request not found',404)
    c.execute("UPDATE password_reset_requests SET state='Handled',handled_by=?,handled_at=? WHERE id=? AND tenant_id=?",(u['id'],now(),r['id'],t))
    self.audit_change(c,u,'handle_password_reset','user',r['user_id'],{}, {'request_id':r['id']})
    return self.redirect('/password-reset-requests')
   if path=='/permissions':
    if role!='admin':return self.denied('User Permissions')
    target=c.execute('SELECT * FROM users WHERE id=? AND tenant_id=?',(f.get('user_id'),t)).fetchone()
    if not target:return self.send('Not found',404)
    keys=['asset.view','asset.register','asset.propose','asset.approve','asset.issue','asset.dispose','inventory.import','ticket.manage','reports.view','directory.manage','knowledge.view','knowledge.edit','canned.use','canned.edit','users.manage','audit.view']
    grants=f.get('grant',[])
    # form() normally retains last value, so parse repeated checkbox values directly below in a later version.
    selected=[grants] if isinstance(grants,str) else grants
    for key in keys:c.execute('INSERT OR REPLACE INTO user_permissions(tenant_id,user_id,permission,allowed) VALUES(?,?,?,?)',(t,target['id'],key,int(key in selected)))
    self.audit_change(c,u,'update','permissions',target['id'],{}, {'selected':selected});return self.redirect('/permissions?user='+str(target['id']))
   if path=='/mfa/enable':
     if role!='admin':return self.denied('Two-factor authentication')
     _secret=(f.get('secret') or '').strip().upper()
     if not verify_totp(_secret,f.get('code') or ''):return self.send('Invalid code. Check your authenticator and try again.',400)
     try:_enc=encrypt_secret(_secret)
     except RuntimeError as e:return self.send(str(e),500)
     _codes=[generate_recovery_code() for _ in range(8)];_hashes=[recovery_hash(x) for x in _codes]
     c.execute('UPDATE users SET totp_secret=?,totp_enabled=1,recovery_codes=? WHERE id=? AND tenant_id=?',(_enc,json.dumps(_hashes),u['id'],t))
     self.audit_change(c,u,'mfa_enabled','user',u['id'],{},{'enabled':True})
     return self.page('Two-factor authentication enabled','<div class="card"><h2>Two-factor authentication is ON</h2><p>Save these recovery codes somewhere safe — each works once and they will not be shown again:</p><p><code>'+'<br>'.join(esc(x) for x in _codes)+'</code></p><p><a href="/">Return to dashboard</a></p></div>',u)
   if path=='/mfa/disable':
     if role!='admin':return self.denied('Two-factor authentication')
     me=c.execute('SELECT * FROM users WHERE id=? AND tenant_id=?',(u['id'],t)).fetchone();_code=(f.get('code') or '').strip();_ok=False
     try:_ok=consume_recovery_code(c,u['id'],t,_code)
     except Exception:_ok=False
     if not _ok:
      try:_ok=bool(me['totp_secret']) and verify_totp(decrypt_secret(me['totp_secret']),_code)
      except Exception:_ok=False
     if not _ok:return self.send('Invalid code.',400)
     c.execute('UPDATE users SET totp_secret=NULL,totp_enabled=0,recovery_codes=NULL WHERE id=? AND tenant_id=?',(u['id'],t))
     _ck=SimpleCookie();_ck.load(self.headers.get('Cookie',''));_sid=_ck.get('sid').value if _ck.get('sid') else None;revoke_user_sessions(u['id'],t,_sid)
     self.audit_change(c,u,'mfa_disabled','user',u['id'],{'enabled':True},{'enabled':False});return self.redirect('/mfa/setup')
   if path=='/users/update':
    if role!='admin':return self.denied('User Administration')
    target=c.execute('SELECT * FROM users WHERE id=? AND tenant_id=?',(f.get('id'),t)).fetchone();username=f.get('username','').strip()[:50];newrole=f.get('role');active=f.get('active');pw=f.get('password','');email=(f.get('recovery_email') or '').strip().lower()[:254];verified=int(bool(email) and f.get('email_verified')=='1')
    if not target or not username or newrole not in ('admin','agent','requester') or active not in ('0','1') or (pw and len(pw)<12):return self.send('Invalid user fields',400)
    if target['id']==u['id'] and (active=='0' or newrole!='admin'):return self.send('Cannot disable or demote your current admin session',400)
    try:c.execute('UPDATE users SET username=?,role=?,active=?,password=?,recovery_email=?,email_verified=? WHERE id=? AND tenant_id=?',(username,newrole,int(active),hashpw(pw) if pw else target['password'],email or None,verified,target['id'],t))
    except INTEGRITY_ERRORS:return self.send('Username already exists',409)
    if pw or active=='0':
     _ck=SimpleCookie();_ck.load(self.headers.get('Cookie',''));_sid=_ck.get('sid').value if _ck.get('sid') else None;revoke_user_sessions(target['id'],t,_sid if target['id']==u['id'] else None)
    registry_sync_member(t,username,target['id'],newrole,active)
    self.audit_change(c,u,'update','user',target['id'],{'username':target['username'],'role':target['role']},{'username':username,'role':newrole,'active':active,'password_changed':bool(pw)});return self.redirect('/users')
   if path=='/knowledge':
    if not self.can(c,u,'knowledge.edit'):return self.denied('Knowledge Base Editing')
    title=f.get('title','').strip()[:160];body=f.get('body','').strip()[:8000];status=f.get('status')
    if not title or not body or status not in ('Draft','Published'):return self.send('Invalid article',400)
    id=c.execute('INSERT INTO knowledge_articles(tenant_id,title,body,status,created_by,created_at) VALUES(?,?,?,?,?,?)',(t,title,body,status,u['id'],now())).lastrowid;self.audit_change(c,u,'create','knowledge',id,{}, {'title':title,'status':status});return self.redirect('/knowledge')
   if path=='/canned':
    if not self.can(c,u,'canned.edit'):return self.denied('Canned Response Editing')
    title=f.get('title','').strip()[:160];body=f.get('body','').strip()[:4000]
    if not title or not body:return self.send('Invalid response',400)
    id=c.execute('INSERT INTO canned_responses(tenant_id,title,body,created_by) VALUES(?,?,?,?)',(t,title,body,u['id'])).lastrowid;self.audit_change(c,u,'create','canned',id,{}, {'title':title});return self.redirect('/canned')
   if path=='/inventory-import':
    if not self.can(c,u,'inventory.import'):return self.denied('Inventory Import')
    filename=os.path.basename(f.get('inventory_file_filename','')).lower()
    payload=f.get('inventory_file',b'')
    if not isinstance(payload,bytes) or not payload:return self.send('Select a nonempty CSV or XLSX file',400)
    required={'tag','name','kind','location','condition','serial_number'}
    try:
     if filename.endswith('.csv'):
      raw=payload.decode('utf-8-sig')
      first=raw.splitlines()[0] if raw.splitlines() else ''
      delimiter='\t' if '\t' in first and ',' not in first else ','
      reader=csv.DictReader(io.StringIO(raw),delimiter=delimiter)
      headers=[str(x or '').strip().lstrip('\ufeff').lower() for x in (reader.fieldnames or [])]
      if not required.issubset(set(headers)):return self.send('Missing required CSV columns: '+', '.join(sorted(required-set(headers))),400)
      reader.fieldnames=headers
      entries=list(reader)
     elif filename.endswith('.xlsx'):
      try:from openpyxl import load_workbook
      except ImportError:return self.send('XLSX requires openpyxl. Install with: python -m pip install openpyxl',400)
      book=load_workbook(io.BytesIO(payload),read_only=True,data_only=True)
      sheet=book.active; rows=sheet.iter_rows(values_only=True)
      headers=[str(x or '').strip().lstrip('\ufeff').lower() for x in (next(rows,None) or [])]
      if not required.issubset(set(headers)):return self.send('Missing required Excel columns: '+', '.join(sorted(required-set(headers))),400)
      entries=[dict(zip(headers,[str(v) if v is not None else '' for v in row])) for row in rows if any(v is not None for v in row)]
      book.close()
     else:return self.send('Only CSV and XLSX files are supported',400)
    except Exception as exc:
     return self.send('Could not read inventory file: '+esc(str(exc)[:160]),400)
    if len(entries)>100:return self.send('Maximum 100 assets per import',400)
    errors=[];valid=[];seen=set()
    seen_serials=set()
    for n,r in enumerate(entries,2):
     tag=(r.get('tag') or '').strip()[:40];name=(r.get('name') or '').strip()[:160];kind=(r.get('kind') or '').strip();loc=(r.get('location') or '').strip();condition=(r.get('condition') or '').strip()
     problems=[]
     if not tag:problems.append('Asset tag is required')
     elif tag in seen:problems.append('Asset tag '+repr(tag)+' is duplicated within the import file')
     elif c.execute('SELECT 1 FROM assets WHERE tenant_id=? AND tag=?',(t,tag)).fetchone():problems.append('Asset tag '+repr(tag)+' already exists in this organization')
     if not name:problems.append('Asset name is required')
     if not kind:problems.append('Asset type is required')
     elif not c.execute('SELECT 1 FROM asset_types WHERE tenant_id=? AND name=?',(t,kind)).fetchone():problems.append('Asset type '+repr(kind)+' is not configured in Settings')
     if not loc:problems.append('Location is required')
     elif not c.execute('SELECT 1 FROM asset_locations WHERE tenant_id=? AND name=?',(t,loc)).fetchone():problems.append('Location '+repr(loc)+' is not configured in Settings')
     if condition not in ('New','Good','Fair','Poor'):problems.append('Condition '+repr(condition)+' is invalid; use New, Good, Fair or Poor')
     if len((r.get('tag') or '').strip())>40:problems.append('Asset tag exceeds 40 characters')
     if len((r.get('name') or '').strip())>160:problems.append('Asset name exceeds 160 characters')
     if len((r.get('serial_number') or '').strip())>100:problems.append('Serial number exceeds 100 characters')
     if problems:
       for problem in problems:errors.append('Row '+str(n)+': '+problem)
       continue
     serial=(r.get('serial_number') or '').strip()[:100]
     serial_key=serial.casefold()
     if serial and serial_key in seen_serials:
      errors.append('Row '+str(n)+': Serial number '+repr(serial)+' is duplicated within the import file');continue
     if serial and c.execute("SELECT 1 FROM assets WHERE tenant_id=? AND lower(trim(serial_number))=lower(?)",(t,serial)).fetchone():
      errors.append('Row '+str(n)+': Serial number '+repr(serial)+' already exists in this organization');continue
     if serial:seen_serials.add(serial_key)
     seen.add(tag);valid.append((tag,name,kind,loc,condition,serial))
    if errors:return self.page('Import validation errors','<div class="card">'+''.join('<p>'+esc(x)+'</p>' for x in errors)+'</div>',u)
    _lm=plan_limit_message(c,t,'assets',len(valid))
    if _lm:return self.page('Import blocked','<div class="card"><p class="err">'+esc(_lm)+'</p></div>',u)
    setting=c.execute('SELECT approval_required FROM organization_settings WHERE tenant_id=?',(t,)).fetchone();pending=bool(setting and setting['approval_required'])
    for tag,name,kind,loc,condition,serial in valid:
     aid=c.execute('INSERT INTO assets(tenant_id,tag,name,kind,location,condition,serial_number,status,created_by) VALUES(?,?,?,?,?,?,?,?,?)',(t,tag,name,kind,loc,condition,serial,'Pending Approval' if pending else 'Available',u['id'])).lastrowid
     if pending:c.execute('INSERT INTO asset_approvals(tenant_id,asset_id,requested_by,created_at) VALUES(?,?,?,?)',(t,aid,u['id'],now()))
     self.audit_change(c,u,'import','asset',aid,{}, {'tag':tag})
    id=c.execute('INSERT INTO import_batches(tenant_id,actor_id,created_at,imported,errors) VALUES(?,?,?,?,?)',(t,u['id'],now(),len(valid),'')).lastrowid
    return self.page('Import completed',f'<div class="card"><p>{len(valid)} assets imported. Batch #{id}.</p><a href="/assets">View assets</a></div>',u)
   if path=='/directory/department':
    if not self.can(c,u,'directory.manage'):return self.denied('Department Management')
    name=f.get('name','').strip()[:100]
    if not name:return self.send('Name required',400)
    try:id=c.execute('INSERT INTO departments(tenant_id,name) VALUES(?,?)',(t,name)).lastrowid
    except INTEGRITY_ERRORS:return self.send('Department already exists',409)
    self.audit_change(c,u,'create','department',id,{}, {'name':name});return self.redirect('/directory')
   if path=='/directory/employee':
    if not self.can(c,u,'directory.manage'):return self.denied('Employee Management')
    name=f.get('name','').strip()[:160];dep=f.get('department_id')
    if not name or not c.execute('SELECT 1 FROM departments WHERE tenant_id=? AND id=?',(t,dep)).fetchone():return self.send('Invalid employee or department',400)
    id=c.execute('INSERT INTO employees(tenant_id,name,department_id) VALUES(?,?,?)',(t,name,dep)).lastrowid;self.audit_change(c,u,'create','employee',id,{}, {'name':name,'department_id':dep});return self.redirect('/directory')
   if path=='/change-requests/bulk':
    if role!='admin':return self.denied('Bulk Asset Change Approval')
    # Parse repeated selected checkboxes from the form decoder.
    selected=f.get('selected',[])
    if isinstance(selected,str):selected=[selected]
    ids=list(dict.fromkeys(int(v) for v in selected if str(v).isdigit()))[:100]
    decision=f.get('decision');reason=(f.get('reason') or '').strip()[:500]
    if not ids or decision not in ('Approved','Rejected') or (decision=='Rejected' and not reason):return self.send('Select requests and provide a rejection reason if rejecting',400)
    c.execute('BEGIN IMMEDIATE')
    for rid in ids:
     r=c.execute("SELECT * FROM asset_change_requests WHERE id=? AND tenant_id=? AND state='Pending'",(rid,t)).fetchone()
     if not r or r['requested_by']==u['id']:continue
     if decision=='Approved':
      a=c.execute('SELECT * FROM assets WHERE id=? AND tenant_id=?',(r['asset_id'],t)).fetchone()
      old=json.loads(r['old_json']);data=json.loads(r['proposed_json'])
      keys=['name','kind','location','condition','status','issued_to','issue_date','return_date']
      if not a or any(a[k]!=old.get(k) for k in keys):continue
      c.execute('UPDATE assets SET '+','.join(k+'=?' for k in keys)+' WHERE id=? AND tenant_id=?',tuple(data.get(k) for k in keys)+(r['asset_id'],t))
     c.execute('UPDATE asset_change_requests SET state=?,reason=?,decided_by=?,decided_at=? WHERE id=? AND tenant_id=?',(decision,reason,u['id'],now(),rid,t))
     self.audit_change(c,u,'bulk_'+decision.lower(),'asset_change',rid,json.loads(r['old_json']),json.loads(r['proposed_json']))
    return self.redirect('/change-requests')
   if path in ('/knowledge/update','/canned/update'):
    permission='knowledge.edit' if path.startswith('/knowledge') else 'canned.edit'
    if not self.can(c,u,permission):return self.denied('Content Editing')
    table='knowledge_articles' if path.startswith('/knowledge') else 'canned_responses'
    item=c.execute('SELECT * FROM '+table+' WHERE tenant_id=? AND id=?',(t,f.get('id'))).fetchone()
    title=(f.get('title') or '').strip()[:160];text=(f.get('body') or '').strip()[:8000 if table=='knowledge_articles' else 4000]
    if not item or not title or not text:return self.send('Invalid record or content',400)
    before={'title':item['title'],'body':item['body']}
    if table=='knowledge_articles':
     status=f.get('status')
     if status not in ('Draft','Published'):return self.send('Invalid status',400)
     c.execute('UPDATE knowledge_articles SET title=?,body=?,status=? WHERE id=? AND tenant_id=?',(title,text,status,item['id'],t))
    else:c.execute('UPDATE canned_responses SET title=?,body=? WHERE id=? AND tenant_id=?',(title,text,item['id'],t))
    self.audit_change(c,u,'edit',table,item['id'],before,{'title':title,'body':text})
    return self.redirect('/knowledge' if table=='knowledge_articles' else '/canned')
   if path=='/change-requests/decide':
    if role!='admin':return self.denied('Asset Change Approval')
    r=c.execute("SELECT * FROM asset_change_requests WHERE id=? AND tenant_id=? AND state='Pending'",(f.get('id'),t)).fetchone();decision=f.get('decision');reason=f.get('reason','').strip()[:500]
    if not r or r['requested_by']==u['id'] or decision not in ('Approved','Rejected'):return self.denied('Asset Change Approval')
    if decision=='Rejected' and not reason:return self.send('Rejection reason required',400)
    if decision=='Approved':
     data=json.loads(r['proposed_json']);keys=['name','kind','location','condition','status','issued_to','issue_date','return_date']
     c.execute('UPDATE assets SET '+','.join(k+'=?' for k in keys)+' WHERE id=? AND tenant_id=?',tuple(data.get(k) for k in keys)+(r['asset_id'],t))
    c.execute('UPDATE asset_change_requests SET state=?,reason=?,decided_by=?,decided_at=? WHERE id=?',(decision,reason,u['id'],now(),r['id']))
    self.audit_change(c,u,decision,'asset_change',r['id'],json.loads(r['old_json']),json.loads(r['proposed_json']));return self.redirect('/change-requests')
   if path=='/handover/save':
    if role=='requester':return self.denied('Asset Handover Forms')
    aid=f.get('asset_id');a=c.execute('SELECT * FROM assets WHERE id=? AND tenant_id=?',(aid,t)).fetchone()
    if not a:return self.send('Not found',404)
    extra={f.get('extra_label','').strip()[:100]:f.get('extra_value','').strip()[:500]} if f.get('extra_label','').strip() else {}
    id=c.execute('INSERT INTO handover_forms(tenant_id,asset_id,created_by,recipient,extra_fields,created_at) VALUES(?,?,?,?,?,?)',(t,a['id'],u['id'],a['issued_to'] or '',json.dumps(extra),now())).lastrowid
    self.audit_change(c,u,'generate','handover',id,{}, {'asset_id':a['id'],'extra_fields':extra});return self.redirect('/assets/handover/'+str(a['id']))
   if path in ('/settings/type','/settings/location'):
    if role!='admin':return self.denied('Settings')
    name=f.get('name','').strip()[:100]
    if not name:return self.send('Name required',400)
    table='asset_types' if path.endswith('/type') else 'asset_locations'
    try:
     id=c.execute('INSERT INTO '+table+'(tenant_id,name) VALUES(?,?)',(t,name)).lastrowid
    except INTEGRITY_ERRORS:return self.send('Already exists',409)
    self.audit_change(c,u,'create',table,id,{}, {'name':name});return self.redirect('/settings')
   if path=='/assets/update':
    if not self.can(c,u,'asset.propose'):return self.denied('Asset Management')
    a=c.execute('SELECT * FROM assets WHERE id=? AND tenant_id=?',(f.get('id'),t)).fetchone()
    if not a:return self.send('Not found',404)
    if a['status'] in ('Pending Approval','Rejected') or c.execute("SELECT 1 FROM asset_approvals WHERE asset_id=? AND tenant_id=? AND state='Pending'",(a['id'],t)).fetchone():return self.send('Asset requires approval before lifecycle changes',409)
    status=f.get('status');condition=f.get('condition');kind=f.get('kind');loc=f.get('location');recipient=f.get('issued_to','').strip()[:160];issue=f.get('issue_date','');returned=f.get('return_date','')
    if status not in ('Available','Active','Issued','Returned','Under Maintenance','Damaged','Retired','Disposed') or condition not in ('New','Good','Fair','Poor'):return self.send('Invalid status or condition',400)
    if not c.execute('SELECT 1 FROM asset_types WHERE tenant_id=? AND name=?',(t,kind)).fetchone() or not c.execute('SELECT 1 FROM asset_locations WHERE tenant_id=? AND name=?',(t,loc)).fetchone():return self.send('Invalid type or location',400)
    if status=='Issued' and (not recipient or not issue):return self.send('Recipient and issue date required',400)
    if status=='Returned' and not returned:return self.send('Return date required',400)
    if status in ('Retired','Disposed') and role!='admin':return self.denied('Asset retirement and disposal')
    before={k:a[k] for k in ['name','kind','location','condition','status','issued_to','issue_date','return_date']}
    after={'name':f.get('name','').strip()[:160],'kind':kind,'location':loc,'condition':condition,'status':status,'issued_to':recipient or None,'issue_date':issue or None,'return_date':returned or None}
    if not after['name']:return self.send('Name required',400)
    if role=='agent':
     pending=c.execute("SELECT 1 FROM asset_change_requests WHERE tenant_id=? AND asset_id=? AND state='Pending'",(t,a['id'])).fetchone()
     if pending:return self.send('An asset change request is already pending approval',409)
     rid=c.execute('INSERT INTO asset_change_requests(tenant_id,asset_id,requested_by,proposed_json,old_json,created_at) VALUES(?,?,?,?,?,?)',(t,a['id'],u['id'],json.dumps(after),json.dumps(before),now())).lastrowid
     self.audit_change(c,u,'request_change','asset',a['id'],before,after)
     return self.redirect('/change-requests')
    c.execute('UPDATE assets SET name=?,kind=?,location=?,condition=?,status=?,issued_to=?,issue_date=?,return_date=? WHERE id=? AND tenant_id=?',(*after.values(),a['id'],t))
    c.execute('INSERT INTO asset_movements(tenant_id,asset_id,actor_id,old_status,new_status,issued_to,issue_date,return_date,condition,notes,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)',(t,a['id'],u['id'],a['status'],status,recipient,issue,returned,condition,f.get('notes','')[:1000],now()))
    self.audit_change(c,u,'update','asset',a['id'],before,after);return self.redirect('/assets/'+str(a['id']))
   if path=='/settings' and role=='admin':
    name=f.get('display_name','').strip()[:160]
    if not name:return self.send('Name required',400)
    c.execute('UPDATE organization_settings SET display_name=?,industry=?,approval_required=? WHERE tenant_id=?',(name,f.get('industry','General')[:80],1 if f.get('approval_required')=='1' else 0,t));self.audit_change(c,u,'update','settings',t,{}, {'display_name':name,'industry':f.get('industry','General'),'approval_required':f.get('approval_required')});return self.redirect('/settings')
   if path=='/users' and role=='admin':
    username=f.get('username','').strip()[:50];pw=f.get('password','');newrole=f.get('role')
    if not username or len(pw)<12 or newrole not in ('admin','agent','requester'):return self.send('Invalid user fields',400)
    _lm=plan_limit_message(c,t,'users')
    if _lm:return self.send(_lm,403)
    try:id=c.execute('INSERT INTO users(tenant_id,username,role,password) VALUES(?,?,?,?)',(t,username,newrole,hashpw(pw))).lastrowid
    except INTEGRITY_ERRORS:return self.send('Username already exists',409)
    registry_sync_member(t,username,id,newrole,1)
    self.audit_change(c,u,'create','user',id,{}, {'username':username,'role':newrole});return self.redirect('/users')
   if path=='/catalogue' and role=='admin':
    name=f.get('service_name','').strip()[:160]
    if not name:return self.send('Name required',400)
    id=c.execute('INSERT INTO service_catalogue(tenant_id,service_name,description) VALUES(?,?,?)',(t,name,f.get('description','')[:1000])).lastrowid;self.audit_change(c,u,'create','service',id,{}, {'name':name});return self.redirect('/catalogue')
   if path=='/asset-approvals/decide' and role=='admin':
    r=c.execute("SELECT * FROM asset_approvals WHERE id=? AND tenant_id=? AND state='Pending'",(f.get('id'),t)).fetchone();decision=f.get('decision');reason=f.get('reason','').strip()[:500]
    if not r or r['requested_by']==u['id'] or decision not in ('Approved','Rejected'):return self.denied('asset approval')
    if decision=='Rejected' and not reason:return self.send('Rejection reason required',400)
    c.execute('UPDATE asset_approvals SET state=?,reason=?,decided_by=?,decided_at=? WHERE id=? AND tenant_id=?',(decision,reason,u['id'],now(),r['id'],t))
    c.execute('UPDATE assets SET status=? WHERE id=? AND tenant_id=?',('Active' if decision=='Approved' else 'Rejected',r['asset_id'],t))
    c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,r['requested_by'],'Asset approval '+decision.lower()+': '+reason,now(),'/assets/'+str(r['asset_id'])))
    self.audit_change(c,u,decision,'asset',r['asset_id'],{'state':'Pending'},{'state':decision,'reason':reason});return self.redirect('/asset-approvals')
   if path=='/asset-approvals/resubmit' and role!='requester':
    r=c.execute("SELECT * FROM asset_approvals WHERE id=? AND tenant_id=? AND requested_by=? AND state='Rejected'",(f.get('id'),t,u['id'])).fetchone()
    if not r:return self.denied('this action')
    c.execute("UPDATE asset_approvals SET state='Pending',reason=NULL,decided_by=NULL,decided_at=NULL WHERE id=?",(r['id'],))
    c.execute("UPDATE assets SET status='Pending Approval' WHERE id=? AND tenant_id=?",(r['asset_id'],t))
    self.audit_change(c,u,'resubmit','asset',r['asset_id'],{'state':'Rejected'},{'state':'Pending'});return self.redirect('/asset-approvals')
   if path=='/tickets/new':
    title=f.get('title','').strip()[:160]
    if not title:return self.send('Title required',400)
    priority=f.get('priority','Medium');priority=priority if priority in ['Low','Medium','High','Critical'] else 'Medium';cat=f.get('category','General');cat=cat if cat in ['General','Hardware','Software','Network','ERP','POS','Access','Security','Offboarding'] else 'General'
    asset=f.get('asset_id') or None
    if asset and not c.execute("SELECT 1 FROM assets WHERE id=? AND tenant_id=? AND status='Active'",(asset,t)).fetchone():return self.send('Asset not approved or invalid',400)
    due=(datetime.now(timezone.utc)+timedelta(hours={'Low':72,'Medium':24,'High':8,'Critical':2}[priority])).isoformat(timespec='seconds')
    id=c.execute('INSERT INTO tickets(tenant_id,title,description,category,priority,requester_id,asset_id,created_at,updated_at,due_at) VALUES(?,?,?,?,?,?,?,?,?,?)',(t,title,f.get('description','')[:4000],cat,priority,u['id'],asset,now(),now(),due)).lastrowid;self.audit_change(c,u,'create','ticket',id,{}, {'title':title,'priority':priority,'category':cat});return self.redirect('/tickets/'+str(id))
   if path=='/tickets/update' and role!='requester':
    r=c.execute('SELECT * FROM tickets WHERE id=? AND tenant_id=?',(f.get('id'),t)).fetchone()
    if not r:return self.send('Not found',404)
    status=f.get('status');assignee=f.get('assignee_id') or None
    if status not in ['New','In Progress','Pending','Resolved','Closed']:return self.send('Invalid status',400)
    if assignee and not c.execute("SELECT 1 FROM users WHERE id=? AND tenant_id=? AND role IN ('admin','agent')",(assignee,t)).fetchone():return self.send('Invalid assignee',400)
    c.execute('UPDATE tickets SET status=?,assignee_id=?,updated_at=? WHERE id=? AND tenant_id=?',(status,assignee,now(),r['id'],t));self.audit_change(c,u,'update','ticket',r['id'],{'status':r['status'],'assignee_id':r['assignee_id']},{'status':status,'assignee_id':assignee});return self.redirect('/tickets/'+str(r['id']))
   if path=='/comments':
    r=c.execute('SELECT * FROM tickets WHERE id=? AND tenant_id=?',(f.get('ticket_id'),t)).fetchone()
    if not r or (role=='requester' and r['requester_id']!=u['id']):return self.send('Not found',404)
    body=f.get('body','').strip()[:4000]
    if not body:return self.send('Comment required',400)
    c.execute('INSERT INTO comments(ticket_id,author_id,body,internal,created_at) VALUES(?,?,?,?,?)',(r['id'],u['id'],body,int(role!='requester' and f.get('internal')=='1'),now()));self.audit_change(c,u,'comment','ticket',r['id'],{}, {'comment_added':True});return self.redirect('/tickets/'+str(r['id']))
   if path=='/assets' and role!='requester':
    tag=f.get('tag','').strip()[:40];name=f.get('name','').strip()[:160]
    if not tag or not name:return self.send('Tag and name required',400)
    _lm=plan_limit_message(c,t,'assets')
    if _lm:return self.send(_lm,403)
    try:
     setting=c.execute('SELECT approval_required FROM organization_settings WHERE tenant_id=?',(t,)).fetchone()
     pending=bool(setting and setting['approval_required'])
     kind=f.get('kind','');location=f.get('location','');condition=f.get('condition','Good')
     if not c.execute('SELECT 1 FROM asset_types WHERE tenant_id=? AND name=?',(t,kind)).fetchone() or not c.execute('SELECT 1 FROM asset_locations WHERE tenant_id=? AND name=?',(t,location)).fetchone():return self.send('Invalid type or location',400)
     serial=(f.get('serial_number') or '').strip()[:100]
     if serial and c.execute("SELECT 1 FROM assets WHERE tenant_id=? AND lower(trim(serial_number))=lower(?)",(t,serial)).fetchone():return self.send('Serial number already registered in this organization: '+esc(serial),409)
     id=c.execute('INSERT INTO assets(tenant_id,tag,name,kind,location,status,created_by,condition,serial_number) VALUES(?,?,?,?,?,?,?,?,?)',(t,tag,name,kind,location,'Pending Approval' if pending else 'Available',u['id'],condition,serial)).lastrowid
     if pending:
      c.execute('INSERT INTO asset_approvals(tenant_id,asset_id,requested_by,created_at) VALUES(?,?,?,?)',(t,id,u['id'],now()))
      for admin in c.execute("SELECT id FROM users WHERE tenant_id=? AND role='admin' AND id<>?",(t,u['id'])).fetchall():c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,admin['id'],'Asset '+tag+' requires approval',now(),'/asset-approvals'))
    except INTEGRITY_ERRORS:return self.send('Asset tag already exists',409)
    self.audit_change(c,u,'create','asset',id,{}, {'tag':tag,'name':name,'kind':kind,'location':location,'condition':condition,'status':'Pending Approval' if pending else 'Available'});return self.redirect('/assets')
   if path=='/approvals/request' and role!='requester':
    r=c.execute('SELECT id FROM tickets WHERE id=? AND tenant_id=?',(f.get('ticket_id'),t)).fetchone()
    if not r:return self.send('Not found',404)
    id=c.execute('INSERT INTO approvals(tenant_id,ticket_id) VALUES(?,?)',(t,r['id'])).lastrowid;self.audit_change(c,u,'request','approval',id,{}, {'ticket_id':r['id']});return self.redirect('/approvals')
   if path=='/approvals/decide' and role=='admin':
    r=c.execute('SELECT * FROM approvals WHERE id=? AND tenant_id=? AND state=?',(f.get('id'),t,'Pending')).fetchone();state=f.get('state')
    if not r or state not in ['Approved','Rejected']:return self.send('Invalid approval',400)
    c.execute('UPDATE approvals SET state=?,decided_by=?,decided_at=? WHERE id=?',(state,u['id'],now(),r['id']));self.audit_change(c,u,state,'approval',r['id'],{'state':'Pending'},{'state':state});return self.redirect('/approvals')
  self.send('Forbidden',403)
if __name__=='__main__':
 init_registry();init();_migrate_tenants();print('Genz ITSM v0.8 at http://127.0.0.1:8080');ThreadingHTTPServer((os.environ.get('GENZ_BIND_HOST','127.0.0.1'),int(os.environ.get('GENZ_PORT','8080'))),H).serve_forever()
