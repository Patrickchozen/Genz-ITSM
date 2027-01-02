import csv, io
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
 code=str(code or '').strip().lower()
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
PG_DDL="CREATE TABLE IF NOT EXISTS tenants(id INTEGER PRIMARY KEY,name TEXT UNIQUE);\nCREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL REFERENCES tenants(id),username TEXT NOT NULL,role TEXT NOT NULL,password TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, recovery_email TEXT, email_verified INTEGER NOT NULL DEFAULT 0,totp_secret TEXT,totp_enabled INTEGER NOT NULL DEFAULT 0,recovery_codes TEXT,UNIQUE(tenant_id,username));\nCREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL REFERENCES tenants(id),title TEXT NOT NULL,description TEXT,category TEXT NOT NULL DEFAULT 'General',priority TEXT NOT NULL DEFAULT 'Medium',status TEXT NOT NULL DEFAULT 'New',requester_id INTEGER NOT NULL REFERENCES users(id),assignee_id INTEGER REFERENCES users(id),asset_id INTEGER,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,due_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS comments(id INTEGER PRIMARY KEY,ticket_id INTEGER NOT NULL REFERENCES tickets(id),author_id INTEGER NOT NULL REFERENCES users(id),body TEXT NOT NULL,internal INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS assets(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL REFERENCES tenants(id),tag TEXT NOT NULL,name TEXT NOT NULL,kind TEXT NOT NULL,location TEXT,status TEXT NOT NULL DEFAULT 'Active', created_by INTEGER REFERENCES users(id), condition TEXT, issued_to TEXT, issue_date TEXT, return_date TEXT, serial_number TEXT,UNIQUE(tenant_id,tag));\nCREATE TABLE IF NOT EXISTS approvals(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL REFERENCES tenants(id),ticket_id INTEGER NOT NULL REFERENCES tickets(id),state TEXT NOT NULL DEFAULT 'Pending',decided_by INTEGER REFERENCES users(id),decided_at TEXT);\nCREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,actor_id INTEGER NOT NULL,action TEXT NOT NULL,object_type TEXT NOT NULL,object_id INTEGER NOT NULL,at TEXT NOT NULL);\nCREATE INDEX IF NOT EXISTS idx_ticket_tenant_status ON tickets(tenant_id,status);\nCREATE INDEX IF NOT EXISTS idx_asset_tenant ON assets(tenant_id);\nCREATE TABLE IF NOT EXISTS organization_settings(tenant_id INTEGER PRIMARY KEY REFERENCES tenants(id),display_name TEXT NOT NULL,industry TEXT NOT NULL DEFAULT 'General',approval_required INTEGER NOT NULL DEFAULT 1,language TEXT NOT NULL DEFAULT 'en',timezone TEXT NOT NULL DEFAULT 'UTC',currency TEXT NOT NULL DEFAULT 'USD',date_format TEXT NOT NULL DEFAULT 'YYYY-MM-DD',audit_retention_days INTEGER NOT NULL DEFAULT 365,session_hours INTEGER NOT NULL DEFAULT 8,password_min_length INTEGER NOT NULL DEFAULT 12);\nCREATE TABLE IF NOT EXISTS tenant_subscriptions(tenant_id INTEGER PRIMARY KEY REFERENCES tenants(id),plan TEXT NOT NULL DEFAULT 'Trial',status TEXT NOT NULL DEFAULT 'active',contact_email TEXT,created_at TEXT NOT NULL,renewal_date TEXT);\nCREATE TABLE IF NOT EXISTS platform_audit(id INTEGER PRIMARY KEY,tenant_id INTEGER,action TEXT NOT NULL,detail TEXT,at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS tenant_invitations(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,token_hash TEXT NOT NULL UNIQUE,expires_at INTEGER NOT NULL,used_at INTEGER,created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS tenant_provisioning(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL UNIQUE,template TEXT NOT NULL,provisioned_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS asset_approvals(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,asset_id INTEGER NOT NULL REFERENCES assets(id),requested_by INTEGER NOT NULL REFERENCES users(id),state TEXT NOT NULL DEFAULT 'Pending',reason TEXT,decided_by INTEGER REFERENCES users(id),decided_at TEXT,created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS service_catalogue(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,service_name TEXT NOT NULL,description TEXT,active INTEGER NOT NULL DEFAULT 1);\nCREATE TABLE IF NOT EXISTS notifications(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL REFERENCES users(id),message TEXT NOT NULL,created_at TEXT NOT NULL,read_at TEXT, target_url TEXT);\nCREATE TABLE IF NOT EXISTS asset_types(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,name TEXT NOT NULL,UNIQUE(tenant_id,name));\nCREATE TABLE IF NOT EXISTS asset_locations(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,name TEXT NOT NULL,UNIQUE(tenant_id,name));\nCREATE TABLE IF NOT EXISTS asset_movements(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,asset_id INTEGER NOT NULL,actor_id INTEGER NOT NULL,old_status TEXT,new_status TEXT,issued_to TEXT,issue_date TEXT,return_date TEXT,condition TEXT,notes TEXT,created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS audit_details(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,actor_id INTEGER NOT NULL,action TEXT NOT NULL,object_type TEXT NOT NULL,object_id INTEGER NOT NULL,before_json TEXT,after_json TEXT,at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS departments(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,name TEXT NOT NULL,UNIQUE(tenant_id,name));\nCREATE TABLE IF NOT EXISTS employees(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,name TEXT NOT NULL,department_id INTEGER REFERENCES departments(id),active INTEGER NOT NULL DEFAULT 1);\nCREATE TABLE IF NOT EXISTS asset_change_requests(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,asset_id INTEGER NOT NULL,requested_by INTEGER NOT NULL,proposed_json TEXT NOT NULL,old_json TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'Pending',reason TEXT,decided_by INTEGER,decided_at TEXT,created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS handover_forms(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,asset_id INTEGER NOT NULL,created_by INTEGER NOT NULL,recipient TEXT NOT NULL,extra_fields TEXT NOT NULL,created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS user_permissions(tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,permission TEXT NOT NULL,allowed INTEGER NOT NULL,PRIMARY KEY(tenant_id,user_id,permission));\nCREATE TABLE IF NOT EXISTS knowledge_articles(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,visibility TEXT NOT NULL DEFAULT 'Internal',status TEXT NOT NULL DEFAULT 'Draft',created_by INTEGER NOT NULL,created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS canned_responses(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,created_by INTEGER NOT NULL);\nCREATE TABLE IF NOT EXISTS import_batches(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,actor_id INTEGER NOT NULL,created_at TEXT NOT NULL,imported INTEGER NOT NULL,errors TEXT);\nCREATE TABLE IF NOT EXISTS outbound_notifications(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,recipient_user_id INTEGER NOT NULL,channel TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'Pending',created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS serial_correction_requests(id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, requested_by INTEGER NOT NULL, old_serial TEXT, proposed_serial TEXT, reason TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'Pending', decided_by INTEGER, decided_at TEXT, created_at TEXT NOT NULL);\nCREATE TABLE IF NOT EXISTS password_reset_requests(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,state TEXT NOT NULL DEFAULT 'Pending',requested_at TEXT NOT NULL,handled_by INTEGER,handled_at TEXT);\nCREATE TABLE IF NOT EXISTS email_reset_tokens(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,token_hash TEXT NOT NULL UNIQUE,expires_at INTEGER NOT NULL,used_at INTEGER,created_at INTEGER NOT NULL);"
ANNOUNCE_DDL='''CREATE TABLE IF NOT EXISTS announcements(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL REFERENCES tenants(id),title TEXT NOT NULL,body TEXT NOT NULL,created_by INTEGER NOT NULL REFERENCES users(id),created_at TEXT NOT NULL);CREATE TABLE IF NOT EXISTS announcement_reads(announcement_id INTEGER NOT NULL REFERENCES announcements(id),user_id INTEGER NOT NULL REFERENCES users(id),read_at TEXT NOT NULL,PRIMARY KEY(announcement_id,user_id));'''
API_DDL='''CREATE TABLE IF NOT EXISTS api_tokens(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,name TEXT NOT NULL,token_hash TEXT NOT NULL UNIQUE,scopes TEXT NOT NULL DEFAULT 'read',created_at TEXT NOT NULL,last_used_at TEXT,revoked_at TEXT);CREATE TABLE IF NOT EXISTS webhooks(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,url TEXT NOT NULL,events TEXT NOT NULL DEFAULT '[]',secret TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL);CREATE TABLE IF NOT EXISTS webhook_deliveries(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,webhook_id INTEGER NOT NULL,event TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'Pending',response_code INTEGER,created_at TEXT NOT NULL,delivered_at TEXT);'''
def emit_event(c,tid,event,payload):
 try:
  hooks=c.execute('SELECT * FROM webhooks WHERE tenant_id=? AND active=1',(tid,)).fetchall()
 except Exception:return
 for h in hooks:
  try:evs=json.loads(h['events'] or '[]')
  except Exception:evs=[]
  if event in evs or '*' in evs:c.execute('INSERT INTO webhook_deliveries(tenant_id,webhook_id,event,payload,status,created_at) VALUES(?,?,?,?,?,?)',(tid,h['id'],event,json.dumps(payload),'Pending',now()))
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
def queue_email(c,tid,uid,subject,body):
 if not uid:return
 u=c.execute('SELECT recovery_email FROM users WHERE id=? AND tenant_id=? AND active=1',(uid,tid)).fetchone()
 if not u or not u['recovery_email']:return
 c.execute('INSERT INTO outbound_notifications(tenant_id,recipient_user_id,channel,payload,status,created_at) VALUES(?,?,?,?,?,?)',(tid,uid,'email',json.dumps({'to':u['recovery_email'],'subject':subject,'body':body}),'Pending',now()))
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
  c.executescript('''CREATE TABLE IF NOT EXISTS organization_settings(tenant_id INTEGER PRIMARY KEY REFERENCES tenants(id),display_name TEXT NOT NULL,industry TEXT NOT NULL DEFAULT 'General',approval_required INTEGER NOT NULL DEFAULT 1,language TEXT NOT NULL DEFAULT 'en',timezone TEXT NOT NULL DEFAULT 'UTC',currency TEXT NOT NULL DEFAULT 'USD',date_format TEXT NOT NULL DEFAULT 'YYYY-MM-DD',audit_retention_days INTEGER NOT NULL DEFAULT 365,session_hours INTEGER NOT NULL DEFAULT 8,password_min_length INTEGER NOT NULL DEFAULT 12);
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
  c.executescript(ANNOUNCE_DDL)
  c.executescript(API_DDL)
  _ocols={r[1] for r in c.execute('PRAGMA table_info(organization_settings)')}
  for _ocol,_odef in [('language',"TEXT NOT NULL DEFAULT 'en'"),('timezone',"TEXT NOT NULL DEFAULT 'UTC'"),('currency',"TEXT NOT NULL DEFAULT 'USD'"),('date_format',"TEXT NOT NULL DEFAULT 'YYYY-MM-DD'"),('audit_retention_days','INTEGER NOT NULL DEFAULT 365'),('session_hours','INTEGER NOT NULL DEFAULT 8'),('password_min_length','INTEGER NOT NULL DEFAULT 12')]:
   if _ocol not in _ocols:c.execute(f'ALTER TABLE organization_settings ADD COLUMN {_ocol} {_odef}')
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
def _mfa_startup_warning():
 if len(os.environ.get('GENZ_MFA_KEY',''))>=12:return
 try:
  for cand in tenant_candidates():
   set_tenant_context(path=cand)
   with conn() as c:
    if c.execute('SELECT 1 FROM users WHERE totp_enabled=1 LIMIT 1').fetchone():print('WARNING: GENZ_MFA_KEY is not set, but users have two-factor authentication enabled. Their authenticator codes will fail (recovery codes still work). Set GENZ_MFA_KEY to the enrollment key before starting the server.',flush=True);return
 except Exception:pass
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
   c.executescript(ANNOUNCE_DDL)
   c.executescript(API_DDL)
   c.execute('INSERT INTO tenants(id,name) VALUES(?,?) ON CONFLICT(id) DO NOTHING',(tid,code))
   for kind in ['Computer','Printer','Server','Network','POS','Television','CCTV','Projector','Other']:c.execute('INSERT OR IGNORE INTO asset_types(tenant_id,name) VALUES(?,?)',(tid,kind))
   for loc in ['Main office','Store','IT Department']:c.execute('INSERT OR IGNORE INTO asset_locations(tenant_id,name) VALUES(?,?)',(tid,loc))
  ROUTES[tid]=schema;return schema
 set_tenant_context(path=path);init(seed_demo=False)
 with conn() as c:c.execute('INSERT OR IGNORE INTO tenants(id,name) VALUES(?,?)',(tid,code))
 return Path(path)
def esc(s):return html.escape(str(s or ''),quote=True)
def options(items,selected=None):return ''.join(f'<option value="{esc(v)}" {"selected" if str(v)==str(selected) else ""}>{esc(label)}</option>' for v,label in items)
CSS='''<style>body{font-family:system-ui,Arial;background:#f2f5fa;color:#172a4d;margin:0}header{background:#172c4f;color:white;padding:16px 5%;display:flex;justify-content:space-between}main{max-width:1120px;margin:24px auto;padding:0 18px}.card{background:white;border:1px solid #dae2ee;border-radius:12px;padding:20px;margin:16px 0;box-shadow:0 2px 8px #1a31500d}a{color:#2c5d96}nav a{color:white;margin-left:18px}input,select,textarea{padding:10px;border:1px solid #aab9ce;border-radius:7px;max-width:100%;box-sizing:border-box}input,textarea{width:100%}label{display:block;margin:12px 0 5px;font-weight:600}button,.btn{background:#2c5d96;color:white;border:0;border-radius:7px;padding:10px 16px;cursor:pointer;text-decoration:none;display:inline-block}table{border-collapse:collapse;width:100%;background:white}th,td{padding:11px;text-align:left;border-bottom:1px solid #e2e8f0}th{background:#305a91}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}.metric{font-size:28px;font-weight:750}.widget-link{display:block;text-decoration:none;color:inherit}.widget-link:hover,.widget-link:focus-visible{outline:2px solid #2c5d96;box-shadow:0 5px 15px #1234}.hint{color:#2c5d96;font-size:13px}.muted{color:#52637b}.err{color:#a50020}.pill{background:#2c5596;padding:4px 9px;border-radius:12px}form.inline{display:inline}.small{font-size:13px}.dash-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(285px,1fr));gap:16px}.dash-panel{min-height:280px}.dash-panel h3{margin:0 0 12px}.donut{width:180px;height:180px;border-radius:50%;margin:25px auto;display:grid;place-items:center}.donut-hole{background:white;width:110px;height:110px;border-radius:50%;display:flex;align-items:center;justify-content:center;flex-direction:column}.donut-hole b{font-size:28px}.donut-hole small{font-size:12px}.legends{display:flex;gap:12px;flex-wrap:wrap}.legend{font-size:13px}.bar-row{display:block;text-decoration:none;color:inherit;margin:22px 0}.bar-row span:first-child{display:flex;justify-content:space-between}.bar-track{display:block;background:#e4e8ef;height:12px;border-radius:8px;overflow:hidden;margin-top:6px}.bar-track span{display:block;height:100%;border-radius:8px}.score{font-size:38px;color:#2c5d96;font-weight:750;margin:40px 0 10px}.dash-actions{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:18px}@media print{header,nav,form,button,.dash-actions{display:none!important}main{margin:0;max-width:none}.card{box-shadow:none;border:0}}.dash-actions a{padding:8px 12px;background:#305a91;border-radius:7px;text-decoration:none}/* Genz Universal ITSM | Modern enterprise design system */
:root{--navy:#0f1d34;--blue:#2c5c96;--cyan:#2c8796;--ink:#172a4d;--muted:#63758b;--border:#2e5b93;--shadow:0 14px 35px #14376217}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{background:radial-gradient(circle at 92% 0%,#2c5c96,transparent 32%),linear-gradient(145deg,#2c5296,#2c5f96 55%,#2c4796);color:var(--ink);min-height:100vh;font-family:system-ui,'Segoe UI',Arial,sans-serif;line-height:1.5}
header{background:linear-gradient(110deg,#0f1d34,#1a355b 75%,#224974);box-shadow:0 10px 30px #031b3d33;padding:12px clamp(15px,3vw,46px);position:sticky;top:0;z-index:50;display:flex;align-items:center;gap:15px;flex-wrap:wrap}
header .genz-brand img{max-height:60px;object-fit:contain;filter:drop-shadow(0 5px 12px #0005)}nav{display:flex;align-items:center;gap:5px;flex-wrap:wrap;flex:1;min-width:0}nav>a,nav>details>summary{color:#2c5e96!important;font-weight:600;font-size:13px;text-decoration:none;display:inline-flex;align-items:center;padding:9px 12px;border-radius:9px;transition:background .18s,transform .18s;margin:0!important;white-space:nowrap}nav>a:hover,nav>a:focus-visible,nav>details>summary:hover,nav>details[open]>summary{background:#ffffff22;transform:translateY(-1px)}nav details{margin:0!important}nav details summary{list-style:none;cursor:pointer}nav details summary:after{content:'⌄';margin-left:7px;color:#2c8296}nav details .asset-submenu{background:#fff!important;color:#172c4f;box-shadow:0 18px 45px #061e4460;border:1px solid #2c5e96;border-radius:14px;min-width:215px;padding:10px!important;top:calc(100% + 6px)!important;max-height:65vh;overflow:auto}nav details .asset-submenu a{color:#1e3c69!important;display:block;border-radius:8px;padding:8px 10px;margin:2px!important;font-weight:600}nav details .asset-submenu a:hover{background:#2c5d96}
main{max-width:1320px;margin:28px auto 60px;padding:0 clamp(16px,3vw,32px)}main>h1{font-size:clamp(25px,3vw,36px);font-weight:800;letter-spacing:-.035em;margin:8px 0 23px;color:#162b4a}main>h1:after{content:'';display:block;width:58px;height:4px;border-radius:5px;background:linear-gradient(90deg,#2c5b96,#2c8796);margin-top:10px}
.card{border:1px solid #2f5993;background:linear-gradient(165deg,#fff,#2c5896);border-radius:18px;box-shadow:var(--shadow);padding:clamp(16px,2vw,25px);margin:17px 0;transition:box-shadow .2s,transform .2s}.card:hover{box-shadow:0 19px 40px #0d32611a}.card h2,.card h3{letter-spacing:-.02em;color:#1a355a;margin-top:0}.grid,.dash-grid{gap:18px}.widget-link{border-top:4px solid #2c5f96!important;position:relative;overflow:hidden}.widget-link:hover,.widget-link:focus-visible{transform:translateY(-4px);box-shadow:0 22px 42px #134b8a29;outline:2px solid #2c6396}.metric{font-size:clamp(30px,4vw,43px);letter-spacing:-.045em;color:#2b5993}.muted{color:var(--muted)}.hint{font-weight:700}
button,.btn{background:linear-gradient(100deg,#2c5996,#2c7a96);border:1px solid #2c7096;color:white;border-radius:10px;padding:11px 17px;font-weight:700;box-shadow:0 5px 12px #1260c929;transition:transform .16s,box-shadow .16s,filter .16s}button:hover,.btn:hover{transform:translateY(-2px);box-shadow:0 9px 19px #1260c93b;filter:brightness(1.05)}button:focus-visible,.btn:focus-visible,a:focus-visible{outline:3px solid #2c7396;outline-offset:2px}button:disabled{opacity:.5;cursor:not-allowed;transform:none}
input,select,textarea{border:1px solid #c8d6e8;background:#2c4796;color:#183251;border-radius:10px;min-height:42px;font-size:14px;transition:border-color .16s,box-shadow .16s}input:focus,select:focus,textarea:focus{outline:none;border-color:#2c6296;box-shadow:0 0 0 4px #2588e51e;background:#fff}label{color:#234263;font-weight:700;font-size:13px;margin:13px 0 6px}input[type=checkbox],input[type=radio]{min-height:auto;accent-color:#2c5c96}form{max-width:100%}textarea{min-height:95px;resize:vertical}
.card:has(table){overflow-x:auto}table{min-width:580px;border-collapse:separate;border-spacing:0;border:1px solid #2f5793;border-radius:12px;overflow:hidden}th{background:#2c5e96;color:#24446b;font-size:12px;text-transform:uppercase;letter-spacing:.04em}td,th{padding:13px 14px;border-bottom:1px solid #305c91}tr:nth-child(even) td{background:#2c4796}tr:hover td{background:#2c6a96}td a{font-weight:700;text-decoration:none}td a:hover{text-decoration:underline}.pill{border:1px solid #2c5c96;color:#2b5d92;background:#2c5d96;font-weight:700}.err{color:#b4233d;background:#fff1f3;padding:9px 12px;border-radius:8px}.dash-actions{gap:9px}.dash-actions a{background:#fff;border:1px solid #2e5b93;color:#2a5790;font-weight:700;box-shadow:0 3px 9px #1234550c}.dash-panel{min-height:250px}.bar-track{height:13px}.score{font-size:42px;letter-spacing:-.04em}
main details{border:1px solid #2c5f96;border-radius:10px;padding:11px 14px;margin:9px 0;background:#2c6a96}main details summary{font-weight:700;cursor:pointer}main a:hover{color:#2c7a96}
@media(max-width:800px){header{position:relative}nav{width:100%;overflow-x:auto;flex-wrap:nowrap;padding-bottom:6px}nav details .asset-submenu{position:fixed!important;top:auto!important;left:12px!important;right:12px!important;max-height:50vh}main{margin-top:18px}.card{padding:17px}.dash-panel{min-height:unset}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{transition:none!important;animation:none!important;scroll-behavior:auto!important}}
@media print{header{display:none!important}body{background:#fff}.card{box-shadow:none!important;break-inside:avoid}main{margin:0;max-width:none}table{min-width:0}}


/* GENZ_THEMES: default light modern; [data-theme=green] soft green; [data-theme=dark] soft dark */
:root{--navy:#0f172a;--blue:#2563eb;--cyan:#0d9488;--ink:#1e293b;--muted:#64748b;--border:#e2e8f0}
body{background:#f8fafc!important;color:#1e293b}
header{background:#ffffff!important;color:#0f172a;border-bottom:1px solid #e2e8f0;box-shadow:0 1px 3px rgba(15,23,42,.06)}
header nav>a,header nav>details>summary{color:#334155!important}
header nav>a:hover,header nav>details>summary:hover{background:#f1f5f9}
header .genz-brand img{filter:none}
main>h1{color:#0f172a}
.card{background:#ffffff;border-color:#e2e8f0;box-shadow:0 1px 3px rgba(15,23,42,.06)}
.card h2,.card h3{color:#0f172a}
button,.btn{background:#2563eb;border-color:#1d4ed8;box-shadow:none}
main a{color:#2563eb}
th{background:#f1f5f9;color:#334155}
.pill{background:#eff6ff;color:#1d4ed8;border-color:#bfdbfe}
[data-theme="green"]{--blue:#059669;--cyan:#0d9488;--border:#d7e8dd}
[data-theme="green"] body{background:#e9f6ef!important}
[data-theme="green"] header{background:linear-gradient(110deg,#064e3b,#059669)!important;border-bottom:2px solid #064e3b}
[data-theme="green"] header nav>a,[data-theme="green"] header nav>details>summary{color:#ffffff!important}
[data-theme="green"] button,.btn{background:#059669!important;border-color:#047857}
[data-theme="green"] main a{color:#047857}
[data-theme="green"] th{background:#ecf7f1}
[data-theme="green"] .pill{background:#e7f6ee;color:#065f46;border-color:#a7d8c2}
[data-theme="dark"]{--ink:#e2e8f0;--muted:#94a3b8;--border:#334155;--blue:#60a5fa;--cyan:#2dd4bf;--navy:#f1f5f9}
[data-theme="dark"] body{background:#0f172a!important;color:#e2e8f0}
[data-theme="dark"] header{background:#0f172a!important;border-bottom:1px solid #1e293b}
[data-theme="dark"] header nav>a,[data-theme="dark"] header nav>details>summary{color:#cbd5e1!important}
[data-theme="dark"] .card{background:#1e293b!important;border-color:#334155}
[data-theme="dark"] .card h2,[data-theme="dark"] .card h3,[data-theme="dark"] main>h1{color:#f1f5f9}
[data-theme="dark"] table{background:#1e293b}
[data-theme="dark"] th{background:#0f172a;color:#cbd5e1}
[data-theme="dark"] td,[data-theme="dark"] th{border-color:#334155}
[data-theme="dark"] tr:nth-child(even) td{background:#16233a}
[data-theme="dark"] tr:hover td{background:#24344d}
[data-theme="dark"] input,select,textarea{background:#0f172a;color:#e2e8f0;border-color:#475569}
[data-theme="dark"] .muted{color:#94a3b8}
[data-theme="dark"] .pill{background:#064e3b;color:#a7f3d0;border-color:#065f46}
[data-theme="dark"] button,.btn{background:#2563eb;border-color:#1d4ed8}
[data-theme="dark"] main a{color:#93c5fd}
[data-theme="dark"] .err{color:#fecaca;background:#450a0a}
header select#genz-theme{background:#ffffff;color:#334155;border:1px solid #cbd5e1;border-radius:8px;padding:4px 6px}
[data-theme="dark"] header select#genz-theme{background:#1e293b;color:#e2e8f0;border-color:#475569}
</style>
'''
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


PLAN_PRICES_CENTS={'Trial':0,'Starter':2900,'Business':7900,'Enterprise':24900}
SIGNUP_INDUSTRIES={
 'General':['IT Support','Account Access','Hardware Support'],
 'Manufacturing':['ERP Support','Production IT','Equipment Maintenance','Network Support'],
 'Retail':['POS Support','Inventory System','Store Network','Hardware Support'],
 'Healthcare':['Clinical Systems','Medical Device IT','User Access','Network Support'],
 'Education':['Classroom IT','Student Accounts','Learning Platform','Network Support'],
 'NGO':['Field Connectivity','Device Support','Account Access','Reporting Systems']}
def signup_enabled():return os.environ.get('GENZ_SIGNUP_ENABLED','1')!='0'
INDUSTRY_PACKS={
 'General':{'categories':['General','Hardware','Software','Network','ERP','POS','Access','Security','Offboarding'],'asset_types':['Computer','Printer','Server','Network','POS','Television','CCTV','Projector','Other'],'locations':['Main office','Store','IT Department'],'sla_hours':{'Low':72,'Medium':24,'High':8,'Critical':2},'kb':[('Getting started with Genz ITSM','Create tickets, track assets and use the knowledge base to resolve common issues quickly.'),('Password and account help','Use Forgot password on the sign-in page or ask your administrator to reset your password.')]},
 'Manufacturing':{'categories':['IT Support','ERP Support','Production IT','Equipment Maintenance','Network Support','Account Access','Security'],'asset_types':['Computer','Printer','Server','Network','PLC Controller','Barcode Scanner','Weighbridge','Other'],'locations':['Factory Floor','Warehouse','Main office','Plant'],'sla_hours':{'Low':120,'Medium':48,'High':12,'Critical':4},'kb':[('Production line IT outage','Stop affected work, notify the shift supervisor, and raise a Production IT ticket with the line and machine numbers.'),('ERP support basics','Check your plant, cost centre and user role before requesting ERP access changes.') ]},
 'Retail':{'categories':['POS Support','Inventory System','Store Network','Hardware Support','Account Access','Security'],'asset_types':['Computer','Printer','Server','Network','POS Terminal','Barcode Scanner','Cash Drawer','Scale','Other'],'locations':['Store','Warehouse','Head Office'],'sla_hours':{'Low':48,'Medium':16,'High':6,'Critical':2},'kb':[('POS offline at checkout','Restart the POS terminal, check the store network switch, then raise a POS Support ticket with the till number.'),('End-of-day reconciliation','Run the daily sales reconciliation report before contacting support about missing transactions.') ]},
 'Healthcare':{'categories':['Clinical Systems','Medical Device IT','User Access','Network Support','Patient Systems','Security'],'asset_types':['Computer','Printer','Server','Network','Medical Workstation','Patient Monitor','Medical Scanner','Other'],'locations':['Hospital Ward','Clinic','Laboratory','Main office'],'sla_hours':{'Low':72,'Medium':24,'High':8,'Critical':2},'kb':[('Clinical system incident','Patient safety comes first: use downtime procedures, notify the clinical lead, and raise a Clinical Systems ticket immediately.'),('Medical device support','Do not open medical devices unless authorised. Record the asset tag and raise a Medical Device IT ticket.') ]},
 'Education':{'categories':['Classroom IT','Student Accounts','Learning Platform','Network Support','Exam Systems','Access'],'asset_types':['Computer','Printer','Server','Network','Student Laptop','Projector','Interactive Display','Other'],'locations':['Classroom','Computer Lab','Library','Main office'],'sla_hours':{'Low':96,'Medium':48,'High':12,'Critical':4},'kb':[('Student account locked','Ask a teacher to verify identity, then raise a Student Accounts ticket with the student name and class.'),('Classroom projector help','Check cables and power first, then note the room number in a Classroom IT ticket.') ]},
 'NGO':{'categories':['Field Connectivity','Device Support','Account Access','Reporting Systems','Logistics IT','Security'],'asset_types':['Computer','Printer','Server','Network','Laptop','Satellite Link','Solar Kit','Other'],'locations':['Field Office','Warehouse','Main office'],'sla_hours':{'Low':120,'Medium':48,'High':16,'Critical':8},'kb':[('Field connectivity check','Record signal type and strength, restart the router, then raise a Field Connectivity ticket with your location.'),('Reporting deadlines','Submit programme reports by the 25th; contact support early if reporting systems are unreachable.') ]}}
for _ind,_pack in INDUSTRY_PACKS.items():_pack.setdefault('services',SIGNUP_INDUSTRIES.get(_ind,[]))
def industry_pack(industry):
 for k,v in INDUSTRY_PACKS.items():
  if k.lower()==str(industry or '').strip().lower():return v
 return INDUSTRY_PACKS['General']
def tenant_industry(c,tid):
 try:
  r=c.execute('SELECT industry FROM organization_settings WHERE tenant_id=?',(tid,)).fetchone();return r['industry'] if r else 'General'
 except Exception:return 'General'
def pack_categories(industry):
 cats=list(industry_pack(industry)['categories'])
 if 'General' not in cats:cats=['General']+cats
 return cats
LOCALES={
 'en':{'welcome_back':'Welcome back','signin_sub':'Sign in to your organization workspace','org_code':'Organization code','username':'Username','password':'Password','signin':'Sign in securely','forgot':'Forgot password?','new_org':'New organization?','signup':'Sign up','welcome':'Welcome'},
 'fr':{'welcome_back':'Bon retour','signin_sub':"Connectez-vous à votre espace d'organisation",'org_code':"Code de l'organisation",'username':"Nom d'utilisateur",'password':'Mot de passe','signin':'Se connecter en toute sécurité','forgot':'Mot de passe oublié ?','new_org':'Nouvelle organisation ?','signup':"S'inscrire",'welcome':'Bienvenue'},
 'es':{'welcome_back':'Bienvenido de nuevo','signin_sub':'Inicia sesión en tu espacio de trabajo','org_code':'Código de organización','username':'Usuario','password':'Contraseña','signin':'Iniciar sesión de forma segura','forgot':'¿Olvidaste tu contraseña?','new_org':'¿Nueva organización?','signup':'Registrarse','welcome':'Bienvenido'},
 'sw':{'welcome_back':'Karibu tena','signin_sub':'Ingia katika eneo lako la kazi la shirika','org_code':'Msimbo wa shirika','username':'Jina la mtumiaji','password':'Nenosiri','signin':'Ingia kwa usalama','forgot':'Umesahau nenosiri?','new_org':'Shirika jipya?','signup':'Jisajili','welcome':'Karibu'},
 'ar':{'welcome_back':'مرحبا بعودتك','signin_sub':'سجل الدخول إلى مساحة عمل مؤسستك','org_code':'رمز المؤسسة','username':'اسم المستخدم','password':'كلمة المرور','signin':'تسجيل الدخول بأمان','forgot':'هل نسيت كلمة المرور؟','new_org':'مؤسسة جديدة؟','signup':'التسجيل','welcome':'مرحبا'}}
def locale_strings(lang):return LOCALES.get(str(lang or 'en')[:2].lower(),LOCALES['en'])
TIMEZONES=['UTC','Africa/Kampala','Africa/Nairobi','Africa/Lagos','Africa/Johannesburg','Europe/London','Europe/Berlin','Asia/Dubai','Asia/Kolkata','Asia/Singapore','America/New_York','America/Chicago','America/Los_Angeles','Australia/Sydney']
CURRENCIES={'USD':'$','EUR':'€','GBP':'£','UGX':'USh ','KES':'KSh ','NGN':'₦','ZAR':'R ','INR':'₹','AED':'AED '}
DATE_FORMATS=['YYYY-MM-DD','DD/MM/YYYY','MM/DD/YYYY']
def org_setting_int(c,tid,key,default):
 try:
  r=c.execute('SELECT * FROM organization_settings WHERE tenant_id=?',(tid,)).fetchone()
  if r and r[key] is not None:return int(r[key])
 except Exception:pass
 return default
def prune_audit(c,tid):
 days=org_setting_int(c,tid,'audit_retention_days',365)
 if not days:return 0
 from datetime import date as _d,timedelta as _td
 cutoff=(_d.today()-_td(days=days)).isoformat()
 n=0
 for tbl in ('audit','audit_details'):
  try:
   cur=c.execute(f'DELETE FROM {tbl} WHERE tenant_id=? AND substr(at,1,10)<?',(tid,cutoff));n+=cur.rowcount or 0
  except Exception:pass
 return n
def erase_tenant(tid):
 pth=tenant_db_path(tid)
 with registry_conn() as rc:
  rc.execute('DELETE FROM memberships WHERE tenant_id=?',(tid,));rc.execute('DELETE FROM sessions WHERE tenant_id=?',(tid,));rc.execute('DELETE FROM platform_audit WHERE tenant_id=?',(tid,));rc.execute('DELETE FROM tenant_invitations WHERE tenant_id=?',(tid,))
  try:rc.execute('DELETE FROM renewal_reminders WHERE tenant_id=?',(tid,))
  except Exception:pass
  rc.execute('DELETE FROM tenants WHERE id=?',(tid,))
 if PG_MODE:
  with _pg_connect('public') as c:c.execute(f'DROP SCHEMA IF EXISTS tenant_{int(tid)} CASCADE')
 elif pth:
  try:Path(pth).unlink(missing_ok=True)
  except Exception:
   try:
    _c=_connect(pth);_c.execute('PRAGMA foreign_keys=OFF')
    for _t in [r[0] for r in _c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()]:_c.execute(f'DELETE FROM "{_t}"')
    _c.commit();_c.close()
   except Exception:pass
 ROUTES.pop(tid,None)
def tenant_locale(c,tid):
 loc={'language':'en','timezone':'UTC','currency':'USD','date_format':'YYYY-MM-DD','industry':'General'}
 try:
  r=c.execute('SELECT * FROM organization_settings WHERE tenant_id=?',(tid,)).fetchone()
  if r:
   for k in loc:
    try:
     if r[k]:loc[k]=r[k]
    except Exception:pass
 except Exception:pass
 return loc
def fmt_money(cents,currency='USD'):
 sym=CURRENCIES.get(currency,currency+' ');sign='-' if int(cents or 0)<0 else '';return f"{sign}{sym}{abs(int(cents or 0))/100:,.2f}"
def fmt_datetime(iso,locale):
 if not iso:return ''
 try:
  dt=datetime.fromisoformat(str(iso).replace('Z','+00:00'))
  if dt.tzinfo is None:dt=dt.replace(tzinfo=timezone.utc)
  try:
   from zoneinfo import ZoneInfo;dt=dt.astimezone(ZoneInfo((locale or {}).get('timezone','UTC')))
  except Exception:pass
  fmt=(locale or {}).get('date_format','YYYY-MM-DD')
  datepart=dt.strftime('%Y-%m-%d') if fmt=='YYYY-MM-DD' else dt.strftime('%d/%m/%Y') if fmt=='DD/MM/YYYY' else dt.strftime('%m/%d/%Y')
  return datepart+' '+dt.strftime('%H:%M')
 except Exception:return str(iso)
def _signup_error(code,name,email,admin,industry,plan):
 if not code or len(code)>40 or not all(ch.isascii() and (ch.islower() or ch.isdigit() or ch=='-') for ch in code):return 'Organization code must be lowercase letters, digits or hyphens (max 40).'
 if not name or len(name)>120:return 'Organization name is required (max 120).'
 if not email or '@' not in email or len(email)>254:return 'A valid administrator email is required.'
 if not admin or len(admin)>50:return 'Administrator username is required (max 50).'
 if industry not in SIGNUP_INDUSTRIES:return 'Invalid industry.'
 if plan not in PLAN_PRICES_CENTS:return 'Invalid plan.'
 return None
def send_invite_email(recipient,link):
 host=os.environ.get('GENZ_SMTP_HOST','').strip();port=int(os.environ.get('GENZ_SMTP_PORT','587'));sender=os.environ.get('GENZ_SMTP_FROM','').strip();username=os.environ.get('GENZ_SMTP_USER','').strip();password=os.environ.get('GENZ_SMTP_PASSWORD','')
 if not host or not sender:raise RuntimeError('SMTP configuration missing')
 msg=EmailMessage();msg['From']=sender;msg['To']=recipient;msg['Subject']='Activate your Genz ITSM organization account';msg.set_content('Your Genz ITSM administrator invitation expires in 24 hours. Open this link to set your password:\n'+link+'\nIf unexpected, contact your organization.')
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
def _stripe_signature_ok(body,header,secret,tolerance=300):
 if not secret or not header:return False
 parts={}
 for kv in str(header).split(','):
  if '=' in kv:k,v=kv.split('=',1);parts.setdefault(k,[]).append(v)
 try:t=int(parts.get('t',[''])[0])
 except Exception:return False
 if abs(int(time.time())-t)>tolerance:return False
 signed=str(t).encode()+b'.'+(body or b'');expected=hmac.new(str(secret).encode(),signed,hashlib.sha256).hexdigest()
 return any(hmac.compare_digest(expected,v) for v in parts.get('v1',[]))
def _stripe_checkout_url(code,plan,base):
 import urllib.request
 key=os.environ.get('GENZ_STRIPE_SECRET_KEY','').strip()
 if not key:raise RuntimeError('Stripe is not configured')
 currency=(os.environ.get('GENZ_STRIPE_CURRENCY','usd') or 'usd').lower()[:3]
 data=urllib.parse.urlencode({'mode':'payment','success_url':base+'/signup/success?tenant='+code,'cancel_url':base+'/signup?cancelled=1','line_items[0][quantity]':'1','line_items[0][price_data][currency]':currency,'line_items[0][price_data][unit_amount]':str(PLAN_PRICES_CENTS[plan]),'line_items[0][price_data][product_data][name]':'Genz ITSM '+plan,'metadata[tenant_code]':code,'metadata[plan]':plan}).encode()
 req=urllib.request.Request('https://api.stripe.com/v1/checkout/sessions',data=data,method='POST',headers={'Authorization':'Bearer '+key})
 with urllib.request.urlopen(req,timeout=15) as r:payload=json.loads(r.read().decode())
 url=payload.get('url')
 if not url:raise RuntimeError('Stripe did not return a checkout URL')
 return url
def _provision_signup(code,name,industry,plan,email,admin,status,renewal_date,make_admin):
 with registry_conn() as rc:
  tid=rc.execute('INSERT INTO tenants(code,display_name,industry,plan,status,contact_email,renewal_date,db_file,created_at) VALUES(?,?,?,?,?,?,?,?,?)',(code,name,industry,plan,status,email,renewal_date,'',now())).lastrowid
  rc.execute('UPDATE tenants SET db_file=? WHERE id=?',(tenant_file_name(tid),tid))
  rc.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) VALUES(?,?,?,?)',(tid,'signup_created',json.dumps({'plan':plan,'admin':admin}),now()))
 init_tenant_db(TENANT_DIR/tenant_file_name(tid),tid,code)
 token=None
 with conn() as c:
  c.execute('INSERT INTO organization_settings(tenant_id,display_name,industry,approval_required) VALUES(?,?,?,1)',(tid,name,industry))
  c.execute('INSERT INTO tenant_subscriptions(tenant_id,plan,status,contact_email,created_at,renewal_date) VALUES(?,?,?,?,?,?)',(tid,plan,'active' if status=='active' else 'suspended',email,now(),renewal_date))
  for kind in industry_pack(industry)['asset_types']:c.execute('INSERT OR IGNORE INTO asset_types(tenant_id,name) VALUES(?,?)',(tid,kind))
  for loc in industry_pack(industry)['locations']:c.execute('INSERT OR IGNORE INTO asset_locations(tenant_id,name) VALUES(?,?)',(tid,loc))
  for service in SIGNUP_INDUSTRIES[industry]:c.execute('INSERT INTO service_catalogue(tenant_id,service_name,description) VALUES(?,?,?)',(tid,service,'Industry starter service'))
  if make_admin:
   uid=c.execute('INSERT INTO users(tenant_id,username,role,password,active,recovery_email,email_verified) VALUES(?,?,?,?,0,?,0)',(tid,admin,'admin',hashpw(secrets.token_urlsafe(32)),email)).lastrowid
   token=secrets.token_urlsafe(32);c.execute('INSERT INTO tenant_invitations(tenant_id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)',(tid,uid,hashlib.sha256(token.encode()).hexdigest(),int(time.time())+86400,now()))
   registry_sync_member(tid,admin,uid,'admin',0)
   for _kt,_kb in industry_pack(industry)['kb']:c.execute('INSERT INTO knowledge_articles(tenant_id,title,body,visibility,status,created_by,created_at) VALUES(?,?,?,?,?,?,?)',(tid,_kt,_kb,'Internal','Published',uid,now()))
 return tid,token
def _activate_paid_signup(code):
 with registry_conn() as rc:
  row=rc.execute('SELECT * FROM tenants WHERE code=?',(code,)).fetchone()
  if not row or row['status']=='active':return False
  tid=row['id'];admin='admin'
  try:
   det=rc.execute("SELECT detail FROM platform_audit WHERE tenant_id=? AND action='signup_created' ORDER BY id DESC LIMIT 1",(tid,)).fetchone();admin=(json.loads(det['detail'] or '{}').get('admin') or 'admin') if det else 'admin'
  except Exception:pass
  from datetime import date as _d,timedelta as _td
  renewal=(_d.today()+_td(days=30)).isoformat()
  rc.execute("UPDATE tenants SET status='active',renewal_date=? WHERE id=?",(renewal,tid))
 set_tenant_context(tid=tid);token=secrets.token_urlsafe(32)
 with conn() as c:
  c.execute("INSERT OR IGNORE INTO tenant_subscriptions(tenant_id,plan,status,created_at,renewal_date) VALUES(?,?,?,?,?)",(tid,row['plan'],'active',now(),renewal))
  c.execute("UPDATE tenant_subscriptions SET status='active',renewal_date=? WHERE tenant_id=?",(renewal,tid))
  usr=c.execute('SELECT id FROM users WHERE tenant_id=? AND username=?',(tid,admin)).fetchone()
  if not usr:uid=c.execute('INSERT INTO users(tenant_id,username,role,password,active,recovery_email,email_verified) VALUES(?,?,?,?,0,?,0)',(tid,admin,'admin',hashpw(secrets.token_urlsafe(32)),row['contact_email'])).lastrowid
  else:uid=usr['id']
  c.execute('UPDATE tenant_invitations SET used_at=? WHERE tenant_id=? AND user_id=? AND used_at IS NULL',(int(time.time()),tid,uid))
  c.execute('INSERT INTO tenant_invitations(tenant_id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)',(tid,uid,hashlib.sha256(token.encode()).hexdigest(),int(time.time())+86400,now()))
  registry_sync_member(tid,admin,uid,'admin',0)
 if not c.execute('SELECT 1 FROM knowledge_articles WHERE tenant_id=? LIMIT 1',(tid,)).fetchone():
  for _kt,_kb in industry_pack(tenant_industry(c,tid))['kb']:c.execute('INSERT INTO knowledge_articles(tenant_id,title,body,visibility,status,created_by,created_at) VALUES(?,?,?,?,?,?,?)',(tid,_kt,_kb,'Internal','Published',uid,now()))
 base=os.environ.get('GENZ_PUBLIC_BASE_URL','').rstrip('/')
 try:send_invite_email(row['contact_email'],base+'/tenant-activate?token='+urllib.parse.quote(token))
 except Exception:
  with registry_conn() as rc:rc.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) VALUES(?,?,?,?)',(tid,'invitation_send_failed',row['contact_email'],now()))
  return True
 with registry_conn() as rc:rc.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) VALUES(?,?,?,?)',(tid,'signup_activated',row['contact_email'],now()))
 return True

# GENZ_V128: tenant-scoped assignment and fulfilment foundation

# GENZ_V1211 seeded knowledge articles, once per tenant and seed key.

# GENZ_V1212 knowledge discovery and feedback

# GENZ_V1214 tenant-isolated knowledge governance
def knowledge_quality_schema(c):
 c.execute("CREATE TABLE IF NOT EXISTS knowledge_archives(tenant_id INTEGER NOT NULL,article_id INTEGER NOT NULL,archived_by INTEGER NOT NULL,archived_at TEXT NOT NULL,reason TEXT NOT NULL,PRIMARY KEY(tenant_id,article_id))")
 c.execute("CREATE TABLE IF NOT EXISTS knowledge_scheduler_runs(tenant_id INTEGER NOT NULL,ran_at TEXT NOT NULL,alerts_created INTEGER NOT NULL)")

def knowledge_review_scan(c,tid):
 knowledge_governance_schema(c);knowledge_quality_schema(c)
 rows=c.execute("SELECT g.article_id,g.owner_id,g.review_due_at,a.title FROM knowledge_governance g JOIN knowledge_articles a ON a.id=g.article_id AND a.tenant_id=g.tenant_id LEFT JOIN knowledge_archives ar ON ar.tenant_id=g.tenant_id AND ar.article_id=g.article_id WHERE g.tenant_id=? AND ar.article_id IS NULL",(tid,)).fetchall()
 count=0
 for r in rows:
  if not r['owner_id'] or not r['review_due_at']:continue
  try:days=(datetime.fromisoformat(r['review_due_at']).date()-datetime.now(timezone.utc).date()).days
  except (ValueError,TypeError):continue
  kind='overdue' if days<0 else 'due_soon' if days<=7 else None
  if not kind:continue
  recipients=[r['owner_id']]
  if kind=='overdue':
   recipients += [x['id'] for x in c.execute("SELECT id FROM users WHERE tenant_id=? AND role='admin' AND active=1",(tid,)).fetchall()]
  for uid in set(recipients):
   if not c.execute('SELECT 1 FROM users WHERE tenant_id=? AND id=? AND active=1',(tid,uid)).fetchone():continue
   result=c.execute('INSERT INTO knowledge_review_alerts(tenant_id,article_id,kind,recipient_id,created_at) VALUES(?,?,?,?,?) ON CONFLICT(tenant_id,article_id,kind,recipient_id) DO NOTHING',(tid,r['article_id'],kind,uid,now()))
   if result.rowcount:
    c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(tid,uid,'Knowledge review '+kind.replace('_',' ')+': '+r['title'],now(),'/knowledge/quality'))
    count+=1
 return count

def knowledge_scheduler_worker():
 interval=max(300,min(86400,int(os.environ.get('GENZ_KNOWLEDGE_SCAN_SECONDS','3600'))))
 while True:
  time.sleep(interval)
  try:
   with registry_conn() as rc:tenants=rc.execute('SELECT id FROM tenants').fetchall()
   for tenant in tenants:
    try:
     set_tenant_context(tid=tenant['id'])
     with conn() as c:
      count=knowledge_review_scan(c,tenant['id'])
      c.execute('INSERT INTO knowledge_scheduler_runs(tenant_id,ran_at,alerts_created) VALUES(?,?,?)',(tenant['id'],now(),count))
    except Exception as exc:print('Knowledge review scan failed:',tenant['id'],type(exc).__name__)
    finally:clear_tenant_context()
  except Exception as exc:print('Knowledge scheduler failed:',type(exc).__name__)

def knowledge_content_hash(title,body,status):return hashlib.sha256(json.dumps([title,body,status],ensure_ascii=False).encode()).hexdigest()
def knowledge_governance_schema(c):
 c.execute("CREATE TABLE IF NOT EXISTS knowledge_governance(tenant_id INTEGER NOT NULL,article_id INTEGER NOT NULL,owner_id INTEGER,review_due_at TEXT,PRIMARY KEY(tenant_id,article_id))")
 c.execute("CREATE TABLE IF NOT EXISTS knowledge_review_requests(id INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id INTEGER NOT NULL,article_id INTEGER NOT NULL,proposed_title TEXT NOT NULL,proposed_body TEXT NOT NULL,proposed_status TEXT NOT NULL,requested_by INTEGER NOT NULL,requested_at TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'Pending',decided_by INTEGER,decided_at TEXT,reason TEXT)")
 c.execute("CREATE TABLE IF NOT EXISTS knowledge_versions(id INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id INTEGER NOT NULL,article_id INTEGER NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,status TEXT NOT NULL,changed_by INTEGER NOT NULL,changed_at TEXT NOT NULL)")
 c.execute("CREATE INDEX IF NOT EXISTS idx_knowledge_review_queue ON knowledge_review_requests(tenant_id,state)")
 c.execute("CREATE TABLE IF NOT EXISTS knowledge_improvements(id INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id INTEGER NOT NULL,article_id INTEGER NOT NULL,reported_by INTEGER NOT NULL,reason TEXT NOT NULL,details TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'Submitted',assigned_to INTEGER,revision_id INTEGER,created_at TEXT NOT NULL,updated_at TEXT NOT NULL)")
 c.execute("CREATE INDEX IF NOT EXISTS idx_knowledge_improvements ON knowledge_improvements(tenant_id,state,article_id)")
 c.execute("CREATE TABLE IF NOT EXISTS knowledge_review_baselines(tenant_id INTEGER NOT NULL,request_id INTEGER NOT NULL,content_hash TEXT NOT NULL,PRIMARY KEY(tenant_id,request_id))")
 c.execute("CREATE TABLE IF NOT EXISTS knowledge_review_alerts(tenant_id INTEGER NOT NULL,article_id INTEGER NOT NULL,kind TEXT NOT NULL,recipient_id INTEGER NOT NULL,created_at TEXT NOT NULL,PRIMARY KEY(tenant_id,article_id,kind,recipient_id))")

def knowledge_discovery_schema(c):
 c.execute("CREATE TABLE IF NOT EXISTS knowledge_views(tenant_id INTEGER NOT NULL,article_id INTEGER NOT NULL,user_id INTEGER NOT NULL,viewed_at TEXT NOT NULL)")
 c.execute("CREATE INDEX IF NOT EXISTS idx_knowledge_views_tenant_article ON knowledge_views(tenant_id,article_id)")
 c.execute("CREATE TABLE IF NOT EXISTS knowledge_categories(tenant_id INTEGER NOT NULL,article_id INTEGER NOT NULL,category TEXT NOT NULL DEFAULT 'General',PRIMARY KEY(tenant_id,article_id))")
 c.execute("CREATE TABLE IF NOT EXISTS knowledge_feedback(tenant_id INTEGER NOT NULL,article_id INTEGER NOT NULL,user_id INTEGER NOT NULL,helpful INTEGER NOT NULL,created_at TEXT NOT NULL,PRIMARY KEY(tenant_id,article_id,user_id))")

def knowledge_seed(c,tid,actor_id):
 c.execute("CREATE TABLE IF NOT EXISTS knowledge_seed_registry(tenant_id INTEGER NOT NULL,seed_key TEXT NOT NULL,article_id INTEGER,PRIMARY KEY(tenant_id,seed_key))")
 articles=[
 ('submit_ticket','How to submit a support ticket','Open Tickets, select New Ticket, describe the issue and its impact, then submit. Follow progress from My Tickets.'),
 ('service_request','How to request a catalogue service','Open Services, choose a service, complete the required form and submit. Some requests require approval before fulfilment.'),
 ('passwords','Password and MFA safety','Use a unique strong password, enable multifactor authentication where available, and never share passwords or verification codes.'),
 ('phishing','Recognising suspicious emails','Check the sender and links carefully. Do not open unexpected attachments or enter credentials on unfamiliar pages. Report suspicious messages to your IT team.'),
 ('device','Reporting a lost or damaged device','Report a lost, stolen or damaged work device promptly through the service desk. Include its asset tag if known; do not share sensitive information in the ticket.'),
 ('connectivity','Basic network troubleshooting','Check Wi-Fi or cable connection, test another approved service and record any error message. Contact the service desk if the problem continues.'),
 ('erp','Reporting ERP application issues','Provide the application name, affected module, steps to reproduce, time of occurrence and a screenshot without confidential information.'),
 ('asset','Requesting an IT asset','Use the appropriate Asset Request service, specify the business need and await the required approval before collecting equipment.'),
 ('remote','Secure remote working','Use company-approved connectivity and devices, lock your screen, install approved updates and avoid public or shared computers for confidential work.'),
 ('approval','Tracking request approvals','Open your service ticket to review approval levels and fulfilment progress. Contact the service desk if an approval is overdue.')]
 for key,title,body in articles:
  if c.execute('SELECT 1 FROM knowledge_seed_registry WHERE tenant_id=? AND seed_key=?',(tid,key)).fetchone():continue
  existing=c.execute('SELECT id FROM knowledge_articles WHERE tenant_id=? AND lower(title)=lower(?)',(tid,title)).fetchone()
  if existing:article_id=existing['id']
  else:article_id=c.execute('INSERT INTO knowledge_articles(tenant_id,title,body,status,created_by,created_at) VALUES(?,?,?,?,?,?)',(tid,title,body,'Published',actor_id,now())).lastrowid
  c.execute('INSERT INTO knowledge_seed_registry(tenant_id,seed_key,article_id) VALUES(?,?,?) ON CONFLICT(tenant_id,seed_key) DO NOTHING',(tid,key,article_id))

def fulfilment_schema(c):
 c.execute("CREATE TABLE IF NOT EXISTS fulfilment_task_assignments(tenant_id INTEGER NOT NULL,task_id INTEGER NOT NULL,assignee_id INTEGER NOT NULL,assigned_at TEXT NOT NULL,PRIMARY KEY(tenant_id,task_id))")
 c.execute("CREATE TABLE IF NOT EXISTS fulfilment_task_dependencies(tenant_id INTEGER NOT NULL,task_id INTEGER NOT NULL,depends_on_id INTEGER NOT NULL,PRIMARY KEY(tenant_id,task_id))")
 c.execute("CREATE TABLE IF NOT EXISTS fulfilment_templates(tenant_id INTEGER NOT NULL,service_id INTEGER NOT NULL,step_no INTEGER NOT NULL,title TEXT NOT NULL,PRIMARY KEY(tenant_id,service_id,step_no))")
 c.execute("CREATE TABLE IF NOT EXISTS assignment_groups(tenant_id INTEGER NOT NULL,id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1,UNIQUE(tenant_id,name))")
 c.execute("CREATE TABLE IF NOT EXISTS assignment_members(tenant_id INTEGER NOT NULL,group_id INTEGER NOT NULL,user_id INTEGER NOT NULL,PRIMARY KEY(tenant_id,group_id,user_id))")
 c.execute("CREATE TABLE IF NOT EXISTS service_group_routes(tenant_id INTEGER NOT NULL,service_id INTEGER NOT NULL,group_id INTEGER NOT NULL,PRIMARY KEY(tenant_id,service_id))")
 c.execute("CREATE TABLE IF NOT EXISTS fulfilment_tasks(tenant_id INTEGER NOT NULL,id INTEGER PRIMARY KEY AUTOINCREMENT,ticket_id INTEGER NOT NULL,group_id INTEGER NOT NULL,title TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'Pending',created_at TEXT NOT NULL,completed_at TEXT,completed_by INTEGER,UNIQUE(tenant_id,ticket_id,title))")

def activate_fulfilment(c,tid,ticket_id):
 fulfilment_schema(c)
 link=c.execute('SELECT service_id FROM service_request_links WHERE tenant_id=? AND ticket_id=?',(tid,ticket_id)).fetchone()
 if not link:return
 route=c.execute('SELECT r.group_id FROM service_group_routes r JOIN assignment_groups g ON g.id=r.group_id AND g.tenant_id=r.tenant_id WHERE r.tenant_id=? AND r.service_id=? AND g.active=1',(tid,link['service_id'])).fetchone()
 if not route:return
 templates=c.execute('SELECT title FROM fulfilment_templates WHERE tenant_id=? AND service_id=? ORDER BY step_no',(tid,link['service_id'])).fetchall()
 titles=[x['title'] for x in templates] or ['Fulfil service request']
 for title in titles:
  c.execute('INSERT INTO fulfilment_tasks(tenant_id,ticket_id,group_id,title,state,created_at) VALUES(?,?,?,?,?,?) ON CONFLICT(tenant_id,ticket_id,title) DO NOTHING',(tid,ticket_id,route['group_id'],title,'Pending',now()))
 for member in c.execute('SELECT user_id FROM assignment_members WHERE tenant_id=? AND group_id=?',(tid,route['group_id'])).fetchall():
  c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(tid,member['user_id'],'Service request #'+str(ticket_id)+' is ready for fulfilment',now(),'/tickets/'+str(ticket_id)))

def service_engine_schema(c):
 # GENZ_V120_SERVICE_ENGINE
 c.execute("CREATE TABLE IF NOT EXISTS service_request_config(tenant_id INTEGER NOT NULL,service_id INTEGER NOT NULL,form_json TEXT NOT NULL DEFAULT '[]',requires_approval INTEGER NOT NULL DEFAULT 0,priority TEXT NOT NULL DEFAULT 'Medium',PRIMARY KEY(tenant_id,service_id))")
 c.execute("CREATE TABLE IF NOT EXISTS service_request_links(tenant_id INTEGER NOT NULL,ticket_id INTEGER NOT NULL,service_id INTEGER NOT NULL,answers_json TEXT NOT NULL,created_at TEXT NOT NULL,PRIMARY KEY(tenant_id,ticket_id))")

def approval_flow_schema(c):
 c.execute("CREATE TABLE IF NOT EXISTS service_approval_policy(tenant_id INTEGER NOT NULL,service_id INTEGER NOT NULL,approvers_json TEXT NOT NULL,PRIMARY KEY(tenant_id,service_id))")
 c.execute("CREATE TABLE IF NOT EXISTS service_approval_steps(tenant_id INTEGER NOT NULL,approval_id INTEGER NOT NULL,step_no INTEGER NOT NULL,approver_id INTEGER NOT NULL,state TEXT NOT NULL DEFAULT 'Waiting',decided_at TEXT,reason TEXT,PRIMARY KEY(tenant_id,approval_id,step_no))")

def approval_metrics_schema(c):
 c.execute("CREATE TABLE IF NOT EXISTS approval_stage_times(tenant_id INTEGER NOT NULL,approval_id INTEGER NOT NULL,step_no INTEGER NOT NULL,activated_at TEXT NOT NULL,PRIMARY KEY(tenant_id,approval_id,step_no))")

def announcement_schema(c):
 c.execute("CREATE TABLE IF NOT EXISTS announcement_lifecycle(tenant_id INTEGER NOT NULL,announcement_id INTEGER NOT NULL,starts_at TEXT NOT NULL,expires_at TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(tenant_id,announcement_id))")
 c.execute("CREATE TABLE IF NOT EXISTS announcement_seed_registry(tenant_id INTEGER NOT NULL,seed_key TEXT NOT NULL,PRIMARY KEY(tenant_id,seed_key))")

def announcement_seed(c,tid):
 announcement_schema(c)
 legacy=c.execute('SELECT id,created_at FROM announcements WHERE tenant_id=? AND id NOT IN (SELECT announcement_id FROM announcement_lifecycle WHERE tenant_id=?)',(tid,tid)).fetchall()
 for item in legacy:
  try:created=datetime.fromisoformat(item['created_at'])
  except (ValueError,TypeError):created=datetime.now(timezone.utc)
  if created.tzinfo is None:created=created.replace(tzinfo=timezone.utc)
  c.execute('INSERT INTO announcement_lifecycle(tenant_id,announcement_id,starts_at,expires_at,active) VALUES(?,?,?,?,1)',(tid,item['id'],created.isoformat(timespec='seconds'),(created+timedelta(days=90)).isoformat(timespec='seconds')))
 owner=c.execute("SELECT id FROM users WHERE tenant_id=? AND role='admin' AND active=1 ORDER BY id LIMIT 1",(tid,)).fetchone()
 if not owner:return
 examples=[('welcome','Welcome to Genz ITSM','Use the service catalogue to request assistance and track progress.',30),('requests','How to Submit a Service Request','Select Services, choose a service, complete the form and track the linked ticket.',60),('security','Cybersecurity and Password Safety','Use strong passwords, protect your authentication codes and report suspicious messages.',90),('equipment','IT Equipment Handling Guidelines','Handle assigned equipment carefully and report faults or losses promptly.',90),('maintenance','Scheduled System Maintenance','Check this announcement for organisation-specific maintenance updates.',30),('support','Service Desk Support Guidelines','Describe the issue, impact and urgency when contacting the service desk.',60)]
 for key,title,body,days in examples:
  if c.execute('SELECT 1 FROM announcement_seed_registry WHERE tenant_id=? AND seed_key=?',(tid,key)).fetchone():continue
  existing=c.execute('SELECT id FROM announcements WHERE tenant_id=? AND title=?',(tid,title)).fetchone()
  if not existing:
   aid=c.execute('INSERT INTO announcements(tenant_id,title,body,created_by,created_at) VALUES(?,?,?,?,?)',(tid,title,body,owner['id'],now())).lastrowid
   start=datetime.now(timezone.utc)
   c.execute('INSERT INTO announcement_lifecycle(tenant_id,announcement_id,starts_at,expires_at,active) VALUES(?,?,?,?,1)',(tid,aid,start.isoformat(timespec='seconds'),(start+timedelta(days=days)).isoformat(timespec='seconds')))
  c.execute('INSERT INTO announcement_seed_registry(tenant_id,seed_key) VALUES(?,?)',(tid,key))

def duration_label(start,end):
 try:
  if not start or not end:return 'Not available (legacy record)'
  seconds=max(0,int((datetime.fromisoformat(end)-datetime.fromisoformat(start)).total_seconds()))
  return str(seconds//86400)+'d '+str((seconds%86400)//3600)+'h '+str((seconds%3600)//60)+'m' if seconds>=86400 else str(seconds//3600)+'h '+str((seconds%3600)//60)+'m'
 except (ValueError,TypeError):return 'Not available'

def approval_timeline(c, tenant_id, ticket_id):
 # Read-only presentation. Caller must verify ticket visibility first.
 approval_flow_schema(c)
 service_engine_schema(c)
 approval = c.execute("SELECT * FROM approvals WHERE tenant_id=? AND ticket_id=? ORDER BY id DESC LIMIT 1", (tenant_id,ticket_id)).fetchone()
 if not approval:
  return '<div class="card"><h2>Approval progress</h2><p>No approval requested yet.</p></div>'
 steps = c.execute("SELECT s.*,u.username FROM service_approval_steps s LEFT JOIN users u ON u.id=s.approver_id AND u.tenant_id=s.tenant_id WHERE s.tenant_id=? AND s.approval_id=? ORDER BY s.step_no",(tenant_id,approval['id'])).fetchall()
 body='<div class="card"><h2>Approval timeline</h2><p><b>Overall status:</b> '+esc(approval['state'])+'</p>'
 if steps:
  for step in steps:
   status=step['state']
   palette={'Approved':'#e0f5e8','Rejected':'#ffe5e8','Pending':'#fff1cc','Waiting':'#edf1f5','Cancelled':'#edf1f5'}
   bg=palette.get(status,'#edf1f5')
   elapsed=''
   if status=='Pending':
    try:
     started=datetime.fromisoformat(approval['decided_at'] or '') if False else None
     previous=c.execute("SELECT decided_at FROM service_approval_steps WHERE tenant_id=? AND approval_id=? AND step_no<? AND decided_at IS NOT NULL ORDER BY step_no DESC LIMIT 1",(tenant_id,approval['id'],step['step_no'])).fetchone()
     if previous:started=datetime.fromisoformat(previous['decided_at'])
     else:
      ticket=c.execute('SELECT created_at FROM tickets WHERE id=? AND tenant_id=?',(ticket_id,tenant_id)).fetchone()
      if ticket:started=datetime.fromisoformat(ticket['created_at'])
     if started:
      elapsed_hours=max(0,int((datetime.now(timezone.utc)-started.astimezone(timezone.utc)).total_seconds()//3600))
      elapsed=' · Waiting '+str(elapsed_hours)+' hours'
    except (ValueError,TypeError):pass
   body+='<div style="border-left:5px solid #367ac3;background:'+bg+';border-radius:9px;padding:12px;margin:10px 0"><b>Level '+str(step['step_no'])+': '+esc(step['username'] or 'Unknown approver')+'</b><p>'+esc(status)+esc(elapsed)+'</p>'
   if step['decided_at']:
    approval_metrics_schema(c)
    activation=c.execute('SELECT activated_at FROM approval_stage_times WHERE tenant_id=? AND approval_id=? AND step_no=?',(tenant_id,approval['id'],step['step_no'])).fetchone()
    body+='<p>Decision time (UTC): '+esc(step['decided_at'])+' · Time taken: '+esc(duration_label(activation['activated_at'] if activation else None,step['decided_at']))+'</p>'
   if step['reason']:body+='<p>Decision reason: '+esc(step['reason'])+'</p>'
   body+='</div>'
 else:
  body+='<p>Single-stage approval. '+esc(approval['state'])+'</p>'
  if approval['decided_at']:body+='<p>Decision time (UTC): '+esc(approval['decided_at'])+'</p>'
 body+='</div>'
 return body


def approval_performance_schema(c):
 c.execute("CREATE TABLE IF NOT EXISTS service_approval_targets(tenant_id INTEGER NOT NULL,service_id INTEGER NOT NULL,step_no INTEGER NOT NULL,target_hours INTEGER NOT NULL DEFAULT 24,PRIMARY KEY(tenant_id,service_id,step_no))")

def approval_performance_view(c,tenant_id):
 approval_flow_schema(c);approval_metrics_schema(c);approval_performance_schema(c)
 rows=c.execute("SELECT a.id approval_id,a.ticket_id,a.state approval_state,t.title,s.step_no,s.state step_state,s.approver_id,u.username,s.decided_at,at.activated_at,l.service_id,sc.service_name,COALESCE(tgt.target_hours,24) target_hours FROM approvals a JOIN tickets t ON t.id=a.ticket_id AND t.tenant_id=a.tenant_id JOIN service_approval_steps s ON s.approval_id=a.id AND s.tenant_id=a.tenant_id LEFT JOIN users u ON u.id=s.approver_id AND u.tenant_id=s.tenant_id LEFT JOIN approval_stage_times at ON at.approval_id=s.approval_id AND at.step_no=s.step_no AND at.tenant_id=s.tenant_id LEFT JOIN service_request_links l ON l.ticket_id=a.ticket_id AND l.tenant_id=a.tenant_id LEFT JOIN service_catalogue sc ON sc.id=l.service_id AND sc.tenant_id=l.tenant_id LEFT JOIN service_approval_targets tgt ON tgt.service_id=l.service_id AND tgt.step_no=s.step_no AND tgt.tenant_id=a.tenant_id WHERE a.tenant_id=? ORDER BY a.id DESC,s.step_no",(tenant_id,)).fetchall()
 from datetime import datetime,timezone
 current=datetime.now(timezone.utc)
 def hours(v):
  if not v:return None
  try:return max(0,(current-datetime.fromisoformat(v.replace('Z','+00:00'))).total_seconds()/3600)
  except (ValueError,TypeError):return None
 pending=sum(r['step_state']=='Pending' for r in rows)
 overdue=sum(r['step_state']=='Pending' and hours(r['activated_at']) is not None and hours(r['activated_at'])>r['target_hours'] for r in rows)
 completed=[(datetime.fromisoformat(r['decided_at'].replace('Z','+00:00'))-datetime.fromisoformat(r['activated_at'].replace('Z','+00:00'))).total_seconds()/3600 for r in rows if r['decided_at'] and r['activated_at'] and r['step_state'] in ('Approved','Rejected')]
 completed=[x for x in completed if x>=0]
 body='<div class="card"><h2>Approval performance</h2><p>Pending stages: '+str(pending)+' | Overdue: '+str(overdue)+' | Completed stages: '+str(len(completed))+' | Average decision time: '+(f'{sum(completed)/len(completed):.1f} hours' if completed else 'Not available')+'</p><p>Overdue means elapsed time exceeds the configured stage target; no approval decision is changed automatically.</p></div>'
 body+='<div class="card"><h3>Service approval targets (hours)</h3><form method="post" action="/approval-performance/target">{{TOKEN}}<label>Service</label><select name="service_id">'
 for service in c.execute('SELECT id,service_name FROM service_catalogue WHERE tenant_id=? ORDER BY service_name',(tenant_id,)).fetchall():body+='<option value="'+str(service['id'])+'">'+esc(service['service_name'])+'</option>'
 body+='</select><label>Level</label><select name="step_no"><option>1</option><option>2</option><option>3</option></select><label>Target hours (1-720)</label><input type="number" min="1" max="720" name="target_hours" value="24" required><button>Save target</button></form></div>'
 body+='<div class="card"><h3>Approval bottlenecks and stage history</h3><table><tr><th>Ticket</th><th>Service</th><th>Level</th><th>Approver</th><th>Status</th><th>Elapsed / decision hours</th><th>Target</th></tr>'
 for r in rows:
  elapsed=hours(r['activated_at'])
  if r['decided_at'] and r['activated_at']:
   try:elapsed=max(0,(datetime.fromisoformat(r['decided_at'].replace('Z','+00:00'))-datetime.fromisoformat(r['activated_at'].replace('Z','+00:00'))).total_seconds()/3600)
   except ValueError:elapsed=None
  mark=' (OVERDUE)' if r['step_state']=='Pending' and elapsed is not None and elapsed>r['target_hours'] else ''
  body+='<tr><td><a href="/tickets/'+str(r['ticket_id'])+'">#'+str(r['ticket_id'])+' '+esc(r['title'])+'</a></td><td>'+esc(r['service_name'] or 'Unlinked')+'</td><td>'+str(r['step_no'])+'</td><td>'+esc(r['username'] or 'Unknown')+'</td><td>'+esc(r['step_state'])+mark+'</td><td>'+('%.1f'%elapsed if elapsed is not None else 'Not available')+'</td><td>'+str(r['target_hours'])+' h</td></tr>'
 return body+'</table></div>'


def approval_escalation_schema(c):
 c.execute("CREATE TABLE IF NOT EXISTS approval_delegations(tenant_id INTEGER NOT NULL,approver_id INTEGER NOT NULL,delegate_id INTEGER NOT NULL,starts_at TEXT NOT NULL,expires_at TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1,created_by INTEGER NOT NULL,PRIMARY KEY(tenant_id,approver_id,delegate_id,starts_at))")
 c.execute("CREATE TABLE IF NOT EXISTS approval_escalation_log(tenant_id INTEGER NOT NULL,approval_id INTEGER NOT NULL,step_no INTEGER NOT NULL,kind TEXT NOT NULL,recipient_id INTEGER NOT NULL,sent_at TEXT NOT NULL,PRIMARY KEY(tenant_id,approval_id,step_no,kind,recipient_id))")
 c.execute("CREATE TABLE IF NOT EXISTS approval_escalation_recipients(tenant_id INTEGER NOT NULL,user_id INTEGER NOT NULL,PRIMARY KEY(tenant_id,user_id))")
 c.execute("CREATE TABLE IF NOT EXISTS approval_scheduler_runs(tenant_id INTEGER NOT NULL,ran_at TEXT NOT NULL,notifications_created INTEGER NOT NULL)")

def approval_delegate(c,tenant_id,approver_id):
 approval_escalation_schema(c)
 return c.execute("SELECT d.delegate_id FROM approval_delegations d JOIN users u ON u.id=d.delegate_id AND u.tenant_id=d.tenant_id AND u.active=1 AND u.role='admin' WHERE d.tenant_id=? AND d.approver_id=? AND d.active=1 AND d.starts_at<=? AND d.expires_at>? ORDER BY d.starts_at DESC LIMIT 1",(tenant_id,approver_id,now(),now())).fetchone()

def approval_reminder_scan(c,tenant_id):
 approval_flow_schema(c);approval_metrics_schema(c);approval_performance_schema(c);approval_escalation_schema(c)
 rows=c.execute("SELECT s.approval_id,s.step_no,s.approver_id,a.ticket_id,t.requester_id,st.activated_at,COALESCE(trg.target_hours,24) target_hours FROM service_approval_steps s JOIN approvals a ON a.id=s.approval_id AND a.tenant_id=s.tenant_id AND a.state='Pending' JOIN tickets t ON t.id=a.ticket_id AND t.tenant_id=s.tenant_id LEFT JOIN approval_stage_times st ON st.tenant_id=s.tenant_id AND st.approval_id=s.approval_id AND st.step_no=s.step_no LEFT JOIN service_request_links l ON l.tenant_id=s.tenant_id AND l.ticket_id=a.ticket_id LEFT JOIN service_approval_targets trg ON trg.tenant_id=s.tenant_id AND trg.service_id=l.service_id AND trg.step_no=s.step_no WHERE s.tenant_id=? AND s.state='Pending'",(tenant_id,)).fetchall()
 count=0
 for r in rows:
  if not r['activated_at']:continue
  try:elapsed=(datetime.now(timezone.utc)-datetime.fromisoformat(r['activated_at'].replace('Z','+00:00'))).total_seconds()/3600
  except (ValueError,TypeError):continue
  if elapsed<0:continue
  kind='overdue' if elapsed>=r['target_hours'] else 'reminder' if elapsed>=r['target_hours']*0.75 else None
  if not kind:continue
  recipients=[r['approver_id']]
  if kind=='overdue':
   configured=c.execute("SELECT e.user_id id FROM approval_escalation_recipients e JOIN users u ON u.id=e.user_id AND u.tenant_id=e.tenant_id AND u.active=1 WHERE e.tenant_id=?",(tenant_id,)).fetchall()
   recipients += [x['id'] for x in configured] if configured else [x['id'] for x in c.execute("SELECT id FROM users WHERE tenant_id=? AND role='admin' AND active=1 AND id<>?",(tenant_id,r['approver_id'])).fetchall()]
  for uid in set(recipients):
   user=c.execute('SELECT 1 FROM users WHERE id=? AND tenant_id=? AND active=1',(uid,tenant_id)).fetchone()
   if not user:continue
   result=c.execute('INSERT INTO approval_escalation_log(tenant_id,approval_id,step_no,kind,recipient_id,sent_at) VALUES(?,?,?,?,?,?) ON CONFLICT(tenant_id,approval_id,step_no,kind,recipient_id) DO NOTHING',(tenant_id,r['approval_id'],r['step_no'],kind,uid,now()))
   if result.rowcount:
    c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(tenant_id,uid,kind.title()+' for approval level '+str(r['step_no'])+' on ticket #'+str(r['ticket_id']),now(),'/approvals'))
    count+=1
  if kind=='overdue':
   uid=r['requester_id']
   result=c.execute('INSERT INTO approval_escalation_log(tenant_id,approval_id,step_no,kind,recipient_id,sent_at) VALUES(?,?,?,?,?,?) ON CONFLICT(tenant_id,approval_id,step_no,kind,recipient_id) DO NOTHING',(tenant_id,r['approval_id'],r['step_no'],'requester_overdue',uid,now()))
   if result.rowcount:
    c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(tenant_id,uid,'Approval level '+str(r['step_no'])+' is delayed for ticket #'+str(r['ticket_id']),now(),'/tickets/'+str(r['ticket_id'])))
    count+=1
 return count


def approval_scheduler_worker():
 # UAT scheduler: one application process only. Multi-instance deployment needs a distributed lock.
 interval=max(60,min(3600,int(os.environ.get('GENZ_APPROVAL_SCAN_SECONDS','300'))))
 while True:
  time.sleep(interval)
  try:
   with registry_conn() as rc:tenants=rc.execute('SELECT id FROM tenants').fetchall()
   for tenant in tenants:
    try:
     set_tenant_context(tid=tenant['id'])
     with conn() as c:
      count=approval_reminder_scan(c,tenant['id'])
      knowledge_review_scan(c,tenant['id'])
      ticket_close_scan(c,tenant['id'])
      c.execute('INSERT INTO approval_scheduler_runs(tenant_id,ran_at,notifications_created) VALUES(?,?,?)',(tenant['id'],now(),count))
    except Exception as exc:print('Approval scheduler tenant scan failed:',tenant['id'],type(exc).__name__)
    finally:clear_tenant_context()
  except Exception as exc:print('Approval scheduler cycle failed:',type(exc).__name__)

# GENZ_V1217_PHASE2: explicit tenant-scoped asset clearance
MANAGEMENT_ROLES=('supervisor','hod','branch_manager','managing_director','coo','ceo','board_of_directors')
USER_ROLES=('requester','agent','admin')+MANAGEMENT_ROLES
ROLE_DEFAULTS={
 'requester':{'ticket.create','knowledge.view','asset.view'},
 'agent':{'ticket.create','ticket.manage','knowledge.view','asset.view','asset.register','asset.propose','canned.use'},
 'supervisor':{'ticket.create','knowledge.view','asset.view','reports.view'},
 'hod':{'ticket.create','knowledge.view','asset.view','reports.view'},
 'branch_manager':{'ticket.create','knowledge.view','asset.view','reports.view'},
 'managing_director':{'ticket.create','knowledge.view','asset.view','reports.view'},
 'coo':{'ticket.create','knowledge.view','asset.view','reports.view'},
 'ceo':{'ticket.create','knowledge.view','asset.view','reports.view'},
 'board_of_directors':{'ticket.create','knowledge.view','reports.view'},
}
def clearance_schema(c):
 c.execute("CREATE TABLE IF NOT EXISTS asset_user_assignments(tenant_id INTEGER NOT NULL,asset_id INTEGER NOT NULL,user_id INTEGER NOT NULL,assigned_at TEXT NOT NULL,PRIMARY KEY(tenant_id,asset_id))")
 c.execute("CREATE TABLE IF NOT EXISTS reporting_clearance(tenant_id INTEGER NOT NULL,manager_id INTEGER NOT NULL,subordinate_id INTEGER NOT NULL,active INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL,PRIMARY KEY(tenant_id,manager_id,subordinate_id))")
def asset_visible(c,u,aid):
 tid=u['tenant_id'];uid=u['id'];role=u['role']
 if not c.execute('SELECT 1 FROM assets WHERE tenant_id=? AND id=?',(tid,aid)).fetchone():return False
 if role=='admin':return True
 if role=='agent':
  row=c.execute('SELECT allowed FROM user_permissions WHERE tenant_id=? AND user_id=? AND permission=?',(tid,uid,'asset.view')).fetchone()
  return not row or bool(row['allowed'])
 clearance_schema(c)
 if c.execute('SELECT 1 FROM asset_user_assignments WHERE tenant_id=? AND asset_id=? AND user_id=?',(tid,aid,uid)).fetchone():return True
 if role in ('supervisor','hod','branch_manager'):
  return bool(c.execute('SELECT 1 FROM asset_user_assignments a JOIN reporting_clearance r ON r.tenant_id=a.tenant_id AND r.subordinate_id=a.user_id AND r.active=1 WHERE a.tenant_id=? AND a.asset_id=? AND r.manager_id=?',(tid,aid,uid)).fetchone())
 return False

# GENZ_V1217_PHASE3: ticket resolution and satisfaction

def ticket_lifecycle_schema(c):
 c.execute("CREATE TABLE IF NOT EXISTS ticket_resolutions(tenant_id INTEGER NOT NULL,ticket_id INTEGER NOT NULL,resolved_at TEXT NOT NULL,resolved_by INTEGER,closed_at TEXT,PRIMARY KEY(tenant_id,ticket_id))")
 c.execute("CREATE TABLE IF NOT EXISTS ticket_ratings(tenant_id INTEGER NOT NULL,ticket_id INTEGER NOT NULL,requester_id INTEGER NOT NULL,agent_id INTEGER NOT NULL,stars INTEGER NOT NULL CHECK(stars BETWEEN 1 AND 5),comment TEXT,created_at TEXT NOT NULL,PRIMARY KEY(tenant_id,ticket_id))")
def ticket_close_scan(c,tid):
 ticket_lifecycle_schema(c)
 threshold=(datetime.now(timezone.utc)-timedelta(hours=12)).isoformat(timespec='seconds')
 rows=c.execute("SELECT r.ticket_id,t.requester_id FROM ticket_resolutions r JOIN tickets t ON t.id=r.ticket_id AND t.tenant_id=r.tenant_id WHERE r.tenant_id=? AND r.closed_at IS NULL AND r.resolved_at<=? AND t.status='Resolved'",(tid,threshold)).fetchall()
 for r in rows:
  stamp=now()
  result=c.execute("UPDATE tickets SET status='Closed',updated_at=? WHERE id=? AND tenant_id=? AND status='Resolved'",(stamp,r['ticket_id'],tid))
  if result.rowcount:
   c.execute('UPDATE ticket_resolutions SET closed_at=? WHERE tenant_id=? AND ticket_id=? AND closed_at IS NULL',(stamp,tid,r['ticket_id']))
   c.execute('INSERT INTO audit(tenant_id,actor_id,action,object_type,object_id,at) VALUES(?,?,?,?,?,?)',(tid,r['requester_id'],'auto_close_12h','ticket',r['ticket_id'],stamp))
   c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(tid,r['requester_id'],'Ticket #'+str(r['ticket_id'])+' automatically closed 12 hours after resolution',stamp,'/tickets/'+str(r['ticket_id'])))
 return len(rows)

def bulk_history_schema(c):
 c.execute("CREATE TABLE IF NOT EXISTS ticket_bulk_batches(id INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id INTEGER NOT NULL,actor_id INTEGER NOT NULL,action TEXT NOT NULL,parameters_json TEXT NOT NULL,selected_json TEXT NOT NULL,succeeded_json TEXT NOT NULL,skipped_json TEXT NOT NULL,rejected_json TEXT NOT NULL,created_at TEXT NOT NULL)")
 c.execute("CREATE INDEX IF NOT EXISTS idx_ticket_bulk_batches_tenant ON ticket_bulk_batches(tenant_id,id)")
def sla_pause_schema(c):
 c.execute("CREATE TABLE IF NOT EXISTS sla_pause_intervals(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,ticket_id INTEGER NOT NULL,exception_id INTEGER NOT NULL,started_at TEXT NOT NULL,started_by INTEGER NOT NULL,ended_at TEXT,ended_by INTEGER,reason TEXT NOT NULL)")
 c.execute("CREATE INDEX IF NOT EXISTS idx_sla_pause_tenant_ticket ON sla_pause_intervals(tenant_id,ticket_id,id)")
 c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_sla_pause_one_active ON sla_pause_intervals(tenant_id,ticket_id) WHERE ended_at IS NULL")

def sla_exception_schema(c):
 c.execute("CREATE TABLE IF NOT EXISTS sla_exception_requests(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,ticket_id INTEGER NOT NULL,requested_by INTEGER NOT NULL,reason TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'Pending',requested_at TEXT NOT NULL,decided_by INTEGER,decided_at TEXT,decision_reason TEXT)")
 c.execute("CREATE INDEX IF NOT EXISTS idx_sla_exception_tenant_ticket ON sla_exception_requests(tenant_id,ticket_id,id)")

def ticket_resolution_history_schema(c):
 c.execute("CREATE TABLE IF NOT EXISTS ticket_resolution_history(id INTEGER PRIMARY KEY,tenant_id INTEGER NOT NULL,ticket_id INTEGER NOT NULL,event_type TEXT NOT NULL,event_at TEXT NOT NULL,actor_id INTEGER,reason TEXT,previous_resolved_at TEXT)")
 c.execute("CREATE INDEX IF NOT EXISTS idx_ticket_resolution_history_tenant_ticket ON ticket_resolution_history(tenant_id,ticket_id,id)")

def service_sla_schema(c):
 c.execute("CREATE TABLE IF NOT EXISTS service_sla_targets(tenant_id INTEGER NOT NULL,service_id INTEGER NOT NULL,priority TEXT NOT NULL,target_hours INTEGER NOT NULL,updated_at TEXT NOT NULL,PRIMARY KEY(tenant_id,service_id,priority))")
 c.execute("CREATE TABLE IF NOT EXISTS ticket_sla_snapshots(tenant_id INTEGER NOT NULL,ticket_id INTEGER NOT NULL,service_id INTEGER,target_hours INTEGER NOT NULL,due_at TEXT NOT NULL,policy_source TEXT NOT NULL,created_at TEXT NOT NULL,PRIMARY KEY(tenant_id,ticket_id))")

def ticket_sla_schema(c):
 c.execute("CREATE TABLE IF NOT EXISTS ticket_sla_policies(tenant_id INTEGER NOT NULL,priority TEXT NOT NULL,warning_hours INTEGER NOT NULL DEFAULT 2,PRIMARY KEY(tenant_id,priority))")
 c.execute("CREATE TABLE IF NOT EXISTS ticket_sla_alerts(tenant_id INTEGER NOT NULL,ticket_id INTEGER NOT NULL,kind TEXT NOT NULL,recipient_id INTEGER NOT NULL,created_at TEXT NOT NULL,PRIMARY KEY(tenant_id,ticket_id,kind,recipient_id))")
def sla_effective_due(c,tenant_id,ticket_id,due_text):
 """Return current effective deadline without rewriting the original SLA snapshot."""
 if not due_text:return None
 due=datetime.fromisoformat(str(due_text).replace('Z','+00:00'))
 if due.tzinfo is None:due=due.replace(tzinfo=timezone.utc)
 sla_pause_schema(c)
 intervals=c.execute('SELECT started_at,ended_at FROM sla_pause_intervals WHERE tenant_id=? AND ticket_id=?',(tenant_id,ticket_id)).fetchall()
 current=datetime.now(timezone.utc)
 for interval in intervals:
  start=datetime.fromisoformat(interval['started_at'].replace('Z','+00:00'))
  end=datetime.fromisoformat(interval['ended_at'].replace('Z','+00:00')) if interval['ended_at'] else current
  if start.tzinfo is None:start=start.replace(tzinfo=timezone.utc)
  if end.tzinfo is None:end=end.replace(tzinfo=timezone.utc)
  if end>start:due+=(end-start)
 return due

def ticket_sla_scan(c,tid):
 ticket_sla_schema(c)
 sla_pause_schema(c)
 current=datetime.now(timezone.utc);created=0
 rows=c.execute("SELECT id,title,priority,due_at,assignee_id,requester_id FROM tickets WHERE tenant_id=? AND status NOT IN ('Resolved','Closed') AND due_at IS NOT NULL",(tid,)).fetchall()
 for r in rows:
  if c.execute('SELECT 1 FROM sla_pause_intervals WHERE tenant_id=? AND ticket_id=? AND ended_at IS NULL',(tid,r['id'])).fetchone():continue
  try:
   due=sla_effective_due(c,tid,r['id'],r['due_at'])
   if due.tzinfo is None:due=due.replace(tzinfo=timezone.utc)
  except (ValueError,TypeError):continue
  hours=(due-current).total_seconds()/3600
  policy=c.execute('SELECT warning_hours FROM ticket_sla_policies WHERE tenant_id=? AND priority=?',(tid,r['priority'])).fetchone()
  warning=policy['warning_hours'] if policy else 2
  kind='breached' if hours<0 else 'approaching' if hours<=warning else None
  if not kind:continue
  recipients=set()
  if r['assignee_id']:recipients.add(r['assignee_id'])
  if kind=='breached' and r['assignee_id']:
   clearance_schema(c)
   recipients.update(x['manager_id'] for x in c.execute('SELECT manager_id FROM reporting_clearance WHERE tenant_id=? AND subordinate_id=? AND active=1',(tid,r['assignee_id'])).fetchall())
  if kind=='breached':
   recipients.update(x['id'] for x in c.execute("SELECT id FROM users WHERE tenant_id=? AND role='admin' AND active=1",(tid,)).fetchall())
  for uid in recipients:
   if not c.execute('SELECT 1 FROM users WHERE tenant_id=? AND id=? AND active=1',(tid,uid)).fetchone():continue
   added=c.execute('INSERT INTO ticket_sla_alerts(tenant_id,ticket_id,kind,recipient_id,created_at) VALUES(?,?,?,?,?) ON CONFLICT(tenant_id,ticket_id,kind,recipient_id) DO NOTHING',(tid,r['id'],kind,uid,now()))
   if added.rowcount:
    c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(tid,uid,'Ticket #'+str(r['id'])+' SLA '+kind+': '+r['title'],now(),'/tickets/'+str(r['id'])))
    created+=1
 return created
class H(BaseHTTPRequestHandler):
 def log_message(self,*a):pass
 def send(self,body,status=200,ctype='text/html; charset=utf-8',headers=None):
  if status>=400 and isinstance(body,str) and ctype.startswith('text/html'):
   body = ("<!doctype html><html><meta charset=\"utf-8\"><title>Genz ITSM - Action not completed</title>"
           "<main><h1>Action not completed</h1><div role=\"alert\">" + __import__("html").escape(str(body)) + "</div>"
           "<p><button type=\"button\" onclick=\"history.back()\">Return to previous page</button> "
           "<a href=\"/\">Dashboard</a></p></main></html>")
  self.send_response(status);self.send_header('Content-Type',ctype);self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Content-Security-Policy',"default-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
  for k,v in (headers or []):self.send_header(k,v)
  self.end_headers();self.wfile.write(body.encode() if isinstance(body,str) else body)
 def redirect(self,path,headers=None):self.send('',303,headers=[('Location',path)]+(headers or []))
 def page(self,title,body,u=None):
  _ck=SimpleCookie()
  try:_ck.load(self.headers.get('Cookie',''))
  except Exception:pass
  _theme=_ck.get('genz-theme').value if _ck.get('genz-theme') else 'default'
  if _theme not in ('default','green','dark'):_theme='default'
  nav=(f'<nav><a href="/">Dashboard</a><details><summary>Tickets</summary><div class="asset-submenu"><a href="/tickets">Ticket Register</a><a href="/tickets/bulk">Bulk Ticket Management</a><a href="/tickets/new">New Ticket</a><a href="/approvals">Ticket Approvals</a><a href="/approval-performance">Approval Performance</a><a href="/approval-delegations">Delegations</a><a href="/assignment-groups">Assignment Groups</a><a href="/fulfilment">Fulfilment</a></div></details><details><summary>Asset Registry</summary><div class="asset-submenu"><a href="/assets">Asset Register</a><a href="/asset-approvals">Asset Approvals</a><a href="/change-requests">Asset Changes</a><a href="/inventory-import">Inventory Import</a><a href="/asset-duplicates">Duplicate Review</a><a href="/serial-corrections">Serial Corrections</a></div></details><details><summary>Reports</summary><div class="asset-submenu"><a href="/reports">Organisation Reports</a><a href="/my-reports">My Reports</a><a href="/agent-performance">Agent Performance</a><a href="/ticket-sla">Ticket SLA Monitoring</a></div></details><details class="settings-menu"><summary>Administration Settings</summary><div class="asset-submenu"><a href="/settings">Organization Settings</a><a href="/users">Users</a><a href="/password-reset-requests">Password Reset Requests</a><a href="/canned">Canned Responses</a><a href="/directory">Directory</a><a href="/audit-logs">Audit Logs</a><a href="/api-tokens">API Tokens</a><a href="/webhooks">Webhooks</a><a href="/mfa/setup">Two-factor (MFA)</a></div></details><details><summary>Self Service</summary><div class="asset-submenu"><a href="/self-service">Self-Service Centre</a><a href="/catalogue">Service Requests</a><a href="/activity">Recent Activity</a><a href="/catalogue">Services</a><a href="/knowledge">Knowledge Base</a><a href="/knowledge/improvements">Knowledge Improvements</a></div></details><a href="/notification-actions">Action Centre</a><a href="/notifications">Notifications</a><a href="/tickets/new">Create New Ticket</a><a href="/global-search">Search</a><label style="color:#fff;font-size:13px">Theme <select id="genz-theme" aria-label="Site theme" style="width:auto;padding:4px 6px"><option value="default">Default</option><option value="green">Green</option><option value="dark">Dark</option></select></label><a href="/logout">Logout</a></nav>' if u else '')
  if u:
   with conn() as nc:unread=nc.execute('SELECT count(*) FROM notifications WHERE tenant_id=? AND user_id=? AND read_at IS NULL',(u['tenant_id'],u['id'])).fetchone()[0]
   nav=nav.replace('<a href="/notifications">Notifications</a>',f'<a href="/notifications">🔔 Notifications ({unread})</a>')
  self.send('<!doctype html><html lang="'+esc(os.environ.get('GENZ_DEFAULT_LANGUAGE','en')[:2].lower())+'"'+(f' data-theme="{_theme}"' if _theme!='default' else '')+'><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+esc(title)+' | Genz ITSM</title><link rel="icon" type="image/png" href="/genz-logo.png">'+CSS+'<style>.genz-brand{display:inline-flex;align-items:center;max-width:145px}.genz-brand img{max-width:100%;height:54px;object-fit:contain;transition:transform .2s ease}.genz-brand:hover img,.genz-brand:focus-visible img{transform:scale(1.12)}nav details{display:inline-block;position:relative;margin-left:12px}nav summary{cursor:pointer;color:white}nav details .asset-submenu{position:absolute;top:100%;left:0;background:#142b52;padding:10px;min-width:180px;z-index:5;box-shadow:0 3px 10px #0004}nav details .asset-submenu a{display:block;margin:8px 0;white-space:nowrap}</style><header><a class="genz-brand" href="/" aria-label="Genz ITSM home"><img src="/genz-logo.png" alt="Genz Technology Centre logo"></a>'+nav+'</header><main><h1>'+esc(title)+'</h1>'+body+'<p><button type="button" onclick="if(history.length>1)history.back();else location.assign(\'/\')">Return to previous page</button></p></main><script>var _ts=document.getElementById("genz-theme");if(_ts){_ts.value=document.documentElement.dataset.theme||"default";_ts.addEventListener("change",function(){document.documentElement.dataset.theme=this.value;document.cookie="genz-theme="+this.value+";path=/;max-age=31536000;SameSite=Lax";});}</script></html>')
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
  return {k:(v if k in ('grant','selected','recipient') else v[-1]) for k,v in urllib.parse.parse_qs(data.decode(),keep_blank_values=True).items()}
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
  return permission in ROLE_DEFAULTS.get(u['role'],set())
 def _api_json(self,obj,status=200):
  return self.send(json.dumps(obj),status,ctype='application/json')
 def _api_auth(self,write=False):
  hdr=self.headers.get('Authorization','') or ''
  if not hdr.startswith('Bearer '):self._api_json({'error':'Missing bearer token'},401);return None
  digest=hashlib.sha256(hdr[7:].strip().encode()).hexdigest();tid=locate_token_tenant('api_tokens',digest)
  if not tid:self._api_json({'error':'Invalid token'},401);return None
  with conn() as c:
   row=c.execute('SELECT * FROM api_tokens WHERE token_hash=? AND tenant_id=?',(digest,tid)).fetchone()
   if not row or row['revoked_at']:self._api_json({'error':'Invalid token'},401);return None
   if write and row['scopes']!='write':self._api_json({'error':'Token scope is read-only'},403);return None
   usr=c.execute('SELECT * FROM users WHERE id=? AND tenant_id=? AND active=1',(row['user_id'],tid)).fetchone()
   if not usr:self._api_json({'error':'Token user unavailable'},401);return None
   c.execute('UPDATE api_tokens SET last_used_at=? WHERE id=?',(now(),row['id']))
  self._api_token=row;self._api_user=usr;return row
 def _api_get(self,path,q):
  if path.path=='/api/v1/health':return self._api_json({'ok':True,'service':'genz-itsm','version':'1.6'})
  if not self._api_auth():return
  t=self._api_user['tenant_id'];u=self._api_user;parts=[x for x in path.path.split('/') if x]
  with conn() as c:
   if path.path=='/api/v1/me':
    code=''
    try:code=c.execute('SELECT name FROM tenants WHERE id=?',(t,)).fetchone()[0]
    except Exception:pass
    return self._api_json({'user':{'id':u['id'],'username':u['username'],'role':u['role']},'tenant_code':code,'tenant_id':t,'scopes':self._api_token['scopes']})
   if path.path=='/api/v1':
    return self._api_json({'endpoints':['GET /api/v1/health','GET /api/v1/me','GET/POST /api/v1/tickets','GET/PATCH /api/v1/tickets/{id}','GET/POST /api/v1/assets','GET /api/v1/assets/{id}']})
   if len(parts)>=3 and parts[2]=='tickets':
    if len(parts)==3:
     status=q.get('status',[''])[0];term=q.get('q',[''])[0][:100]
     try:limit=max(1,min(200,int(q.get('limit',['50'])[0])))
     except Exception:limit=50
     try:offset=max(0,int(q.get('offset',['0'])[0]))
     except Exception:offset=0
     sql='SELECT * FROM tickets WHERE tenant_id=?';args=[t]
     if u['role']=='requester':sql+=' AND requester_id=?';args.append(u['id'])
     if status=='Open':sql+=" AND status NOT IN ('Resolved','Closed')"
     elif status in ('New','In Progress','Pending','Resolved','Closed'):sql+=' AND status=?';args.append(status)
     if term:sql+=' AND (title LIKE ? OR description LIKE ?)';args.extend(['%'+term+'%']*2)
     total=c.execute('SELECT count(*) FROM ('+sql+')',args).fetchone()[0]
     rows=c.execute(sql+' ORDER BY id DESC LIMIT ? OFFSET ?',args+[limit,offset]).fetchall()
     return self._api_json({'data':[dict(r) for r in rows],'total':total,'limit':limit,'offset':offset})
    if len(parts)==4 and parts[3].isdigit():
     r=c.execute('SELECT * FROM tickets WHERE id=? AND tenant_id=?',(int(parts[3]),t)).fetchone()
     if not r or (u['role']=='requester' and r['requester_id']!=u['id']):return self._api_json({'error':'Ticket not found'},404)
     com=c.execute('SELECT id,author_id,body,internal,created_at FROM comments WHERE ticket_id=? ORDER BY id',(r['id'],)).fetchall()
     if u['role']=='requester':com=[x for x in com if not x['internal']]
     return self._api_json({'ticket':dict(r),'comments':[dict(x) for x in com]})
   if len(parts)>=3 and parts[2]=='assets':
    if len(parts)==3:
     try:limit=max(1,min(200,int(q.get('limit',['50'])[0])))
     except Exception:limit=50
     try:offset=max(0,int(q.get('offset',['0'])[0]))
     except Exception:offset=0
     total=c.execute('SELECT count(*) FROM assets WHERE tenant_id=?',(t,)).fetchone()[0]
     rows=c.execute('SELECT * FROM assets WHERE tenant_id=? ORDER BY id DESC LIMIT ? OFFSET ?',(t,limit,offset)).fetchall()
     return self._api_json({'data':[dict(r) for r in rows],'total':total,'limit':limit,'offset':offset})
    if len(parts)==4 and parts[3].isdigit():
     r=c.execute('SELECT * FROM assets WHERE id=? AND tenant_id=?',(int(parts[3]),t)).fetchone()
     if not r:return self._api_json({'error':'Asset not found'},404)
     return self._api_json({'asset':dict(r)})
  return self._api_json({'error':'Not found'},404)
 def _api_post(self,path):
  pp=path.path if hasattr(path,'path') else str(path);parts=[x for x in pp.split('/') if x]
  n=int(self.headers.get('Content-Length','0'))
  if n<0 or n>1000000:return self._api_json({'error':'Request too large'},413)
  raw=self.rfile.read(n) if n else b''
  if not self._api_auth(write=True):return
  try:payload=json.loads(raw.decode() or '{}')
  except Exception:return self._api_json({'error':'Invalid JSON body'},400)
  if not isinstance(payload,dict):return self._api_json({'error':'JSON object expected'},400)
  t=self._api_user['tenant_id'];u=self._api_user
  with conn() as c:
   if pp=='/api/v1/tickets':
    title=str(payload.get('title') or '').strip()[:160]
    if not title:return self._api_json({'error':'Title required'},400)
    priority=payload.get('priority','Medium');priority=priority if priority in ('Low','Medium','High','Critical') else 'Medium'
    cat=str(payload.get('category') or 'General');cat=cat if cat in pack_categories(tenant_industry(c,t)) else 'General'
    asset=payload.get('asset_id') or None
    if asset and not c.execute("SELECT 1 FROM assets WHERE id=? AND tenant_id=? AND status='Active'",(asset,t)).fetchone():return self._api_json({'error':'Asset not found or not active'},400)
    target_hours=industry_pack(tenant_industry(c,t))['sla_hours'][priority];due=(datetime.now(timezone.utc)+timedelta(hours=target_hours)).isoformat(timespec='seconds')
    tid_new=c.execute('INSERT INTO tickets(tenant_id,title,description,category,priority,status,requester_id,asset_id,created_at,updated_at,due_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)',(t,title,str(payload.get('description') or '')[:4000],cat,priority,'New',u['id'],asset,now(),now(),due)).lastrowid
    service_sla_schema(c);c.execute('INSERT INTO ticket_sla_snapshots(tenant_id,ticket_id,service_id,target_hours,due_at,policy_source,created_at) VALUES(?,?,?,?,?,?,?)',(t,tid_new,None,target_hours,due,'default',now()))
    emit_event(c,t,'ticket.created',{'event':'ticket.created','ticket_id':tid_new,'title':title,'priority':priority,'status':'New','requester_id':u['id']})
    self.audit_change(c,u,'create_api','ticket',tid_new,{},{'title':title,'priority':priority,'category':cat})
    return self._api_json({'ticket':dict(c.execute('SELECT * FROM tickets WHERE id=?',(tid_new,)).fetchone())},201)
   if len(parts)==4 and parts[2]=='tickets' and parts[3].isdigit() and self.command=='PATCH':
    if u['role']=='requester':return self._api_json({'error':'Requester tokens cannot update tickets'},403)
    r=c.execute('SELECT * FROM tickets WHERE id=? AND tenant_id=?',(int(parts[3]),t)).fetchone()
    if not r:return self._api_json({'error':'Ticket not found'},404)
    status=payload.get('status',r['status'])
    if status not in ('New','In Progress','Pending','Resolved','Closed'):return self._api_json({'error':'Invalid status'},400)
    assignee=payload.get('assignee_id',r['assignee_id'])
    if assignee and not c.execute("SELECT 1 FROM users WHERE id=? AND tenant_id=? AND role IN ('admin','agent') AND active=1",(assignee,t)).fetchone():return self._api_json({'error':'Invalid assignee'},400)
    c.execute('UPDATE tickets SET status=?,assignee_id=?,updated_at=? WHERE id=? AND tenant_id=?',(status,assignee,now(),r['id'],t));queue_email(c,t,assignee or r['assignee_id'],'Genz ITSM: Ticket #'+str(r['id'])+' is '+status,'Ticket #'+str(r['id'])+' status changed to '+status+'. Sign in to Genz ITSM to view it.')
    emit_event(c,t,'ticket.updated',{'event':'ticket.updated','ticket_id':r['id'],'status':status,'assignee_id':assignee})
    self.audit_change(c,u,'update_api','ticket',r['id'],{'status':r['status']},{'status':status,'assignee_id':assignee})
    return self._api_json({'ticket':dict(c.execute('SELECT * FROM tickets WHERE id=?',(r['id'],)).fetchone())})
   if pp=='/api/v1/assets':
    tag=str(payload.get('tag') or '').strip()[:40];name=str(payload.get('name') or '').strip()[:160];kind=str(payload.get('kind') or '');location=str(payload.get('location') or '');serial=str(payload.get('serial_number') or '').strip()[:100];condition=str(payload.get('condition') or 'Good')
    if not tag or not name:return self._api_json({'error':'Tag and name required'},400)
    if condition not in ('New','Good','Fair','Poor'):return self._api_json({'error':'Invalid condition'},400)
    if not c.execute('SELECT 1 FROM asset_types WHERE tenant_id=? AND name=?',(t,kind)).fetchone():return self._api_json({'error':'Invalid asset type'},400)
    if not c.execute('SELECT 1 FROM asset_locations WHERE tenant_id=? AND name=?',(t,location)).fetchone():return self._api_json({'error':'Invalid location'},400)
    _lm=plan_limit_message(c,t,'assets')
    if _lm:return self._api_json({'error':_lm},403)
    if serial and c.execute("SELECT 1 FROM assets WHERE tenant_id=? AND lower(trim(serial_number))=lower(?)",(t,serial)).fetchone():return self._api_json({'error':'Serial number already registered'},409)
    setting=c.execute('SELECT approval_required FROM organization_settings WHERE tenant_id=?',(t,)).fetchone();pending=bool(setting and setting['approval_required'])
    try:aid=c.execute('INSERT INTO assets(tenant_id,tag,name,kind,location,status,created_by,condition,serial_number) VALUES(?,?,?,?,?,?,?,?,?)',(t,tag,name,kind,location,'Pending Approval' if pending else 'Available',u['id'],condition,serial)).lastrowid
    except DB_ERRORS:return self._api_json({'error':'Asset tag already exists'},409)
    if pending:c.execute('INSERT INTO asset_approvals(tenant_id,asset_id,requested_by,created_at) VALUES(?,?,?,?)',(t,aid,u['id'],now()))
    emit_event(c,t,'asset.created',{'event':'asset.created','asset_id':aid,'tag':tag,'status':'Pending Approval' if pending else 'Available'})
    self.audit_change(c,u,'create_api','asset',aid,{},{'tag':tag,'name':name})
    return self._api_json({'asset':dict(c.execute('SELECT * FROM assets WHERE id=?',(aid,)).fetchone())},201)
  return self._api_json({'error':'Not found'},404)
 def do_PATCH(self):
  return self._api_post(urllib.parse.urlparse(self.path))
 def do_GET(self):
  clear_tenant_context()
  path=urllib.parse.urlparse(self.path);q=urllib.parse.parse_qs(path.query);u=self.user()
  if path.path=='/genz-logo.png':
   return self.send(Path(__file__).with_name('genz_logo.png').read_bytes(),ctype='image/png')
  if path.path=='/healthz':return self.send('ok',200,ctype='text/plain')
  if path.path.startswith('/api/v1/'):return self._api_get(path,q)
  if path.path=='/tenant-activate':
   token=q.get('token',[''])[0]
   digest=hashlib.sha256(token.encode()).hexdigest()
   locate_token_tenant('tenant_invitations',digest)
   with conn() as c:r=c.execute('SELECT id FROM tenant_invitations WHERE token_hash=? AND used_at IS NULL AND expires_at>?',(digest,int(time.time()))).fetchone()
   if not r:return self.page('Invitation expired','<div class="card"><p>Invitation is invalid or expired. Contact your platform administrator.</p></div>')
   return self.page('Activate tenant administrator','<div class="card" style="max-width:520px"><h2>Set your administrator password</h2><form method="post" action="/tenant-activate"><input type="hidden" name="token" value="'+esc(token)+'"><label>New password (12 characters minimum)</label><input type="password" name="password" minlength="12" required><label>Confirm password</label><input type="password" name="confirm" minlength="12" required><button>Activate account</button></form></div>')
  if path.path=='/signup':
   if not signup_enabled():return self.page('Registration closed','<div class="card"><p>Self-serve registration is currently closed. Contact Genz Technology Centre to open an organization workspace.</p></div>')
   _plans=options([(x,x+(' - free 14-day trial' if x=='Trial' else ' - $'+str(PLAN_PRICES_CENTS[x]//100)+'/month')) for x in PLAN_PRICES_CENTS])
   _inds=options([(x,x) for x in SIGNUP_INDUSTRIES])
   body='<div class="card" style="max-width:560px;margin:40px auto"><h2>Create your organization</h2><p class="muted">Trial workspaces activate immediately. Paid plans continue to secure Stripe checkout and activate after payment confirmation.</p><form method="post" action="/signup"><label>Organization name</label><input name="name" required maxlength="120"><label>Organization code (used at sign-in)</label><input name="code" required maxlength="40" placeholder="e.g. acme-ltd"><label>Industry</label><select name="industry">'+_inds+'</select><label>Plan</label><select name="plan">'+_plans+'</select><label>Administrator username</label><input name="admin" required maxlength="50" autocomplete="username"><label>Administrator email</label><input type="email" name="email" required maxlength="254"><p><button>Create workspace</button></p></form><p><a href="/login">Return to sign in</a></p></div>'
   return self.page('Create your organization',body)
  if path.path=='/signup/success':
   return self.page('Payment received','<div class="card"><p>Thank you - your payment is being confirmed. Your administrator invitation email will arrive shortly; activation completes as soon as Stripe confirms the payment.</p><p><a href="/login">Go to sign in</a></p></div>')
  if path.path=='/forgot-password':
   body='<div class="card" style="max-width:470px;margin:48px auto"><h2>Reset your password</h2><p>Submit a request to your organization administrator. For security, your administrator will verify your identity before resetting your password.</p><form method="post" action="/forgot-password"><label>Organization code</label><input name="tenant" required maxlength="40" placeholder="e.g. acme-ltd"><label>Username</label><input name="username" required maxlength="50" autocomplete="username"><p><button>Request password reset</button></p></form><p><a href="/login">Return to sign in</a></p></div>'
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
   body{background:radial-gradient(circle at 10% 10%,#284f89 0%,transparent 38%),linear-gradient(135deg,#0b1428,#183054 55%,#0c162a);min-height:100vh}
   header{display:none}main{max-width:1050px;margin:0 auto;padding:clamp(24px,5vw,70px) 20px}main>h1{display:none}
   .genz-login-shell{display:grid;grid-template-columns:1.1fr 0.9fr;min-height:560px;background:#fff;border-radius:24px;overflow:hidden;box-shadow:0 28px 80px #0006}
   .genz-login-hero{background:linear-gradient(145deg,#172c4e,#0c172a);color:white;padding:48px;display:flex;flex-direction:column;justify-content:center;position:relative}
   .genz-login-hero:after{content:'';position:absolute;right:-70px;bottom:-100px;width:280px;height:280px;border-radius:50%;background:#00d5ff1a;pointer-events:none}
   .genz-login-logo{display:block;width:min(100%,370px);height:auto;transition:transform .25s ease;filter:drop-shadow(0 10px 22px #0007)}
   .genz-login-logo:hover{transform:scale(1.05)}.genz-login-hero h2{font-size:clamp(26px,3vw,38px);line-height:1.18;margin:26px 0 12px;color:#fff}
   .genz-login-hero p{color:#2c5d96;line-height:1.7}.genz-login-panel{padding:clamp(28px,4vw,60px);display:flex;flex-direction:column;justify-content:center}
   .genz-login-panel h2{font-size:30px;margin:0 0 6px}.genz-login-panel p{color:#52637b;margin:0 0 22px}
   .genz-login-panel input,.genz-login-panel select{width:100%;height:46px;background:#2c5396}
   .genz-login-panel input:focus,.genz-login-panel select:focus{outline:2px solid #2c6396;outline-offset:2px}
   .genz-login-panel button{width:100%;padding:14px;margin-top:16px;background:linear-gradient(90deg,#2c5996,#2c7996);font-weight:700;font-size:16px}
   .genz-login-panel .login-note{font-size:12px;text-align:center;margin-top:18px}
   @media(max-width:720px){.genz-login-shell{grid-template-columns:1fr}.genz-login-hero{padding:26px}.genz-login-logo{width:220px}.genz-login-hero h2{font-size:25px;margin:10px 0 5px}.genz-login-panel{padding:30px}}
   @media(prefers-reduced-motion:reduce){.genz-login-logo{transition:none}}
   </style>"""
   _ls=locale_strings(q.get('lang',[''])[0] or os.environ.get('GENZ_DEFAULT_LANGUAGE','en'))
   body=login_css+'<div class="genz-login-shell"><section class="genz-login-hero"><a href="/" aria-label="Genz ITSM home"><img class="genz-login-logo" src="/genz-logo.png" alt="Genz Technology Centre logo"></a><h2>Smarter IT service management.</h2><p>Manage service requests, assets, approvals and knowledge securely in one place.</p></section><section class="genz-login-panel"><h2>'+esc(_ls['welcome_back'])+'</h2><p>'+esc(_ls['signin_sub'])+'</p><form method="post" action="/login"><label for="login-tenant">'+esc(_ls['org_code'])+'</label><input id="login-tenant" name="tenant" required maxlength="40" placeholder="e.g. acme-ltd" autocomplete="organization"><label for="login-user">'+esc(_ls['username'])+'</label><input id="login-user" name="username" autocomplete="username" required maxlength="50"><label for="login-password">'+esc(_ls['password'])+'</label><input id="login-password" type="password" name="password" autocomplete="current-password" required><button type="submit">'+esc(_ls['signin'])+'</button></form><p style="text-align:right;margin-top:14px"><a href="/forgot-password">'+esc(_ls['forgot'])+'</a></p><p style="text-align:center;margin-top:10px">'+esc(_ls['new_org'])+' <a href="/signup">'+esc(_ls['signup'])+'</a></p><p class="login-note">Authorized users only · Genz Universal ITSM</p></section></div>'
   return self.page('Sign in',body)
  t=u['tenant_id'];role=u['role']
  with conn() as c:
   if path.path=='/':
    org_row=c.execute('SELECT name FROM tenants WHERE id=?',(t,)).fetchone()
    org_code=org_row['name'] if org_row else 'Unknown organization'
    setting=c.execute('SELECT display_name FROM organization_settings WHERE tenant_id=?',(t,)).fetchone()
    org_name=setting['display_name'] if setting else org_code
    rows=c.execute('SELECT status,count(*) n FROM tickets WHERE tenant_id=?'+(' AND requester_id=?' if role=='requester' else '')+' GROUP BY status',(t,u['id']) if role=='requester' else (t,)).fetchall();counts={r['status']:r['n'] for r in rows};assets=c.execute('SELECT count(*) FROM assets WHERE tenant_id=?',(t,)).fetchone()[0] if role in ('admin','agent') else 0
    announcement_seed(c,t)
    _ann=c.execute('SELECT a.id,a.title FROM announcements a JOIN announcement_lifecycle l ON l.announcement_id=a.id AND l.tenant_id=a.tenant_id LEFT JOIN announcement_reads r ON r.announcement_id=a.id AND r.user_id=? WHERE a.tenant_id=? AND r.user_id IS NULL AND l.active=1 AND l.starts_at<=? AND l.expires_at>? ORDER BY a.id DESC LIMIT 1',(u['id'],t,now(),now())).fetchone()
    banner_html=('<div class="card"><b>Announcement:</b> '+esc(_ann['title'])+' <a href="/announcements">Read</a></div>') if _ann else ''
    quick_widgets='<div class="grid"><a class="card widget-link" href="/knowledge"><h3>Knowledge Base</h3><p>Find help articles</p></a><a class="card widget-link" href="/announcements"><h3>Announcements</h3><p>Organisation updates</p></a><a class="card widget-link" href="/activity"><h3>My Recent Activity</h3><p>My actions and changes</p></a></div>'
    if role=='requester':
     mine=c.execute("SELECT count(*) total, sum(CASE WHEN status IN ('Resolved','Closed') THEN 1 ELSE 0 END) resolved FROM tickets WHERE tenant_id=? AND requester_id=?",(t,u['id'])).fetchone()
     waiting=c.execute("SELECT count(*) FROM approvals a JOIN tickets k ON k.id=a.ticket_id AND k.tenant_id=a.tenant_id WHERE a.tenant_id=? AND k.requester_id=? AND a.state='Pending'",(t,u['id'])).fetchone()[0]
     unread=c.execute('SELECT count(*) FROM notifications WHERE tenant_id=? AND user_id=? AND read_at IS NULL',(t,u['id'])).fetchone()[0]
     tiles=[('My requests',mine['total'] or 0,'/tickets'),('Awaiting approval',waiting,'/tickets?status=Pending'),('Resolved requests',mine['resolved'] or 0,'/tickets?status=Resolved'),('My unread notifications',unread,'/notifications?view=unread')]
     content='<div class="card"><h2>'+esc(locale_strings(tenant_locale(c,t)['language'])['welcome'])+', '+esc(u['username'])+'</h2><p>Organisation: '+esc(org_name)+'</p></div>'+banner_html+quick_widgets+'<div class="grid">'+''.join('<a class="card widget-link" href="'+link+'"><h3>'+esc(label)+'</h3><div class="metric">'+str(count)+'</div></a>' for label,count,link in tiles)+'</div><div class="card"><a class="btn" href="/catalogue">Request a service</a> <a class="btn" href="/tickets/new">Create new ticket</a> <a class="btn" href="/global-search">Search</a> <a class="btn" href="/activity">Recent Activity</a> <a class="btn" href="/my-reports">My Reports</a> <a href="/tickets">My tickets</a></div>'
     return self.page('My service dashboard',content,u)
    return self.page('Service dashboard',f'<p>Signed in as <b>{esc(u["username"])}</b> ({esc(role)}) · {esc(org_name)}</p>{banner_html}{quick_widgets}<div class="dash-actions"><a href="/global-search">⌕ Search</a><a href="/tickets/new">＋ Create</a><a href="/activity">Recent Activity</a><a href="/my-reports">My Reports</a><a href="/catalogue">Service Requests</a><a href="/announcements">Announcements</a><span class="muted">Visible to: '+('Only me' if role=='requester' else 'My organization')+'</span></div><div class="grid">'+''.join(f'<a class="card widget-link" href="{link}"><div class="muted">{esc(k)}</div><div class="metric">{v}</div><div class="hint">View details →</div></a>' for k,v,link in [('Total tickets',sum(counts.values()),'/tickets'),('Open',sum(v for k,v in counts.items() if k not in ['Closed','Resolved']),'/tickets?status=Open'),('Resolved',counts.get('Resolved',0),'/tickets?status=Resolved'),('Assets',assets,'/assets')])+'</div>'+dashboard_extra(c,u)+'<div class="card"><h2>Quick actions</h2><a class="btn" href="/tickets/new">Create ticket</a> <a class="btn" href="/tickets">View tickets</a> <a class="btn" href="/global-search">Search</a> <a class="btn" href="/my-reports">My Reports</a> <a class="btn" href="/catalogue">Service Request</a></div>',u)
   if path.path in ('/my-reports','/my-reports/export'):
    uid=u['id'];typ=q.get('type',['tickets'])[0]
    if typ not in ('tickets','assets','requests','activity'):typ='tickets'
    start=q.get('from',[''])[0][:10];end=q.get('to',[''])[0][:10]
    status=q.get('status',['All'])[0][:40]
    # ISO dates only; compare the date prefix of stored timestamps.
    import re as _report_re
    if start and not _report_re.fullmatch(r'\d{4}-\d{2}-\d{2}',start):return self.send('Invalid start date',400)
    if end and not _report_re.fullmatch(r'\d{4}-\d{2}-\d{2}',end):return self.send('Invalid end date',400)
    if start and end and start>end:return self.send('Start date must precede end date',400)
    if typ in ('tickets','requests'):
     sql='SELECT k.id,k.title,k.status,k.created_at FROM tickets k '
     if typ=='requests':sql+='JOIN service_request_links l ON l.ticket_id=k.id AND l.tenant_id=k.tenant_id '
     sql+='WHERE k.tenant_id=? AND k.requester_id=?';args=[t,uid];datecol='k.created_at'
     if status!='All':sql+=' AND k.status=?';args.append(status)
     columns=['id','title','status','created_at']
    elif typ=='assets':
     sql='SELECT a.id,a.tag,a.name,a.status,a.issue_date FROM assets a JOIN asset_user_assignments x ON x.asset_id=a.id AND x.tenant_id=a.tenant_id WHERE a.tenant_id=? AND x.user_id=?';args=[t,uid];datecol='a.issue_date';columns=['id','tag','name','status','issue_date']
     if status!='All':sql+=' AND a.status=?';args.append(status)
    else:
     sql='SELECT id,action,object_type,object_id,at FROM audit WHERE tenant_id=? AND actor_id=?';args=[t,uid];datecol='at';columns=['id','action','object_type','object_id','at']
     if status!='All':sql+=' AND action=?';args.append(status)
    if start:sql+=' AND substr('+datecol+',1,10)>=?';args.append(start)
    if end:sql+=' AND substr('+datecol+',1,10)<=?';args.append(end)
    sql+=' ORDER BY '+('k.id' if typ in ('tickets','requests') else 'a.id' if typ=='assets' else 'id')+' DESC LIMIT 5000'
    records=c.execute(sql,tuple(args)).fetchall()
    if path.path.endswith('/export'):
     out=io.StringIO();w=csv.writer(out);w.writerow(columns)
     for r in records:w.writerow([r[col] for col in columns])
     data=out.getvalue().encode('utf-8-sig');self.send_response(200);self.send_header('Content-Type','text/csv; charset=utf-8');self.send_header('Content-Disposition','attachment; filename="my_'+typ+'.csv"');self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data);return
    body='<div class="card"><h2>My Reports</h2><p>Reports are restricted to your own records.</p>'
    for kind in ('tickets','requests','assets','activity'):body+='<a class="btn" href="/my-reports?type='+kind+'">'+kind.title()+'</a> '
    body+='<form method="get" action="/my-reports"><input type="hidden" name="type" value="'+typ+'"><label>From</label><input type="date" name="from" value="'+esc(start)+'"><label>To</label><input type="date" name="to" value="'+esc(end)+'"><label>Status or action (All for no filter)</label><input name="status" value="'+esc(status)+'"><button>Apply filters</button></form>'
    from urllib.parse import urlencode as _report_encode
    url='/my-reports/export?'+_report_encode({'type':typ,'from':start,'to':end,'status':status})
    body+='<p><a class="btn" href="'+esc(url)+'">Export filtered CSV</a></p></div><div class="card"><h3>'+typ.title()+' ('+str(len(records))+')</h3><table><tr>'+''.join('<th>'+esc(k)+'</th>' for k in columns)+'</tr>'
    for r in records[:100]:body+='<tr>'+''.join('<td>'+esc(str(r[k] if r[k] is not None else ''))+'</td>' for k in columns)+'</tr>'
    return self.page('My Reports',body+'</table></div>',u)
   if path.path=='/global-search':
    term=q.get('q',[''])[0].strip()[:100]
    body='<div class="card"><form method="get" action="/global-search"><label>Search tickets, services and knowledge</label><input name="q" value="'+esc(term)+'" required><button>Search</button></form></div>'
    if term:
     pattern='%'+term+'%'
     tickets=c.execute('SELECT id,title FROM tickets WHERE tenant_id=? AND (title LIKE ? OR description LIKE ?)'+(' AND requester_id=?' if role=='requester' else '')+' ORDER BY id DESC LIMIT 25',((t,pattern,pattern,u['id']) if role=='requester' else (t,pattern,pattern))).fetchall()
     services=c.execute('SELECT id,service_name FROM service_catalogue WHERE tenant_id=? AND active=1 AND (service_name LIKE ? OR description LIKE ?) LIMIT 25',(t,pattern,pattern)).fetchall()
     knowledge_quality_schema(c)
     articles=c.execute("SELECT id,title FROM knowledge_articles WHERE tenant_id=? AND status='Published' AND (title LIKE ? OR body LIKE ?) AND id NOT IN (SELECT article_id FROM knowledge_archives WHERE tenant_id=?) LIMIT 25",(t,pattern,pattern,t)).fetchall()
     body+='<div class="card"><h3>Tickets</h3>'+''.join('<p><a href="/tickets/'+str(x['id'])+'">'+esc(x['title'])+'</a></p>' for x in tickets)+'</div>'
     body+='<div class="card"><h3>Services</h3>'+''.join('<p><a href="/catalogue/service/'+str(x['id'])+'">'+esc(x['service_name'])+'</a></p>' for x in services)+'</div>'
     body+='<div class="card"><h3>Knowledge</h3>'+''.join('<p><a href="/knowledge/article/'+str(x['id'])+'">'+esc(x['title'])+'</a></p>' for x in articles)+'</div>'
    return self.page('Organisation Search',body,u)
   if path.path=='/activity':
    rows=c.execute('SELECT a.*,u.username FROM audit a JOIN users u ON u.id=a.actor_id AND u.tenant_id=a.tenant_id WHERE a.tenant_id=? AND a.actor_id=? ORDER BY a.id DESC LIMIT 30',(t,u['id'])).fetchall()
    if role=='requester':
     rows=[r for r in rows if r['actor_id']==u['id']]
    return self.page('Recent Activity','<div class="card">'+''.join(f'<p><b>{esc(r["username"])}</b> {esc(r["action"])} {esc(r["object_type"])} #{r["object_id"]} <span class="muted">{esc(r["at"])}</span></p>' for r in rows)+'</div>',u)
   if path.path=='/announcements':
    announcement_seed(c,t)
    manage=self.can(c,u,'announcements.manage')
    if manage:
     rows=c.execute('SELECT a.*,l.starts_at,l.expires_at,l.active FROM announcements a JOIN announcement_lifecycle l ON l.tenant_id=a.tenant_id AND l.announcement_id=a.id WHERE a.tenant_id=? ORDER BY a.id DESC',(t,)).fetchall()
    else:
     rows=c.execute('SELECT a.*,l.starts_at,l.expires_at,l.active FROM announcements a JOIN announcement_lifecycle l ON l.tenant_id=a.tenant_id AND l.announcement_id=a.id WHERE a.tenant_id=? AND l.active=1 AND l.starts_at<=? AND l.expires_at>? ORDER BY a.id DESC',(t,now(),now())).fetchall()
    read_ids={r['announcement_id'] for r in c.execute('SELECT announcement_id FROM announcement_reads WHERE user_id=?',(u['id'],)).fetchall()}
    body='<div class="card"><h2>Organisation announcements</h2></div>'
    for a in rows:
     expired=a['expires_at']<=now()
     body+='<div class="card"><h3>'+esc(a['title'])+'</h3><p>'+esc(a['body'])+'</p><p class="muted">Valid until '+esc(fmt_datetime(a['expires_at'],tenant_locale(c,t)))+' · '+('Expired' if expired else 'Inactive' if not a['active'] else 'Active')+'</p>'
     if a['id'] not in read_ids:body+='<form method="post" action="/announcements/read">'+self.token()+'<input type="hidden" name="id" value="'+str(a['id'])+'"><button>Mark read</button></form>'
     if manage:
      body+='<form method="post" action="/announcements/update">'+self.token()+'<input type="hidden" name="id" value="'+str(a['id'])+'"><label>Title</label><input name="title" maxlength="160" required value="'+esc(a['title'])+'"><label>Message</label><textarea name="body" maxlength="4000" required>'+esc(a['body'])+'</textarea><label>Valid from (UTC)</label><input type="date" name="starts" value="'+esc(a['starts_at'][:10])+'" required><label>Valid through (UTC)</label><input type="date" name="expires" value="'+esc(a['expires_at'][:10])+'" required><label>Status</label><select name="active">'+options([('1','Active / Reactivate'),('0','Inactive')],a['active'])+'</select><button>Save announcement</button></form>'
     body+='</div>'
    if manage:
     body+='<div class="card"><h2>Create announcement</h2><form method="post" action="/announcements/create">'+self.token()+'<label>Title</label><input name="title" required maxlength="160"><label>Message</label><textarea name="body" required maxlength="4000"></textarea><label>Valid from (UTC)</label><input type="date" name="starts" required value="'+now()[:10]+'"><label>Valid through (UTC)</label><input type="date" name="expires" required><button>Publish</button></form></div>'
    return self.page('Announcements',body,u)
   if path.path=='/asset-approvals':
    if role=='requester':return self.denied('this function')
    rows=c.execute('SELECT p.*,a.tag,a.name,u.username creator FROM asset_approvals p JOIN assets a ON a.id=p.asset_id JOIN users u ON u.id=p.requested_by WHERE p.tenant_id=? ORDER BY p.id DESC',(t,)).fetchall()
    body='<div class="card"><h2>Asset approval queue</h2><table><tr><th>Select</th><th>Asset</th><th>Requested by</th><th>State</th><th>Decision</th></tr>'
    for a in rows:
     body+=('<tr><td><input type="checkbox" name="selected" form="bulk-assets" value="'+str(a['id'])+'"></td>' if self.can(c,u,'asset.approve') and a['state']=='Pending' and (a['requested_by']!=u['id'] or self.can(c,u,'asset.approval_bypass')) else '<tr><td></td>')+f'<td>{esc(a["tag"])}: {esc(a["name"])}</td><td>{esc(a["creator"])}</td><td>{esc(a["state"])} {esc(a["reason"] or "")}</td><td>'
     if self.can(c,u,'asset.approve') and a['state']=='Pending' and (a['requested_by']!=u['id'] or self.can(c,u,'asset.approval_bypass')):
      body+='<form method="post" action="/asset-approvals/decide">'+self.token()+f'<input type="hidden" name="id" value="{a["id"]}"><label>Reason (required for rejection)</label><input name="reason" maxlength="500"><button name="decision" value="Approved">Approve</button> <button name="decision" value="Rejected">Reject</button></form>'
     if role!='requester' and a['state']=='Rejected' and a['requested_by']==u['id']:
      body+='<form method="post" action="/asset-approvals/resubmit">'+self.token()+f'<input type="hidden" name="id" value="{a["id"]}"><button>Resubmit</button></form>'
     body+='</td></tr>'
    if self.can(c,u,'asset.approve'):
     body+='</table></div><div class="card"><h3>Batch asset decisions</h3><form id="bulk-assets" method="post" action="/asset-approvals/bulk">'+self.token()+'<p>Select pending assets in the table above.</p><label>Reason (required when rejecting)</label><input name="reason" maxlength="500"><button name="decision" value="Approved">Review selected approvals</button> <button name="decision" value="Rejected">Review selected rejections</button></form></div>'
    else:body+='</table></div>'
    return self.page('Asset Approvals',body,u)
   if path.path=='/password-reset-requests':
    if role!='admin':return self.denied('Password Reset Requests')
    rows=c.execute('SELECT r.*,x.username FROM password_reset_requests r JOIN users x ON x.id=r.user_id AND x.tenant_id=r.tenant_id WHERE r.tenant_id=? ORDER BY r.id DESC LIMIT 100',(t,)).fetchall()
    body='<div class="card"><h2>Password reset requests</h2><p>Verify the user through an approved channel before resetting their password in User Administration.</p>'
    for r in rows:
     body+='<p>'+esc(r['username'])+' | '+esc(r['requested_at'])+' | '+esc(r['state'])+' <a href="/users/'+str(r['user_id'])+'">Manage user</a></p>'
     if r['state']=='Pending':body+='<form method="post" action="/password-reset-requests/close">'+self.token()+'<input type="hidden" name="id" value="'+str(r['id'])+'"><button>Mark handled</button></form>'
    return self.page('Password Reset Requests',body+'</div>',u)
   if path.path=='/settings/export':
     if role!='admin':return self.denied('Data export')
     import zipfile as _zf
     _buf=io.BytesIO();_z=_zf.ZipFile(_buf,'w',_zf.ZIP_DEFLATED)
     _specs=[('users','SELECT id,username,role,active,recovery_email FROM users WHERE tenant_id=? ORDER BY id'),('tickets','SELECT * FROM tickets WHERE tenant_id=? ORDER BY id'),('comments','SELECT c.* FROM comments c JOIN tickets t ON t.id=c.ticket_id WHERE t.tenant_id=? ORDER BY c.id'),('assets','SELECT * FROM assets WHERE tenant_id=? ORDER BY id'),('audit','SELECT * FROM audit WHERE tenant_id=? ORDER BY id'),('audit_details','SELECT * FROM audit_details WHERE tenant_id=? ORDER BY id'),('announcements','SELECT * FROM announcements WHERE tenant_id=? ORDER BY id'),('knowledge_articles','SELECT * FROM knowledge_articles WHERE tenant_id=? ORDER BY id'),('service_catalogue','SELECT * FROM service_catalogue WHERE tenant_id=? ORDER BY id'),('departments','SELECT * FROM departments WHERE tenant_id=? ORDER BY id'),('employees','SELECT * FROM employees WHERE tenant_id=? ORDER BY id'),('notifications','SELECT * FROM notifications WHERE tenant_id=? ORDER BY id')]
     for _tn,_sql in _specs:
      try:_rows=c.execute(_sql,(t,)).fetchall()
      except Exception:continue
      _out=io.StringIO();_w=csv.writer(_out)
      if _rows:_w.writerow(_rows[0].keys())
      for _r in _rows:_w.writerow(list(_r))
      _z.writestr(_tn+'.csv',_out.getvalue())
     _z.close();self.audit(c,u,'export','tenant_data',t);return self.send(_buf.getvalue(),200,ctype='application/zip',headers=[('Content-Disposition','attachment; filename="genz-export.zip"')])
   if path.path in ('/api-tokens','/webhooks'):
     if role!='admin':return self.denied('API administration')
     if path.path=='/api-tokens':
      toks=c.execute('SELECT k.*,u.username FROM api_tokens k JOIN users u ON u.id=k.user_id WHERE k.tenant_id=? ORDER BY k.id DESC',(t,)).fetchall()
      body='<div class="card"><h2>API tokens</h2><p>Create a token for integrations (ERP, monitoring, scripts). It is shown once — store it securely.</p><table><tr><th>Name</th><th>User</th><th>Scope</th><th>Created</th><th>Last used</th><th></th></tr>'
      for k in toks:body+='<tr><td>'+esc(k['name'])+'</td><td>'+esc(k['username'])+'</td><td>'+esc(k['scopes'])+'</td><td>'+esc(k['created_at'])+'</td><td>'+esc(k['last_used_at'] or '-')+'</td><td>'+('Revoked '+esc(k['revoked_at']) if k['revoked_at'] else '<form method="post" action="/api-tokens/revoke">'+self.token()+f'<input type="hidden" name="id" value="{k["id"]}"><button>Revoke</button></form>')+'</td></tr>'
      body+='</table><form method="post" action="/api-tokens/create">'+self.token()+'<label>Name</label><input name="name" required maxlength="80"><label>Scope</label><select name="scopes">'+options([('read','Read only'),('write','Read and write')])+'</select><p><button>Create token</button></p></form></div>'
      body+='<div class="card"><h2>API quick reference</h2><p><code>GET /api/v1/tickets</code> · <code>POST /api/v1/tickets</code> · <code>PATCH /api/v1/tickets/{id}</code> · <code>GET/POST /api/v1/assets</code> · <code>GET /api/v1/me</code> — header: <code>Authorization: Bearer TOKEN</code></p></div>'
      return self.page('API Tokens',body,u)
     hooks=c.execute('SELECT * FROM webhooks WHERE tenant_id=? ORDER BY id DESC',(t,)).fetchall()
     body='<div class="card"><h2>Webhooks</h2><p>Events are POSTed as JSON with header <code>X-Genz-Signature: sha256=HMAC(secret, body)</code>.</p><table><tr><th>URL</th><th>Events</th><th>Active</th><th></th></tr>'
     for h in hooks:body+='<tr><td>'+esc(h['url'])+'</td><td>'+esc(', '.join(json.loads(h['events'] or '[]')))+'</td><td>'+('Yes' if h['active'] else 'No')+'</td><td><form method="post" action="/webhooks/delete">'+self.token()+f'<input type="hidden" name="id" value="{h["id"]}"><button>Delete</button></form></td></tr>'
     body+='</table><form method="post" action="/webhooks/create">'+self.token()+'<label>Endpoint URL (https)</label><input name="url" required maxlength="500" placeholder="https://erp.example.com/hooks/genz"><label>Events</label>'+''.join('<label><input type="checkbox" style="width:auto" name="event" value="'+e+'" checked> '+e+'</label>' for e in ['ticket.created','ticket.updated','comment.added','asset.created'])+'<p><button>Create webhook</button></p></form></div>'
     return self.page('Webhooks',body,u)
   if path.path=='/settings':
    if role!='admin':return self.denied('this function')
    r=c.execute('SELECT * FROM organization_settings WHERE tenant_id=?',(t,)).fetchone()
    _loc=tenant_locale(c,t);_pack=industry_pack(r['industry'])
    body='<div class="card"><form method="post" action="/settings">'+self.token()+'<label>Organization name</label><input name="display_name" required maxlength="160" value="'+esc(r['display_name'])+'"><label>Industry</label><input name="industry" maxlength="80" value="'+esc(r['industry'])+'"><label>Asset approval policy</label><select name="approval_required">'+options([('1','Approval required'),('0','Direct registration allowed')],r['approval_required'])+'</select><label>Language</label><select name="language">'+options([('en','English'),('fr','Français'),('es','Español'),('sw','Kiswahili'),('ar','العربية')],_loc['language'])+'</select><label>Timezone</label><select name="timezone">'+options([(x,x) for x in TIMEZONES],_loc['timezone'])+'</select><label>Currency</label><select name="currency">'+options([(x,x) for x in CURRENCIES],_loc['currency'])+'</select><label>Date format</label><select name="date_format">'+options([(x,x) for x in DATE_FORMATS],_loc['date_format'])+'</select><label>Session length (hours)</label><select name="session_hours">'+options([('4','4'),('8','8'),('12','12'),('24','24')],org_setting_int(c,t,'session_hours',8))+'</select><label>Minimum password length</label><select name="password_min_length">'+options([('8','8'),('10','10'),('12','12'),('14','14')],org_setting_int(c,t,'password_min_length',12))+'</select><label>Audit retention</label><select name="audit_retention_days">'+options([('90','90 days'),('365','1 year'),('1095','3 years'),('0','Never delete')],org_setting_int(c,t,'audit_retention_days',365))+'</select><p><button>Save settings</button></p></form><p class="muted small">Industry pack — Categories: '+esc(', '.join(_pack['categories']))+' · SLA hours: '+esc(', '.join(k+' '+str(v)+'h' for k,v in _pack['sla_hours'].items()))+'</p></div><div class="card"><h2>Data controls</h2><p><a class="btn" href="/settings/export">Download tenant data export (ZIP)</a></p><p class="err">Permanently erase this organization and all its data. This cannot be undone.</p><form method="post" action="/settings/erase-tenant">'+self.token()+'<label>Type the organization code to confirm</label><input name="confirm_code" required><label>Your password</label><input type="password" name="password" required><p><button>Erase organization</button></p></form></div>'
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
   if path.path=='/asset-clearance':
    if role!='admin':return self.denied('Asset clearance configuration')
    clearance_schema(c)
    users=c.execute('SELECT id,username,role FROM users WHERE tenant_id=? AND active=1 ORDER BY username',(t,)).fetchall()
    assets=c.execute('SELECT id,tag,name FROM assets WHERE tenant_id=? ORDER BY tag',(t,)).fetchall()
    selector=lambda name,items:'<select name="'+name+'">'+options(items)+'</select>'
    us=[(x['id'],x['username']+' ('+x['role']+')') for x in users]
    aa=[(x['id'],x['tag']+' - '+x['name']) for x in assets]
    body='<div class="card"><h2>Explicit asset assignments</h2><p>Link each issued asset to a user account. Legacy issued-to text is not treated as proof of ownership.</p><form method="post" action="/asset-clearance/assign">'+self.token()+selector('asset_id',aa)+selector('user_id',us)+'<button>Assign asset</button></form></div>'
    assigned=c.execute('SELECT a.asset_id,a.user_id,x.tag,u.username FROM asset_user_assignments a JOIN assets x ON x.id=a.asset_id AND x.tenant_id=a.tenant_id JOIN users u ON u.id=a.user_id AND u.tenant_id=a.tenant_id WHERE a.tenant_id=? ORDER BY x.tag',(t,)).fetchall()
    body+='<div class="card"><h3>Assignments</h3>'+''.join('<p>'+esc(x['tag'])+' → '+esc(x['username'])+' <form class="inline" method="post" action="/asset-clearance/unassign">'+self.token()+'<input type="hidden" name="asset_id" value="'+str(x['asset_id'])+'"><button>Remove</button></form></p>' for x in assigned)+'</div>'
    managers=[(x['id'],x['username']+' ('+x['role']+')') for x in users if x['role'] in ('supervisor','hod','branch_manager')]
    body+='<div class="card"><h2>Clearance matrix</h2><p>Only explicit active manager-to-employee relationships grant subordinate asset visibility.</p><form method="post" action="/asset-clearance/report">'+self.token()+selector('manager_id',managers)+selector('subordinate_id',us)+'<button>Grant clearance</button></form>'
    links=c.execute('SELECT r.manager_id,r.subordinate_id,m.username manager,s.username subordinate FROM reporting_clearance r JOIN users m ON m.id=r.manager_id AND m.tenant_id=r.tenant_id JOIN users s ON s.id=r.subordinate_id AND s.tenant_id=r.tenant_id WHERE r.tenant_id=? AND r.active=1',(t,)).fetchall()
    body+=''.join('<p>'+esc(x['manager'])+' → '+esc(x['subordinate'])+' <form class="inline" method="post" action="/asset-clearance/revoke">'+self.token()+'<input type="hidden" name="manager_id" value="'+str(x['manager_id'])+'"><input type="hidden" name="subordinate_id" value="'+str(x['subordinate_id'])+'"><button>Revoke</button></form></p>' for x in links)+'</div>'
    return self.page('Asset Clearance Matrix',body,u)
   if path.path=='/users':
    if role!='admin':return self.denied('this function')
    rows=c.execute('SELECT id,username,role FROM users WHERE tenant_id=? ORDER BY id',(t,)).fetchall()
    body='<div class="card"><table><tr><th>Username</th><th>Role</th></tr>'+''.join(f'<tr><td><a href="/users/{x["id"]}">{esc(x["username"])}</a></td><td>{esc(x["role"])}</td></tr>' for x in rows)+'</table></div><div class="card"><h2>Add user</h2><form method="post" action="/users">'+self.token()+'<label>Username</label><input name="username" required maxlength="50"><label>Initial password</label><input type="password" name="password" required minlength="12"><label>Role</label><select name="role">'+options([(x,x.replace('_',' ').title()) for x in USER_ROLES])+'</select><p><button>Create user</button></p></form></div>'
    return self.page('User Administration',body+'<p><a href="/permissions">Manage user-specific permissions</a> · <a href="/asset-clearance">Asset Clearance Matrix</a></p>',u)
   if path.path.startswith('/users/') and path.path.split('/')[-1].isdigit():
    if role!='admin':return self.denied('User Administration')
    uid=int(path.path.split('/')[-1]);target=c.execute('SELECT * FROM users WHERE id=? AND tenant_id=?',(uid,t)).fetchone()
    if not target:return self.send('Not found',404)
    body='<div class="card"><form method="post" action="/users/update">'+self.token()+f'<input type="hidden" name="id" value="{uid}"><label>Username</label><input name="username" value="'+esc(target['username'])+'" required><label>Role</label><select name="role">'+options([(x,x.replace('_',' ').title()) for x in USER_ROLES],target['role'])+'</select><label>Account status</label><select name="active">'+options([('1','Active'),('0','Disabled')],target['active'])+'</select><label>Recovery email (verified by administrator)</label><input type="email" name="recovery_email" value="'+esc(target['recovery_email'])+'" maxlength="254"><label><input type="checkbox" name="email_verified" value="1" style="width:auto" '+('checked' if target['email_verified'] else '')+'> Email address verified</label><label>New password (leave blank to retain)</label><input type="password" name="password"><p><button>Save user</button></p></form><form method="post" action="/users/erase" style="margin-top:12px">'+self.token()+f'<input type="hidden" name="id" value="{uid}"><label>Type the username to erase this user (anonymises and disables the account)</label><input name="confirm_username" required><p><button>Erase user data</button></p></form></div><p><a href="/permissions?user='+str(uid)+'">Configure permissions</a></p>'
    return self.page('Edit User',body,u)
   # GENZ_V117_SERVICE_DETAIL
   if path.path=='/assignment-groups':
    if role!='admin':return self.denied('Assignment Groups')
    fulfilment_schema(c)
    body='<div class="card"><h2>Assignment Groups and Service Routing</h2><form method="post" action="/assignment-groups">'+self.token()+'<label>New group</label><input name="name" maxlength="100" required><button>Create group</button></form></div>'
    groups=c.execute('SELECT * FROM assignment_groups WHERE tenant_id=? ORDER BY name',(t,)).fetchall()
    services=c.execute('SELECT id,service_name FROM service_catalogue WHERE tenant_id=?',(t,)).fetchall()
    agents=c.execute("SELECT id,username FROM users WHERE tenant_id=? AND active=1 AND role IN ('admin','agent')",(t,)).fetchall()
    for g in groups:
     body+='<div class="card"><h3>'+esc(g['name'])+'</h3><form method="post" action="/assignment-members">'+self.token()+'<input type="hidden" name="group_id" value="'+str(g['id'])+'"><select name="user_id">'+''.join('<option value="'+str(a['id'])+'">'+esc(a['username'])+'</option>' for a in agents)+'</select><button>Add member</button></form>'
     members=c.execute('SELECT u.username FROM assignment_members m JOIN users u ON u.id=m.user_id AND u.tenant_id=m.tenant_id WHERE m.tenant_id=? AND m.group_id=?',(t,g['id'])).fetchall()
     body+='<p>Members: '+(', '.join(esc(x['username']) for x in members) or 'None')+'</p></div>'
    body+='<div class="card"><h3>Route service to group</h3><form method="post" action="/service-route">'+self.token()+'<select name="service_id">'+''.join('<option value="'+str(x['id'])+'">'+esc(x['service_name'])+'</option>' for x in services)+'</select><select name="group_id">'+''.join('<option value="'+str(x['id'])+'">'+esc(x['name'])+'</option>' for x in groups)+'</select><button>Save routing</button></form></div>'
    body+='<div class="card"><h3>Service fulfilment checklist</h3><p>Enter one task per line. Saving replaces the checklist for future requests only.</p><form method="post" action="/fulfilment/template">'+self.token()+'<select name="service_id">'+''.join('<option value="'+str(x['id'])+'">'+esc(x['service_name'])+'</option>' for x in services)+'</select><textarea name="tasks" maxlength="2000" placeholder="Verify requirements\nPrepare equipment\nConfirm delivery"></textarea><button>Save checklist</button></form></div>'
    templates=c.execute('SELECT service_id,step_no,title FROM fulfilment_templates WHERE tenant_id=? ORDER BY service_id,step_no',(t,)).fetchall()
    body+='<div class="card"><h3>Configured steps</h3><ul>'+''.join('<li>Service #'+str(x['service_id'])+' · '+str(x['step_no'])+': '+esc(x['title'])+'</li>' for x in templates)+'</ul></div>'
    return self.page('Assignment Groups',body)
   if path.path=='/fulfilment':
    fulfilment_schema(c)
    if role not in ('admin','agent'):return self.denied('Fulfilment')
    assignments=c.execute('SELECT task_id,assignee_id FROM fulfilment_task_assignments WHERE tenant_id=?',(t,)).fetchall()
    assigned={x['task_id']:x['assignee_id'] for x in assignments}
    dependencies=c.execute('SELECT task_id,depends_on_id FROM fulfilment_task_dependencies WHERE tenant_id=?',(t,)).fetchall()
    depends={x['task_id']:x['depends_on_id'] for x in dependencies}
    rows=c.execute("SELECT f.*,g.name group_name FROM fulfilment_tasks f JOIN assignment_groups g ON g.id=f.group_id AND g.tenant_id=f.tenant_id WHERE f.tenant_id=? AND (?='admin' OR EXISTS(SELECT 1 FROM assignment_members m WHERE m.tenant_id=f.tenant_id AND m.group_id=f.group_id AND m.user_id=?)) ORDER BY f.id DESC LIMIT 100",(t,role,u['id'])).fetchall()
    body='<div class="card"><h2>Service Fulfilment</h2><a href="/assignment-groups">Manage groups (administrators)</a><table><tr><th>Ticket</th><th>Group</th><th>Task</th><th>Status</th><th>Action</th></tr>'
    total=len(rows);done=sum(1 for x in rows if x['state']=='Completed')
    body+='<p>Completed '+str(done)+' of '+str(total)+' displayed tasks ('+str(round(100*done/total))+'% complete)</p>'
    for x in rows:
     body+='<tr><td><a href="/tickets/'+str(x['ticket_id'])+'">#'+str(x['ticket_id'])+'</a></td><td>'+esc(x['group_name'])+'</td><td>'+esc(x['title'])+'</td><td>'+esc(x['state'])+'</td><td>'
     if x['state']=='Pending':
      eligible=(role=='admin' or assigned.get(x['id']) in (None,u['id']))
      if eligible:body+='<form method="post" action="/fulfilment/complete">'+self.token()+'<input type="hidden" name="id" value="'+str(x['id'])+'"><button>Complete</button></form>'
      if role=='admin':
       members=c.execute('SELECT u.id,u.username FROM assignment_members m JOIN users u ON u.id=m.user_id AND u.tenant_id=m.tenant_id WHERE m.tenant_id=? AND m.group_id=? AND u.active=1',(t,x['group_id'])).fetchall()
       body+='<form method="post" action="/fulfilment/assign">'+self.token()+'<input type="hidden" name="id" value="'+str(x['id'])+'"><select name="assignee_id">'+''.join('<option value="'+str(a['id'])+'">'+esc(a['username'])+'</option>' for a in members)+'</select><button>Assign</button></form>'
       earlier=[a for a in rows if a['ticket_id']==x['ticket_id'] and a['id']<x['id']]
       if earlier:body+='<form method="post" action="/fulfilment/dependency">'+self.token()+'<input type="hidden" name="id" value="'+str(x['id'])+'"><select name="depends_on_id">'+''.join('<option value="'+str(a['id'])+'">'+esc(a['title'])+'</option>' for a in earlier)+'</select><button>Set prerequisite</button></form>'
      if assigned.get(x['id']):body+='<small>Assigned user #'+str(assigned[x['id']])+'</small>'
      if depends.get(x['id']):body+='<small>Requires task #'+str(depends[x['id']])+'</small>'
     # old one-line completion form removed

     body+='</td></tr>'
    return self.page('Service Fulfilment',body+'</table></div>')
   if path.path.startswith('/catalogue/request/') and path.path.rsplit('/',1)[-1].isdigit():
    service_engine_schema(c);sid=int(path.path.rsplit('/',1)[-1]);item=c.execute('SELECT * FROM service_catalogue WHERE id=? AND tenant_id=? AND active=1',(sid,t)).fetchone()
    if not item:return self.send('Service unavailable',404)
    config=c.execute('SELECT * FROM service_request_config WHERE tenant_id=? AND service_id=?',(t,sid)).fetchone()
    fields=json.loads(config['form_json']) if config else []
    body='<div class="card"><h2>'+esc(item['service_name'])+'</h2><p>'+esc(item['description'])+'</p><form method="post" action="/catalogue/request">'+self.token()+'<input type="hidden" name="service_id" value="'+str(sid)+'"><label>Request details</label><textarea name="details" maxlength="3000" required></textarea>'
    for field in fields:
     key=field['key'];label=field['label'];required=' required' if field.get('required') else ''
     body+='<label>'+esc(label)+'</label>'
     if field['type']=='select':body+='<select name="field_'+esc(key)+'"'+required+'><option value="">Select</option>'+options([(v,v) for v in field.get('choices',[])])+'</select>'
     else:body+='<input name="field_'+esc(key)+'" maxlength="200"'+required+'>'
    body+='<p><button>Submit service request</button> <a href="/catalogue">Cancel</a></p></form></div>'
    return self.page('Request '+item['service_name'],body,u)
   if path.path.startswith('/catalogue/service/') and path.path.rsplit('/',1)[-1].isdigit():
    sid=int(path.path.rsplit('/',1)[-1])
    item=c.execute('SELECT * FROM service_catalogue WHERE id=? AND tenant_id=?',(sid,t)).fetchone()
    if not item:return self.send('Service not found',404)
    body='<div class="card"><h2>'+esc(item['service_name'])+'</h2><p>'+esc(item['description'])+'</p><p>Status: '+('Active' if item['active'] else 'Inactive')+'</p>'
    if u['role']=='admin':
     body+='<h3>Edit service</h3><form method="post" action="/catalogue/service/update">'+self.token()+'<input type="hidden" name="id" value="'+str(sid)+'"><label>Name</label><input name="name" maxlength="160" required value="'+esc(item['service_name'])+'"><label>Description</label><textarea name="description" maxlength="2000">'+esc(item['description'])+'</textarea><label>Status</label><select name="active">'+options([('1','Active'),('0','Inactive')],item['active'])+'</select><button>Save service</button></form>'
    service_engine_schema(c)
    config=c.execute('SELECT * FROM service_request_config WHERE tenant_id=? AND service_id=?',(t,sid)).fetchone()
    if item['active']:body+='<p><a class="btn" href="/catalogue/request/'+str(sid)+'">Request this service</a></p>'
    if role=='admin':
     approval_flow_schema(c)
     policy=c.execute('SELECT approvers_json FROM service_approval_policy WHERE tenant_id=? AND service_id=?',(t,sid)).fetchone()
     chosen=json.loads(policy['approvers_json']) if policy else []
     admins=c.execute("SELECT id,username FROM users WHERE tenant_id=? AND role='admin' AND active=1 ORDER BY username",(t,)).fetchall()
     body+='<h3>Sequential Approval Designer</h3><p class="muted">Choose up to three distinct approvers, in order. Leave all blank for the existing single-stage approval.</p><form method="post" action="/catalogue/approval-policy">'+self.token()+'<input type="hidden" name="service_id" value="'+str(sid)+'">'
     for i in range(3):
      body+='<label>Approval level '+str(i+1)+'</label><select name="approver_'+str(i+1)+'"><option value="">None</option>'+options([(a['id'],a['username']) for a in admins],chosen[i] if i<len(chosen) else None)+'</select>'
     body+='<p><button>Save approval sequence</button></p></form>'
     saved=json.loads(config['form_json']) if config else []
     body+='<h3>Visual Service Form Builder</h3><p class="muted">Edit up to 12 fields. Use comma-separated choices for dropdowns. Empty rows are ignored.</p><form method="post" action="/catalogue/config">'+self.token()+'<input type="hidden" name="service_id" value="'+str(sid)+'"><div class="grid">'
     for i in range(1,13):
      field=saved[i-1] if i<=len(saved) else {}
      body+='<div class="card"><h4>Field '+str(i)+'</h4><label>Label</label><input name="builder_label_'+str(i)+'" maxlength="80" value="'+esc(field.get('label',''))+'"><label>Type</label><select name="builder_type_'+str(i)+'">'+options([('text','Short text'),('select','Dropdown')],field.get('type','text'))+'</select><label>Requirement</label><select name="builder_required_'+str(i)+'">'+options([('optional','Optional'),('required','Required')],'required' if field.get('required') else 'optional')+'</select><label>Dropdown choices (comma-separated)</label><input name="builder_choices_'+str(i)+'" value="'+esc(','.join(field.get('choices',[])))+'"></div>'
     body+='</div><label>Ticket priority</label><select name="priority">'+options([(v,v) for v in ('Low','Medium','High','Critical')],config['priority'] if config else 'Medium')+'</select><label><input type="checkbox" style="width:auto" name="requires_approval" value="1"'+(' checked' if config and config['requires_approval'] else '')+'> Require approval</label><p><button>Save service form</button></p></form>'
    return self.page('Service details',body+'</div><p><a href="/catalogue">Back to Services</a></p>',u)
   if path.path=='/catalogue':
    starter_services=[('IT Helpdesk','General technical assistance and service requests'),('Hardware Support','Device repair, diagnostics and replacement'),('Software Support','Application installation and troubleshooting'),('Network and Internet','LAN, Wi-Fi and connectivity assistance'),('Account and Access','User accounts, passwords and permissions'),('Email and Collaboration','Email, Teams and Microsoft 365 support'),('ERP and Business Systems','Odoo, POS and business application support'),('Cybersecurity','Security incidents, malware and access concerns'),('Asset Request','Request or replace IT equipment'),('Employee Onboarding','Provision devices, accounts and access'),('Employee Offboarding','Recover assets and revoke access'),('Backup and Recovery','Data restoration and recovery assistance')]
    for name,description in starter_services:
     if not c.execute('SELECT 1 FROM service_catalogue WHERE tenant_id=? AND service_name=?',(t,name)).fetchone():
      c.execute('INSERT INTO service_catalogue(tenant_id,service_name,description,active) VALUES(?,?,?,1)',(t,name,description))

    rows=c.execute('SELECT * FROM service_catalogue WHERE tenant_id=? ORDER BY id DESC',(t,)).fetchall()
    body='<div class="card"><table><tr><th>Service</th><th>Description</th></tr>'+''.join(f'<tr><td><a href="/catalogue/service/{x["id"]}">{esc(x["service_name"])}</a></td><td>{esc(x["description"])}</td></tr>' for x in rows)+'</table></div>'
    if role=='admin':body+='<div class="card"><form method="post" action="/catalogue">'+self.token()+'<label>Service name</label><input name="service_name" required><label>Description</label><textarea name="description"></textarea><p><button>Add service</button></p></form></div>'
    return self.page('Service Catalogue',body,u)
   if path.path=='/workflow-records':
    # Phase 10.24: read-only tenant-scoped workflow records, not notification counts.
    kind=q.get('type',['approvals'])[0]
    state=q.get('state',['pending'])[0]
    if kind not in ('approvals','fulfilment'):kind='approvals'
    if state not in ('pending','completed','all'):state='pending'
    done_states=('approved','rejected') if kind=='approvals' else ('completed',)
    rows=[]
    if kind=='approvals':
     if u['role']=='requester':
      rows=c.execute('SELECT a.id,a.state,a.ticket_id,k.title FROM approvals a JOIN tickets k ON k.id=a.ticket_id AND k.tenant_id=a.tenant_id WHERE a.tenant_id=? AND k.requester_id=? ORDER BY a.id DESC LIMIT 200',(t,u['id'])).fetchall()
     elif self.can(c,u,'approvals.view'):
      rows=c.execute('SELECT a.id,a.state,a.ticket_id,k.title FROM approvals a JOIN tickets k ON k.id=a.ticket_id AND k.tenant_id=a.tenant_id WHERE a.tenant_id=? ORDER BY a.id DESC LIMIT 200',(t,)).fetchall()
    else:
     # The fulfilment schema is additive and may be absent in older databases.
     tables={r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()} if not PG_MODE else set()
     if 'fulfilment_tasks' in tables:
      if u['role']=='admin':
       rows=c.execute('SELECT f.id,f.state,f.ticket_id,k.title FROM fulfilment_tasks f JOIN tickets k ON k.id=f.ticket_id AND k.tenant_id=f.tenant_id WHERE f.tenant_id=? ORDER BY f.id DESC LIMIT 200',(t,)).fetchall()
      elif u['role']=='requester':
       rows=c.execute('SELECT f.id,f.state,f.ticket_id,k.title FROM fulfilment_tasks f JOIN tickets k ON k.id=f.ticket_id AND k.tenant_id=f.tenant_id WHERE f.tenant_id=? AND k.requester_id=? ORDER BY f.id DESC LIMIT 200',(t,u['id'])).fetchall()
      elif 'fulfilment_task_assignments' in tables:
       rows=c.execute('SELECT DISTINCT f.id,f.state,f.ticket_id,k.title FROM fulfilment_tasks f JOIN tickets k ON k.id=f.ticket_id AND k.tenant_id=f.tenant_id JOIN fulfilment_task_assignments a ON a.task_id=f.id AND a.tenant_id=f.tenant_id WHERE f.tenant_id=? AND a.assignee_id=? ORDER BY f.id DESC LIMIT 200',(t,u['id'])).fetchall()
    rows=[r for r in rows if state=='all' or ((str(r['state']).lower() in done_states)==(state=='completed'))]
    body='<div class="card"><h2>Workflow records</h2><p class="muted">Showing up to 200 accessible records. These are actual workflow records, not notifications. Ticket details enforce their own access checks.</p>'
    for group in ('approvals','fulfilment'):
     body+='<p>'+esc(group.title())+': '+' '.join('<a class="btn" href="/workflow-records?type='+group+'&amp;state='+v+'">'+v.title()+'</a>' for v in ('pending','completed','all'))+'</p>'
    body+='<table><tr><th>ID</th><th>Ticket</th><th>Workflow state</th><th>Action</th></tr>'
    for r in rows:
     body+='<tr><td>'+str(r['id'])+'</td><td>'+esc(r['title'])+'</td><td>'+esc(r['state'])+'</td><td><a href="/tickets/'+str(r['ticket_id'])+'">View ticket</a></td></tr>'
    if not rows:body+='<tr><td colspan="4">No accessible matching records.</td></tr>'
    body+='</table><p><a href="/notification-actions">Return to Action Centre</a></p></div>'
    return self.page('Workflow Records',body,u)
   if path.path=='/notification-actions':
    # Read-only, user- and tenant-scoped action centre. No cross-user aggregation.
    selected=q.get('status',['unread'])[0]
    if selected not in ('all','unread','read'):selected='unread'
    category=q.get('category',['all'])[0]
    if category not in ('all','tickets','approvals','assets','fulfilment','other'):category='all'
    records=c.execute('SELECT id,message,created_at,read_at,target_url FROM notifications WHERE tenant_id=? AND user_id=? ORDER BY id DESC LIMIT 250',(t,u['id'])).fetchall()
    def action_category(target):
     target=urllib.parse.urlsplit(target or '').path
     if target.startswith('/tickets'):return 'tickets'
     if target.startswith(('/approvals','/approval-')):return 'approvals'
     if target.startswith(('/assets','/asset-','/change-requests','/serial-corrections')):return 'assets'
     if target.startswith('/fulfilment'):return 'fulfilment'
     return 'other'
    # Enrich only exact ticket destinations, using tenant-scoped records.
    # Unknown destinations never receive an invented priority or deadline.
    ticket_info={}
    for notice in records:
     dest=urllib.parse.urlsplit(notice['target_url'] or '').path
     parts=dest.split('/')
     if len(parts)==3 and parts[1]=='tickets' and parts[2].isdigit():
      tid=int(parts[2])
      if tid not in ticket_info:
       ticket_info[tid]=c.execute('SELECT priority,status,due_at,assignee_id,requester_id FROM tickets WHERE tenant_id=? AND id=?',(t,tid)).fetchone()
    owners={r['id']:r['username'] for r in c.execute('SELECT id,username FROM users WHERE tenant_id=?',(t,)).fetchall()}
    def ticket_context(notice):
     dest=urllib.parse.urlsplit(notice['target_url'] or '').path.split('/')
     if len(dest)!=3 or dest[1]!='tickets' or not dest[2].isdigit():return ('Not specified','Not specified','Not specified','Not specified')
     info=ticket_info.get(int(dest[2]))
     if not info:return ('Unavailable','Unavailable','Unavailable','Unavailable')
     # Only reveal ticket attributes to its requester or authorised ticket staff.
     if info['requester_id']!=u['id'] and not self.can(c,u,'ticket.manage'):
      return ('Restricted','Restricted','Restricted','Restricted')
     state=info['status'] or 'Unknown'
     due=info['due_at'] or ''
     overdue='Yes' if due and due < now() and state.lower() not in ('resolved','closed','cancelled') else 'No' if due else 'Not specified'
     return (info['priority'] or 'Not specified',state,overdue,owners.get(info['assignee_id'],'Unassigned') if info['assignee_id'] else 'Unassigned')
    priority_filter=q.get('priority',['all'])[0]
    if priority_filter not in ('all','Critical','High','Medium','Low'):priority_filter='all'
    queue_filter=q.get('queue',['all'])[0]
    if queue_filter not in ('all','outstanding','completed','overdue'):queue_filter='all'
    overdue_filter=q.get('overdue',['all'])[0]
    if overdue_filter not in ('all','yes','no'):overdue_filter='all'
    totals={'all':len(records),'unread':sum(not x['read_at'] for x in records),'read':sum(bool(x['read_at']) for x in records)}
    visible=[x for x in records if (selected=='all' or (not x['read_at'])==(selected=='unread')) and (category=='all' or action_category(x['target_url'])==category)]
    visible=[x for x in visible if (priority_filter=='all' or ticket_context(x)[0]==priority_filter) and (overdue_filter=='all' or ticket_context(x)[2].lower()==overdue_filter)]
    # Queue membership is based on actual linked ticket status, never read/unread state.
    if queue_filter!='all':
     def in_queue(x):
      _,state,late,_=ticket_context(x)
      if state in ('Not specified','Unavailable','Restricted'):return False
      done=state.lower() in ('resolved','closed','cancelled')
      return (queue_filter=='completed' and done) or (queue_filter=='outstanding' and not done) or (queue_filter=='overdue' and late=='Yes')
     visible=[x for x in visible if in_queue(x)]
    # Read-only workflow summary for the currently filtered, authorised notifications.
    actionable=[(x,ticket_context(x)) for x in visible]
    linked=[v for x,v in actionable if v[1] not in ('Not specified','Unavailable','Restricted')]
    outstanding=sum(v[1].lower() not in ('closed','resolved','cancelled') for v in linked)
    overdue_count=sum(v[2]=='Yes' for v in linked)
    high_count=sum(v[0] in ('Critical','High') and v[1].lower() not in ('closed','resolved','cancelled') for v in linked)
    completed=sum(v[1].lower() in ('closed','resolved','cancelled') for v in linked)
    # Supplement ticket insights with a tenant-scoped approval workflow summary.
    # This is an aggregate of approvals on tickets the user may view, not a
    # notification-read count or a claim about who must approve next.
    if u['role']=='requester':
     approval_rows=c.execute('SELECT a.state,COUNT(*) AS n FROM approvals a JOIN tickets k ON k.id=a.ticket_id AND k.tenant_id=a.tenant_id WHERE a.tenant_id=? AND k.requester_id=? GROUP BY a.state',(t,u['id'])).fetchall()
    elif self.can(c,u,'approvals.view'):
     approval_rows=c.execute('SELECT state,COUNT(*) AS n FROM approvals WHERE tenant_id=? GROUP BY state',(t,)).fetchall()
    else:
     approval_rows=[]
    approval_counts={str(r['state']).lower():r['n'] for r in approval_rows}
    approval_pending=approval_counts.get('pending',0)
    approval_decided=sum(n for state,n in approval_counts.items() if state in ('approved','rejected'))
    # Phase 10.20: record-backed, tenant-scoped asset and fulfilment summaries.
    # A requester sees only records they initiated or tickets they requested.
    # Tenant-wide aggregates are limited to administrators.
    # Additive, idempotent repair of the original fulfilment schema for this tenant DB.
    # Existing tables and records are preserved; no demo tasks are generated.
    if not PG_MODE:
     fulfilment_schema(c)
    # Read-only schema detection: older tenant databases may not have fulfilment tables.
    tables={r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    has_asset='asset_approvals' in tables
    has_fulfil='fulfilment_tasks' in tables
    has_assignment='fulfilment_task_assignments' in tables
    asset_rows=[]
    fulfil_rows=[]
    if has_asset:
     if u['role']=='admin':
      asset_rows=c.execute('SELECT state,COUNT(*) AS n FROM asset_approvals WHERE tenant_id=? GROUP BY state',(t,)).fetchall()
     elif u['role']=='requester':
      asset_rows=c.execute('SELECT state,COUNT(*) AS n FROM asset_approvals WHERE tenant_id=? AND requested_by=? GROUP BY state',(t,u['id'])).fetchall()
    if has_fulfil:
     if u['role']=='admin':
      fulfil_rows=c.execute('SELECT state,COUNT(*) AS n FROM fulfilment_tasks WHERE tenant_id=? GROUP BY state',(t,)).fetchall()
     elif u['role']=='requester':
      fulfil_rows=c.execute('SELECT f.state,COUNT(*) AS n FROM fulfilment_tasks f JOIN tickets k ON k.id=f.ticket_id AND k.tenant_id=f.tenant_id WHERE f.tenant_id=? AND k.requester_id=? GROUP BY f.state',(t,u['id'])).fetchall()
     elif has_assignment:
      fulfil_rows=c.execute('SELECT f.state,COUNT(*) AS n FROM fulfilment_tasks f JOIN fulfilment_task_assignments a ON a.task_id=f.id AND a.tenant_id=f.tenant_id WHERE f.tenant_id=? AND a.assignee_id=? GROUP BY f.state',(t,u['id'])).fetchall()
    asset_counts={str(r['state']).lower():r['n'] for r in asset_rows}
    fulfil_counts={str(r['state']).lower():r['n'] for r in fulfil_rows}
    asset_pending=asset_counts.get('pending',0) if has_asset else 'Not available'
    asset_decided=(asset_counts.get('approved',0)+asset_counts.get('rejected',0)) if has_asset else 'Not available'
    fulfil_available=has_fulfil and (u['role'] in ('admin','requester') or has_assignment)
    fulfil_pending=fulfil_counts.get('pending',0) if fulfil_available else 'Not available'
    fulfil_completed=fulfil_counts.get('completed',0) if fulfil_available else 'Not available'
    # Phase 10.21: explain optional workflow availability without modifying the DB.
    readiness=[('Asset approvals',has_asset, 'asset_approvals'),
               ('Fulfilment tasks',has_fulfil, 'fulfilment_tasks'),
               ('Fulfilment assignments',has_assignment, 'fulfilment_task_assignments')]
    readiness_html='<div class="card"><h3>Workflow data readiness</h3><p class="muted">Read-only checks for optional tables in this tenant database. Missing tables do not mean zero tasks.</p><table><thead><tr><th>Workflow</th><th>Availability</th></tr></thead><tbody>'
    for workflow,available,table_name in readiness:
     _wlink={'Asset approvals':'/asset-approvals','Fulfilment tasks':'/fulfilment','Fulfilment assignments':'/fulfilment'}.get(workflow,'/notification-actions');readiness_html+='<tr><td><a href="'+_wlink+'">'+esc(workflow)+'</a></td><td>'+('Available' if available else 'Not configured')+'</td></tr>'
    readiness_html+='</tbody></table><p class="muted">This page does not create tables or change workflow records. Access to individual actions remains permission-controlled.</p></div>'
    body='<div class="card"><h2>My notification actions</h2><p class="muted">Only notifications assigned to your account in this organisation are shown. Open an item to view its authorised destination.</p>'
    body+=readiness_html
    body+='<div class="grid">'+''.join('<a class="widget-link card" href="'+href+'"><h3>'+label+'</h3><p style="font-size:1.7rem;font-weight:800">'+str(value)+'</p></a>' for label,value,href in (('Outstanding linked tickets',outstanding,'/notification-actions?status=all&queue=outstanding'),('Overdue linked tickets',overdue_count,'/notification-actions?status=all&queue=overdue'),('High/Critical outstanding',high_count,'/notification-actions?status=all&queue=outstanding'),('Completed linked tickets',completed,'/notification-actions?status=all&queue=completed')))+'</div>'
    body+='<div class="grid"><a class="widget-link card" href="/approvals"><h3>Pending approvals</h3><p style="font-size:1.7rem;font-weight:800">'+str(approval_pending)+'</p></a><a class="widget-link card" href="/approvals"><h3>Decided approvals</h3><p style="font-size:1.7rem;font-weight:800">'+str(approval_decided)+'</p></a></div>'
    body+='<div class="grid">'+''.join('<a class="widget-link card" href="'+href+'"><h3>'+label+'</h3><p style="font-size:1.7rem;font-weight:800">'+str(value)+'</p></a>' for label,value,href in (('Pending asset approvals',asset_pending,'/asset-approvals'),('Decided asset approvals',asset_decided,'/asset-approvals'),('Pending fulfilment tasks',fulfil_pending,'/fulfilment'),('Completed fulfilment tasks',fulfil_completed,'/fulfilment')))+'</div>'
    body+='<p class="muted">Asset and fulfilment figures reflect workflow records, not notification read status. Not available means the supporting table is absent or the scope cannot be calculated. Administrators see tenant totals; requesters see their own requests; other staff see assigned fulfilment tasks only. <a href="/asset-approvals">Asset approvals</a> · <a href="/fulfilment">Fulfilment centre</a></p>'
    body+='<p class="muted">Approval totals come from the approval workflow: requesters see approvals on their own tickets; authorised approval viewers see tenant totals. They do not represent unread notifications or individual assigned approval tasks.</p>'
    body+='<p class="muted">Widgets count ticket-linked notifications in the current filtered list, not unique tickets or all organisation work.</p>'
    body+='<div class="genz-context"><strong>Summary</strong> '+' '.join('<a href="/notification-actions?status='+key+'">'+key.title()+': '+str(totals[key])+'</a>' for key in ('all','unread','read'))+'</div>'
    body+='<p>Category: '+' '.join('<a class="btn" href="/notification-actions?status='+selected+'&category='+cat+'">'+cat.title()+'</a>' for cat in ('all','tickets','approvals','assets','fulfilment','other'))+'</p>'
    # Phase 10.23: per-user notification workflow queues; record access remains enforced by destination handlers.
    workflow_counts={kind:sum(action_category(n['target_url'])==kind for n in records) for kind in ('tickets','approvals','assets','fulfilment','other')}
    body+='<p><a class="btn" href="/workflow-records">Browse workflow records (approvals and fulfilment)</a></p>'
    body+='<div class="card"><h3>Workflow notification queues</h3><p class="muted">Counts are notifications addressed to you, not workflow record totals. Open Action enforces destination permissions.</p><div class="grid">'
    for kind in ('tickets','approvals','assets','fulfilment','other'):
     body+='<div class="card"><strong>'+esc(kind.title())+'</strong><p>'+str(workflow_counts[kind])+' notifications</p><a class="btn" href="/notification-actions?category='+kind+'&amp;status=all">View queue</a></div>'
    body+='</div><p>Workflow directories: <a href="/tickets">Tickets</a> · <a href="/approvals">Approvals</a> · <a href="/asset-approvals">Asset approvals</a> · <a href="/fulfilment">Fulfilment</a>. Directory permissions are checked when opened.</p></div>'
    body+='<p>Priority: '+ ' '.join('<a class="btn" href="/notification-actions?status='+selected+'&category='+category+'&priority='+v+'">'+v+'</a>' for v in ('all','Critical','High','Medium','Low'))+'</p>'
    body+='<p>Ticket action queue: '+ ' '.join('<a class="btn" href="/notification-actions?status=all&amp;category='+category+'&priority='+priority_filter+'&queue='+v+'">'+v.title()+'</a>' for v in ('all','outstanding','overdue','completed'))+'</p>'
    body+='<p class="muted">Queue filters apply to authorised ticket-linked notifications only. Approval, asset and fulfilment workflows remain accessible through their existing action centres.</p>'
    body+='<p>Overdue: '+ ' '.join('<a class="btn" href="/notification-actions?status='+selected+'&category='+category+'&priority='+priority_filter+'&queue='+queue_filter+'&overdue='+v+'">'+v.title()+'</a>' for v in ('all','yes','no'))+'</p>'
    body+='<p class="muted">Priority, owner and overdue indicators are available for linked tickets only. Other workflows remain unspecified until verified.</p>'
    body+='<div style="overflow-x:auto"><table><thead><tr><th>Notification</th><th>Category</th><th>Received</th><th>Status</th><th>Priority</th><th>Work status</th><th>Overdue</th><th>Responsible</th><th>Action</th></tr></thead><tbody>'
    for x in visible:
     priority,work_status,overdue,responsible=ticket_context(x)
     body+='<tr><td>'+esc(x['message'])+'</td><td>'+esc(action_category(x['target_url']).title())+'</td><td>'+esc(x['created_at'])+'</td><td>'+('Read' if x['read_at'] else 'Unread')+'</td><td>'+esc(priority)+'</td><td>'+esc(work_status)+'</td><td>'+esc(overdue)+'</td><td>'+esc(responsible)+'</td><td><a class="btn" href="/notifications/open/'+str(x['id'])+'">Open action</a></td></tr>'
    if not visible:body+='<tr><td colspan="9">No matching actions.</td></tr>'
    body+='</tbody></table></div><p><a href="/notifications">Notification history</a></p></div>'
    return self.page('Notification Action Centre',body,u)
   if path.path=='/notifications':
    # GENZ_V116_ACTION_CENTRE
    view=q.get('view',['all'])[0];kind=q.get('type',['all'])[0]
    if view not in ('all','read','unread'):view='all'
    if kind not in ('all','asset','asset_change','serial','ticket'):kind='all'
    sql='SELECT * FROM notifications WHERE tenant_id=? AND user_id=?';args=[t,u['id']]
    if view=='read':sql+=' AND read_at IS NOT NULL'
    if view=='unread':sql+=' AND read_at IS NULL'
    types={'asset':'/asset-approvals','asset_change':'/change-requests','serial':'/serial-corrections','ticket':'/approvals'}
    if kind!='all':sql+=' AND target_url LIKE ?';args.append(types[kind]+'%')
    rows=c.execute(sql+' ORDER BY id DESC LIMIT 100',args).fetchall()
    unread=c.execute('SELECT count(*) FROM notifications WHERE tenant_id=? AND user_id=? AND read_at IS NULL',(t,u['id'])).fetchone()[0]
    body='<style>.notice-row{border-radius:12px;padding:14px;margin:9px 0;border:1px solid #cbdff7}.notice-unread{background:#eaf4ff;border-left:5px solid #1269d3}.notice-read{background:#edf0f3;border-left:5px solid #a4abb5;color:#647181}.notice-read a{color:#657181}.notice-unread a{font-weight:750;color:#164f94}.notice-filter{display:inline-block;padding:7px 11px;margin:4px;border-radius:8px;background:#eaf0f8}</style><div class="card"><h2>Notification Action Centre</h2>'
    for value,label in [('all','All'),('unread','Unread ('+str(unread)+')'),('read','Read')]:body+='<a class="notice-filter" href="/notifications?view='+value+'&type='+kind+'">'+label+'</a>'
    body+='<p><b>Approval type:</b> '
    for value,label in [('all','All types'),('asset','Asset registrations'),('asset_change','Asset changes'),('serial','Serial corrections'),('ticket','Ticket approvals')]:body+='<a class="notice-filter" href="/notifications?view='+view+'&type='+value+'">'+label+'</a>'
    body+='</p>'
    for x in rows:
     body+='<div class="notice-row '+('notice-read' if x['read_at'] else 'notice-unread')+'"><a href="/notifications/preview/'+str(x['id'])+'">'+esc(x['message'])+'</a><p class="muted">'+esc(x['created_at'])+' · '+('Read' if x['read_at'] else 'Unread')+'</p><a href="/notifications/preview/'+str(x['id'])+'">View request preview</a></div>'
    if not rows:body+='<p>No matching notifications.</p>'
    return self.page('Notification Action Centre',body+'</div>',u)
   if path.path.startswith('/notifications/preview/') and path.path.rsplit('/',1)[-1].isdigit():
    nid=int(path.path.rsplit('/',1)[-1]);n=c.execute('SELECT * FROM notifications WHERE id=? AND tenant_id=? AND user_id=?',(nid,t,u['id'])).fetchone()
    if not n:return self.send('Notification not found',404)
    target=n['target_url'] or '/notifications'
    allowed=('/asset-approvals','/change-requests','/serial-corrections','/approvals','/assets/','/tickets/')
    if not target.startswith(allowed) or target.startswith('//'):target='/notifications'
    detail='<p>'+esc(n['message'])+'</p><p class="muted">Created: '+esc(n['created_at'])+'</p>'
    # Look up the referenced asset-change request only within the current tenant.
    if target.startswith('/change-requests'):
     import re as _re
     match=_re.search(r'request #([0-9]+)',n['message'] or '')
     if match:
      r=c.execute('SELECT r.*,a.tag,a.name,u.username requester FROM asset_change_requests r JOIN assets a ON a.id=r.asset_id AND a.tenant_id=r.tenant_id JOIN users u ON u.id=r.requested_by AND u.tenant_id=r.tenant_id WHERE r.id=? AND r.tenant_id=?',(int(match.group(1)),t)).fetchone()
      if r:
       detail+='<table><tr><th>Asset</th><td>'+esc(r['tag'])+' · '+esc(r['name'])+'</td></tr><tr><th>Requested by</th><td>'+esc(r['requester'])+'</td></tr><tr><th>Status</th><td>'+esc(r['state'])+'</td></tr><tr><th>Reason</th><td>'+esc(r['reason'])+'</td></tr></table>'
       old=json.loads(r['old_json']);proposed=json.loads(r['proposed_json'])
       detail+='<h3>Proposed changes</h3><table><tr><th>Field</th><th>Current</th><th>Proposed</th></tr>'
       for key,value in proposed.items():
        if old.get(key)!=value:detail+='<tr><td>'+esc(key.replace('_',' ').title())+'</td><td>'+esc(old.get(key))+'</td><td>'+esc(value)+'</td></tr>'
       detail+='</table>'
    # Structured previews for other approval types. All lookups scoped to tenant.
    import re as _re
    message=n['message'] or ''
    if target.startswith('/asset-approvals'):
     tag=message.split('Asset ',1)[-1].split(' requires approval',1)[0].strip() if ' requires approval' in message else ''
     r=c.execute('SELECT p.*,a.tag,a.name,a.kind,a.location,a.condition,x.username requester FROM asset_approvals p JOIN assets a ON a.id=p.asset_id AND a.tenant_id=p.tenant_id JOIN users x ON x.id=p.requested_by AND x.tenant_id=p.tenant_id WHERE p.tenant_id=? AND a.tag=? ORDER BY p.id DESC LIMIT 1',(t,tag)).fetchone() if tag else None
     if r:detail+='<h3>Asset registration</h3><p>Asset: '+esc(r['tag'])+' · '+esc(r['name'])+'</p><p>Requester: '+esc(r['requester'])+' · Status: '+esc(r['state'])+'</p><p>Type: '+esc(r['kind'])+' · Location: '+esc(r['location'])+' · Condition: '+esc(r['condition'])+'</p>'
    if target.startswith('/serial-corrections'):
     tag=message.split('Serial correction requires approval:',1)[-1].strip() if 'Serial correction requires approval:' in message else ''
     r=c.execute('SELECT r.*,a.tag,x.username requester FROM serial_correction_requests r JOIN assets a ON a.id=r.asset_id AND a.tenant_id=r.tenant_id JOIN users x ON x.id=r.requested_by AND x.tenant_id=r.tenant_id WHERE r.tenant_id=? AND a.tag=? ORDER BY r.id DESC LIMIT 1',(t,tag)).fetchone() if tag else None
     if r:detail+='<h3>Serial correction</h3><p>Asset: '+esc(r['tag'])+' · Requested by: '+esc(r['requester'])+'</p><p>Original serial: '+esc(r['old_serial'])+' · Proposed serial: '+esc(r['proposed_serial'])+'</p><p>Reason: '+esc(r['reason'])+' · Status: '+esc(r['state'])+'</p>'
    if target.startswith('/approvals'):
     match=_re.search(r'ticket #([0-9]+)',message,_re.I)
     if match:
      r=c.execute('SELECT p.*,k.title,k.priority,k.status,x.username requester FROM approvals p JOIN tickets k ON k.id=p.ticket_id AND k.tenant_id=p.tenant_id JOIN users x ON x.id=k.requester_id AND x.tenant_id=k.tenant_id WHERE p.tenant_id=? AND p.ticket_id=? ORDER BY p.id DESC LIMIT 1',(t,int(match.group(1)))).fetchone()
      if r:
       ticket=c.execute('SELECT * FROM tickets WHERE id=? AND tenant_id=?',(r['ticket_id'],t)).fetchone()
       authorized=(ticket and (ticket['requester_id']==u['id'] or (role=='admin' and c.execute('SELECT 1 FROM service_approval_steps WHERE tenant_id=? AND approval_id=? AND approver_id=?',(t,r['id'],u['id'])).fetchone()) or role=='admin'))
       if authorized:
        detail+='<h3>Ticket approval</h3><p>Ticket: '+esc(r['title'])+' · Requested by: '+esc(r['requester'])+'</p><p>Priority: '+esc(r['priority'])+' · Approval: '+esc(r['state'])+'</p><h3>Request justification</h3><p>'+esc(ticket['description'])+'</p>'
        comments=c.execute('SELECT cm.body,cm.created_at,us.username FROM comments cm JOIN users us ON us.id=cm.author_id AND us.tenant_id=? WHERE cm.ticket_id=? AND cm.author_id=? AND cm.internal=0 ORDER BY cm.id',(t,r['ticket_id'],ticket['requester_id'])).fetchall()
        detail+='<h3>Requester comments</h3>'+(''.join('<p><b>'+esc(cm['username'])+'</b> ('+esc(cm['created_at'])+'): '+esc(cm['body'])+'</p>' for cm in comments) if comments else '<p>No comments posted yet.</p>')
       else:target='/notifications'
    if target.startswith('/tickets/') and target.split('/')[-1].isdigit():
     ticket=c.execute('SELECT * FROM tickets WHERE id=? AND tenant_id=? AND requester_id=?',(int(target.split('/')[-1]),t,u['id'])).fetchone()
     if ticket:
      detail+='<h3>Your request</h3><p>'+esc(ticket['title'])+'</p><p>'+esc(ticket['description'])+'</p>'
      comments=c.execute('SELECT body,created_at FROM comments WHERE ticket_id=? AND author_id=? AND internal=0 ORDER BY id',(ticket['id'],u['id'])).fetchall()
      detail+='<h3>Your comments</h3>'+''.join('<p>'+esc(x['created_at'])+': '+esc(x['body'])+'</p>' for x in comments)
     else:target='/notifications'
    c.execute('UPDATE notifications SET read_at=COALESCE(read_at,?) WHERE id=? AND tenant_id=? AND user_id=?',(now(),nid,t,u['id']))
    return self.page('Notification Request Preview','<div class="card"><h2>Request details</h2>'+detail+'<p><a class="btn" href="'+esc(target)+'">Open related action</a> <a href="/notifications">Back to notifications</a></p></div>',u)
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
    keys=['asset.view','asset.register','asset.propose','asset.approve','asset.approval_bypass','asset.issue','asset.dispose','inventory.import','ticket.manage','reports.view','directory.manage','knowledge.view','knowledge.edit','knowledge.review','canned.use','canned.edit','users.manage','audit.view','announcements.manage']
    body='<div class="card"><form method="get"><label>Choose user</label><select name="user">'+options([(x['id'],x['username']+' ('+x['role']+')') for x in users],selected)+'</select><button>Load permissions</button></form></div>'
    if target:
     body+='<div class="card"><h2>Permissions for '+esc(target['username'])+'</h2><form method="post" action="/permissions">'+self.token()+f'<input type="hidden" name="user_id" value="{target["id"]}">'
     for key in keys:
      value=self.can(c,target,key)
      body+=f'<label><input type="checkbox" style="width:auto" name="grant" value="{key}" {"checked" if value else ""}> {esc(key)}</label>'
     body+='<p><button>Save permissions</button></p></form></div>'
    return self.page('Fine-grained Permissions',body,u)
   if path.path=='/self-service':
    knowledge_discovery_schema(c)
    mine=c.execute("SELECT status,count(*) n FROM tickets WHERE tenant_id=? AND requester_id=? GROUP BY status",(t,u['id'])).fetchall()
    counts={x['status']:x['n'] for x in mine}
    articles=c.execute("SELECT k.id,k.title,count(v.article_id) views FROM knowledge_articles k LEFT JOIN knowledge_views v ON v.tenant_id=k.tenant_id AND v.article_id=k.id WHERE k.tenant_id=? AND k.status='Published' GROUP BY k.id,k.title ORDER BY views DESC,k.id DESC LIMIT 5",(t,)).fetchall()
    body='<div class="grid"><a class="card widget-link" href="/tickets"><h3>My tickets</h3><div class="metric">'+str(sum(counts.values()))+'</div></a><a class="card widget-link" href="/tickets?status=Open"><h3>My open tickets</h3><div class="metric">'+str(sum(n for status,n in counts.items() if status not in ('Resolved','Closed')))+'</div></a></div>'
    body+='<div class="card"><h2>Find help</h2><form method="get" action="/knowledge"><input name="q" placeholder="Search help articles"><button>Search knowledge</button></form><p><a class="btn" href="/catalogue">Request a service</a> <a href="/tickets/new">Create a ticket</a></p></div>'
    body+='<div class="card"><h2>Popular help articles</h2>'+''.join('<p><a href="/knowledge/article/'+str(x['id'])+'">'+esc(x['title'])+'</a></p>' for x in articles)+'</div>'
    return self.page('My Self-Service Centre',body,u)
   if path.path.startswith('/knowledge/article/') and path.path.rsplit('/',1)[-1].isdigit():
    knowledge_discovery_schema(c)
    item=c.execute("SELECT * FROM knowledge_articles WHERE tenant_id=? AND id=? AND (status='Published' OR created_by=?)",(t,path.path.rsplit('/',1)[-1],u['id'])).fetchone()
    if not item:return self.send('Article not available',404)
    knowledge_quality_schema(c)
    if c.execute('SELECT 1 FROM knowledge_archives WHERE tenant_id=? AND article_id=?',(t,item['id'])).fetchone() and not self.can(c,u,'knowledge.edit'):return self.send('Article archived',404)
    if item['status']=='Published':c.execute('INSERT INTO knowledge_views(tenant_id,article_id,user_id,viewed_at) VALUES(?,?,?,?)',(t,item['id'],u['id'],now()))
    body='<div class="card"><h2>'+esc(item['title'])+'</h2><p>'+esc(item['body'])+'</p><p class="muted">'+esc(item['status'])+'</p>'
    if item['status']=='Published':body+='<form method="post" action="/knowledge/feedback">'+self.token()+'<input type="hidden" name="id" value="'+str(item['id'])+'"><button name="helpful" value="1">Helpful</button> <button name="helpful" value="0">Not helpful</button></form>'
    body+='</div><p><a href="/knowledge">Back to Knowledge Base</a></p>'
    return self.page('Knowledge Article',body,u)
   if path.path=='/knowledge/analytics':
    if not self.can(c,u,'knowledge.edit'):return self.denied('Knowledge Analytics')
    knowledge_discovery_schema(c)
    rows=c.execute("SELECT k.id,k.title,k.status,COALESCE(v.views,0) views,COALESCE(f.positive,0) helpful,COALESCE(f.negative,0) unhelpful FROM knowledge_articles k LEFT JOIN (SELECT article_id,count(*) views FROM knowledge_views WHERE tenant_id=? GROUP BY article_id) v ON v.article_id=k.id LEFT JOIN (SELECT article_id,sum(CASE WHEN helpful=1 THEN 1 ELSE 0 END) positive,sum(CASE WHEN helpful=0 THEN 1 ELSE 0 END) negative FROM knowledge_feedback WHERE tenant_id=? GROUP BY article_id) f ON f.article_id=k.id WHERE k.tenant_id=? ORDER BY views DESC,k.id DESC",(t,t,t)).fetchall()
    total=sum(x['views'] for x in rows);pos=sum(x['helpful'] for x in rows);neg=sum(x['unhelpful'] for x in rows)
    body='<div class="grid"><div class="card"><h3>Article views</h3><div class="metric">'+str(total)+'</div></div><div class="card"><h3>Helpful ratings</h3><div class="metric">'+str(pos)+'</div></div><div class="card"><h3>Not helpful</h3><div class="metric">'+str(neg)+'</div></div></div>'
    body+='<div class="card"><h2>Knowledge performance</h2><table><tr><th>Article</th><th>Status</th><th>Views</th><th>Helpful</th><th>Not helpful</th><th>Review suggestion</th></tr>'
    for x in rows:
     flag='Review feedback' if x['unhelpful']>x['helpful'] else 'Consider promoting' if x['views']==0 else 'No action flagged'
     body+='<tr><td><a href="/knowledge/article/'+str(x['id'])+'">'+esc(x['title'])+'</a></td><td>'+esc(x['status'])+'</td><td>'+str(x['views'])+'</td><td>'+str(x['helpful'])+'</td><td>'+str(x['unhelpful'])+'</td><td>'+flag+'</td></tr>'
    body+='</table></div>'
    issues=c.execute("SELECT category,count(*) n FROM tickets WHERE tenant_id=? GROUP BY category ORDER BY n DESC LIMIT 10",(t,)).fetchall()
    body+='<div class="card"><h2>Common ticket categories</h2>'+''.join('<p>'+esc(x['category'])+': '+str(x['n'])+' tickets</p>' for x in issues)+'</div>'
    return self.page('Knowledge Intelligence',body,u)
   if path.path=='/knowledge/quality':
    if not (self.can(c,u,'knowledge.edit') or self.can(c,u,'knowledge.review')):return self.denied('Knowledge Quality')
    knowledge_governance_schema(c);knowledge_quality_schema(c);knowledge_discovery_schema(c)
    pending=c.execute("SELECT count(*) FROM knowledge_review_requests WHERE tenant_id=? AND state='Pending'",(t,)).fetchone()[0]
    overdue=c.execute('SELECT count(*) FROM knowledge_governance WHERE tenant_id=? AND review_due_at<?',(t,now()[:10])).fetchone()[0]
    archived=c.execute('SELECT count(*) FROM knowledge_archives WHERE tenant_id=?',(t,)).fetchone()[0]
    poor=c.execute('SELECT a.id,a.title FROM knowledge_articles a JOIN knowledge_feedback f ON f.tenant_id=a.tenant_id AND f.article_id=a.id WHERE a.tenant_id=? GROUP BY a.id,a.title HAVING sum(CASE WHEN f.helpful=0 THEN 1 ELSE 0 END)>sum(CASE WHEN f.helpful=1 THEN 1 ELSE 0 END)',(t,)).fetchall()
    body='<div class="grid"><div class="card"><h3>Pending reviews</h3><div class="metric">'+str(pending)+'</div></div><div class="card"><h3>Overdue articles</h3><div class="metric">'+str(overdue)+'</div></div><div class="card"><h3>Archived</h3><div class="metric">'+str(archived)+'</div></div><div class="card"><h3>Needs improvement</h3><div class="metric">'+str(len(poor))+'</div></div></div>'
    body+='<div class="card"><h3>Articles needing improvement</h3>'+''.join('<p>'+esc(x['title'])+'</p>' for x in poor)+'</div>'
    if self.can(c,u,'knowledge.edit'):
     rows=c.execute('SELECT a.id,a.title,ar.article_id archived FROM knowledge_articles a LEFT JOIN knowledge_archives ar ON ar.tenant_id=a.tenant_id AND ar.article_id=a.id WHERE a.tenant_id=? ORDER BY a.title',(t,)).fetchall()
     body+='<div class="card"><h3>Archive or restore articles</h3>'
     for x in rows:
      body+='<form method="post" action="/knowledge/archive">'+self.token()+'<input type="hidden" name="id" value="'+str(x['id'])+'"><b>'+esc(x['title'])+'</b><input name="reason" placeholder="Reason for archiving" maxlength="500"><button name="action" value="'+('restore' if x['archived'] else 'archive')+'">'+('Restore' if x['archived'] else 'Archive')+'</button></form>'
     body+='</div>'
    return self.page('Knowledge Quality Dashboard',body,u)
   if path.path=='/knowledge/governance':
    if not self.can(c,u,'knowledge.edit'):return self.denied('Knowledge Governance')
    knowledge_governance_schema(c)
    rows=c.execute('SELECT id,title FROM knowledge_articles WHERE tenant_id=? ORDER BY title',(t,)).fetchall()
    owners=c.execute("SELECT id,username FROM users WHERE tenant_id=? AND active=1 ORDER BY username",(t,)).fetchall()
    body='<div class="card"><h2>Article ownership and review dates</h2><p><a href="/knowledge/reviews">Review queue and version history</a></p><form method="post" action="/knowledge/governance">'+self.token()+'<label>Article</label><select name="id">'+''.join('<option value="'+str(x['id'])+'">'+esc(x['title'])+'</option>' for x in rows)+'</select><label>Owner</label><select name="owner_id">'+''.join('<option value="'+str(x['id'])+'">'+esc(x['username'])+'</option>' for x in owners)+'</select><label>Next review date (YYYY-MM-DD)</label><input name="review_due_at" type="date" required><button>Save governance</button></form></div>'
    if q.get('scan',[''])[0]=='1':
     due_rows=c.execute('SELECT g.article_id,g.owner_id,g.review_due_at,a.title FROM knowledge_governance g JOIN knowledge_articles a ON a.id=g.article_id AND a.tenant_id=g.tenant_id WHERE g.tenant_id=?',(t,)).fetchall()
     for d in due_rows:
      if not d['owner_id'] or not d['review_due_at']:continue
      days=(datetime.fromisoformat(d['review_due_at']).date()-datetime.now(timezone.utc).date()).days
      kind='overdue' if days<0 else 'due_soon' if days<=7 else None
      if not kind:continue
      result=c.execute('INSERT INTO knowledge_review_alerts(tenant_id,article_id,kind,recipient_id,created_at) VALUES(?,?,?,?,?) ON CONFLICT(tenant_id,article_id,kind,recipient_id) DO NOTHING',(t,d['article_id'],kind,d['owner_id'],now()))
      if result.rowcount:c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,d['owner_id'],'Knowledge article review '+kind.replace('_',' ')+': '+d['title'],now(),'/knowledge/governance'))
    body+='<p><a class="btn" href="/knowledge/governance?scan=1">Scan review deadlines and notify owners</a></p>'
    due=c.execute("SELECT a.title,g.review_due_at FROM knowledge_governance g JOIN knowledge_articles a ON a.id=g.article_id AND a.tenant_id=g.tenant_id WHERE g.tenant_id=? ORDER BY g.review_due_at",(t,)).fetchall()
    body+='<div class="card"><h3>Review schedule</h3>'+''.join('<p>'+esc(x['title'])+' | '+esc(x['review_due_at'] or '')+(' | Overdue' if x['review_due_at'] and x['review_due_at']<now()[:10] else '')+'</p>' for x in due)+'</div>'
    return self.page('Knowledge Governance',body,u)
   if path.path=='/knowledge/reviews':
    if not (self.can(c,u,'knowledge.edit') or self.can(c,u,'knowledge.review')):return self.denied('Knowledge Reviews')
    knowledge_governance_schema(c)
    rows=c.execute('SELECT r.*,a.title old_title,a.body old_body,a.status old_status FROM knowledge_review_requests r JOIN knowledge_articles a ON a.id=r.article_id AND a.tenant_id=r.tenant_id WHERE r.tenant_id=? ORDER BY r.id DESC LIMIT 100',(t,)).fetchall()
    body='<div class="card"><h2>Knowledge publication review</h2><p><a href="/knowledge/governance">Manage owners and review deadlines</a></p></div>'
    for x in rows:
     body+='<div class="card"><h3>Request #'+str(x['id'])+' | '+esc(x['state'])+'</h3><p>Current: '+esc(x['old_title'])+' ('+esc(x['old_status'])+')</p><pre>'+esc(x['old_body'])+'</pre><p>Proposed: '+esc(x['proposed_title'])+' ('+esc(x['proposed_status'])+')</p><pre>'+esc(x['proposed_body'])+'</pre>'
     if x['state']=='Pending' and self.can(c,u,'knowledge.review') and x['requested_by']!=u['id']:
      body+='<form method="post" action="/knowledge/reviews/decide">'+self.token()+'<input type="hidden" name="id" value="'+str(x['id'])+'"><input name="reason" placeholder="Reason for rejection"><button name="decision" value="Approved">Approve</button><button name="decision" value="Rejected">Reject</button></form>'
     body+='</div>'
    history=c.execute('SELECT v.*,a.title article_title FROM knowledge_versions v JOIN knowledge_articles a ON a.id=v.article_id AND a.tenant_id=v.tenant_id WHERE v.tenant_id=? ORDER BY v.id DESC LIMIT 50',(t,)).fetchall()
    body+='<div class="card"><h2>Version history</h2>'+''.join('<p>'+esc(x['article_title'])+' | '+esc(x['changed_at'])+' | '+esc(x['status'])+' | '+esc(x['title'])+'</p>' for x in history)+'</div>'
    return self.page('Knowledge Reviews',body,u)
   if path.path=='/knowledge/improvements':
    knowledge_governance_schema(c)
    editor=self.can(c,u,'knowledge.edit')
    rows=c.execute('SELECT i.*,a.title FROM knowledge_improvements i JOIN knowledge_articles a ON a.id=i.article_id AND a.tenant_id=i.tenant_id WHERE i.tenant_id=? '+('' if editor else 'AND i.reported_by=? ')+'ORDER BY i.id DESC LIMIT 200',(t,) if editor else (t,u['id'])).fetchall()
    articles=c.execute("SELECT id,title FROM knowledge_articles WHERE tenant_id=? AND status='Published' ORDER BY title",(t,)).fetchall()
    body='<div class="card"><h2>Knowledge Improvement Requests</h2><form method="post" action="/knowledge/improvements">'+self.token()+'<label>Article</label><select name="article_id">'+''.join('<option value="'+str(a['id'])+'">'+esc(a['title'])+'</option>' for a in articles)+'</select><label>Issue</label><select name="reason"><option>Outdated</option><option>Incorrect</option><option>Unclear</option><option>Missing information</option></select><label>Details</label><textarea name="details" required></textarea><button>Submit improvement request</button></form></div>'
    agents=c.execute('SELECT id,username FROM users WHERE tenant_id=? AND active=1 ORDER BY username',(t,)).fetchall() if editor else []
    for r in rows:
     body+='<div class="card"><b>#'+str(r['id'])+' '+esc(r['title'])+'</b><p>'+esc(r['reason'])+': '+esc(r['details'])+'</p><p>Status: '+esc(r['state'])+'</p>'
     if editor:
      body+='<form method="post" action="/knowledge/improvements/manage">'+self.token()+'<input type="hidden" name="id" value="'+str(r['id'])+'"><select name="assigned_to"><option value="">Unassigned</option>'+''.join('<option value="'+str(a['id'])+'">'+esc(a['username'])+'</option>' for a in agents)+'</select><select name="state">'+''.join('<option>'+x+'</option>' for x in ('Submitted','Assigned','In Review','Awaiting Approval','Completed','Rejected'))+'</select><label>Approved revision ID (optional)</label><input name="revision_id"><button>Update workflow</button></form>'
     body+='</div>'
    return self.page('Knowledge Improvements',body,u)
   if path.path=='/knowledge':
    if role=='admin':knowledge_seed(c,t,u['id'])
    knowledge_discovery_schema(c)
    term=q.get('q',[''])[0].strip()[:100]
    category=q.get('category',['All'])[0]
    categories=['General','Accounts','Security','Hardware','Network','Applications','Service Requests']
    if category not in categories:category='All'
    knowledge_quality_schema(c)
    rows=c.execute("SELECT * FROM knowledge_articles WHERE tenant_id=? AND (status='Published' OR created_by=?) AND id NOT IN (SELECT article_id FROM knowledge_archives WHERE tenant_id=?) ORDER BY id DESC",(t,u['id'],t)).fetchall()
    rows=[x for x in rows if (not term or term.lower() in (x['title']+' '+x['body']).lower()) and (category=='All' or (c.execute('SELECT category FROM knowledge_categories WHERE tenant_id=? AND article_id=?',(t,x['id'])).fetchone() or {'category':'General'})['category']==category)]
    analytics_link='<p><a href="/knowledge/analytics">Knowledge Intelligence Dashboard</a></p>' if self.can(c,u,'knowledge.edit') else ''
    body='<div class="card"><h2>Knowledge articles</h2><form method="get" action="/knowledge"><label>Search articles</label><input name="q" value="'+esc(term)+'" placeholder="Search title or article text"><label>Category</label><select name="category">'+options([(x,x) for x in ['All']+categories],category)+'</select><button>Search</button></form><p>'+str(len(rows))+' matching articles</p></div>'
    body+='<div class="card">'+''.join('<details><summary><a href="/knowledge/article/'+str(x['id'])+'">'+esc(x['title'])+'</a>'+' · '+esc(x['status'])+'</summary><p>'+esc(x['body'])+'</p><form method="post" action="/knowledge/feedback">'+self.token()+'<input type="hidden" name="id" value="'+str(x['id'])+'"><button name="helpful" value="1">Helpful</button><button name="helpful" value="0">Not helpful</button></form>'+('<a href="/knowledge/edit/'+str(x['id'])+'">Edit article</a>' if self.can(c,u,'knowledge.edit') else '')+'</details>' for x in rows)+'</div>'
    if self.can(c,u,'knowledge.edit'):body+='<div class="card"><h3>Article categories</h3><form method="post" action="/knowledge/category">'+self.token()+'<select name="id">'+''.join('<option value="'+str(x['id'])+'">'+esc(x['title'])+'</option>' for x in rows)+'</select><select name="category">'+options([(x,x) for x in categories])+'</select><button>Set category</button></form></div>'
    # Original listing below is intentionally replaced by the filtered listing.
    if self.can(c,u,'knowledge.edit'):body+='<div class="card"><h2>Add article</h2><form method="post" action="/knowledge">'+self.token()+'<label>Title</label><input name="title" required><label>Article</label><textarea name="body" required></textarea><label>Status</label><select name="status">'+options([('Draft','Draft'),('Published','Published')])+'</select><p><button>Save</button></p></form></div>'
    if self.can(c,u,'knowledge.edit'):body+='<div class="card"><a href="/knowledge/governance">Knowledge governance</a> | <a href="/knowledge/reviews">Publication reviews and versions</a> | <a href="/knowledge/quality">Knowledge Quality</a></div>'
    return self.page('Knowledge Base',analytics_link+body,u)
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
   if path.path=='/inventory-template.xlsx':
    if not self.can(c,u,'inventory.import'):return self.denied('Inventory Import')
    try:
     from openpyxl import Workbook
     from openpyxl.styles import Font,PatternFill
     from openpyxl.worksheet.datavalidation import DataValidation
     from openpyxl.workbook.defined_name import DefinedName
     from openpyxl.utils import get_column_letter
    except ImportError:return self.send('Excel templates require openpyxl. Install using: python -m pip install openpyxl',503)
    wb=Workbook();ws=wb.active;ws.title='Assets';lookup=wb.create_sheet('Valid Options')
    fields=['tag','name','kind','location','condition','serial_number']
    ws.append(fields);ws.freeze_panes='A2'
    for col in ws[1]:
     col.font=Font(bold=True,color='FFFFFF');col.fill=PatternFill('solid',fgColor='174A82')
    for col,width in {'A':22,'B':35,'C':22,'D':26,'E':18,'F':30}.items():ws.column_dimensions[col].width=width
    kinds=[r['name'] for r in c.execute('SELECT name FROM asset_types WHERE tenant_id=? ORDER BY name',(t,)).fetchall()]
    locations=[r['name'] for r in c.execute('SELECT name FROM asset_locations WHERE tenant_id=? ORDER BY name',(t,)).fetchall()]
    groups=[('Asset type',kinds,'C'),('Location',locations,'D'),('Condition',['New','Good','Fair','Poor'],'E')]
    for i,(label,values,target) in enumerate(groups,1):
     lookup.cell(1,i,label)
     for j,value in enumerate(values,2):lookup.cell(j,i,value)
     if not values:continue
     letter=get_column_letter(i);defined='GenzList'+str(i)
     wb.defined_names.add(DefinedName(defined,attr_text="'Valid Options'!$"+letter+"$2:$"+letter+"$"+str(len(values)+1)))
     dv=DataValidation(type='list',formula1=defined,allow_blank=False)
     dv.showErrorMessage=True;dv.errorTitle='Choose a listed value';dv.error='Please select a valid option from the dropdown.'
     ws.add_data_validation(dv);dv.add(target+'2:'+target+'101')
    ws.auto_filter.ref='A1:F101'
    lookup.sheet_state='hidden'
    output=io.BytesIO();wb.save(output)
    return self.send(output.getvalue(),ctype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',headers=[('Content-Disposition','attachment; filename="Genz_Asset_Import_Template.xlsx"')])
   if path.path=='/inventory-template.csv':
    if not self.can(c,u,'inventory.import'):return self.denied('Inventory Import')
    return self.send('tag,name,kind,location,condition,serial_number\r\n',ctype='text/csv; charset=utf-8',headers=[('Content-Disposition','attachment; filename="Genz_Asset_Import_Template.csv"')])
   if path.path=='/inventory-import':
    if not self.can(c,u,'inventory.import'):return self.denied('Inventory Import')
    body='<div class="card"><p>Download the Excel template with dropdowns (recommended) or the CSV template, complete it, then upload the file. Accepted formats: CSV and Excel XLSX (up to 5 MB, maximum 100 assets).</p><p><a class="btn" href="/inventory-template.xlsx">Download Excel template with dropdowns</a> <a href="/inventory-template.csv">CSV template</a></p><form method="post" action="/inventory-import" enctype="multipart/form-data">'+self.token()+'<label>Select inventory file</label><input type="file" name="inventory_file" accept=".csv,.xlsx" required>'+('<label><input type="checkbox" name="skip_approval" value="1" style="width:auto"> Approve immediately (authorised override; audited)</label>' if self.can(c,u,'asset.approval_bypass') else '')+'<p><button>Validate and import file</button></p></form><p class="muted">Asset types and locations must already exist in Settings. No assets are imported if validation finds errors.</p></div>'
    return self.page('Inventory Import',body,u)
   if path.path=='/tickets/new':
    suggestion=q.get('q',[''])[0].strip()[:100]
    knowledge_discovery_schema(c)
    matches=c.execute("SELECT id,title FROM knowledge_articles WHERE tenant_id=? AND status='Published' AND (lower(title) LIKE ? OR lower(body) LIKE ?) ORDER BY id DESC LIMIT 5",(t,'%'+suggestion.lower()+'%','%'+suggestion.lower()+'%')).fetchall() if suggestion else []
    suggestion_box='<div class="card"><h3>Find a solution before submitting</h3><form method="get" action="/tickets/new"><input name="q" value="'+esc(suggestion)+'" placeholder="Describe your issue"><button>Find solutions</button></form>'+''.join('<p><a href="/knowledge?q='+urllib.parse.quote(x['title'])+'">'+esc(x['title'])+'</a></p>' for x in matches)+'</div>'
    assets=c.execute("SELECT id,tag,name FROM assets WHERE tenant_id=? AND status='Active' ORDER BY tag",(t,)).fetchall()
    return self.page('New service ticket',suggestion_box+'<div class="card"><form method="post" action="/tickets/new">'+self.token()+'<label>Title</label><input name="title" maxlength="160" required><label>Description</label><textarea name="description" rows="4"></textarea><label>Category</label><select name="category">'+options([(x,x) for x in pack_categories(tenant_industry(c,t))])+'</select><label>Priority</label><select name="priority">'+options([(x,x) for x in ['Low','Medium','High','Critical']],'Medium')+'</select><label>Related asset (optional)</label><select name="asset_id"><option value="">None</option>'+options([(a['id'],a['tag']+' · '+a['name']) for a in assets])+'</select><p><button>Create ticket</button></p></form></div>',u)
   if path.path=='/ticket-sla/pauses':
    if not self.can(c,u,'ticket.manage'):return self.denied('SLA Pause History')
    sla_pause_schema(c)
    rows=c.execute("SELECT p.*,k.title FROM sla_pause_intervals p JOIN tickets k ON k.id=p.ticket_id AND k.tenant_id=p.tenant_id WHERE p.tenant_id=? ORDER BY p.id DESC LIMIT 250",(t,)).fetchall()
    body='<div class="card"><h3>Approved SLA pause intervals</h3><p>Pauses are recorded only after an exception is approved. These records do not yet extend deadlines or alter compliance calculations.</p><table><tr><th>Ticket</th><th>Exception</th><th>Started (UTC)</th><th>Ended (UTC)</th><th>Elapsed hours</th><th>Reason</th><th>Action</th></tr>'
    for r in rows:
     try:
      start=datetime.fromisoformat(r['started_at'].replace('Z','+00:00'))
      end=datetime.fromisoformat((r['ended_at'] or now()).replace('Z','+00:00'))
      elapsed=max(0,(end-start).total_seconds()/3600)
      duration=str(round(elapsed,2))
     except (ValueError,TypeError,AttributeError):duration='Unknown'
     body+='<tr><td><a href="/tickets/'+str(r['ticket_id'])+'">#'+str(r['ticket_id'])+' '+esc(r['title'])+'</a></td><td>#'+str(r['exception_id'])+'</td><td>'+esc(r['started_at'])+'</td><td>'+esc(r['ended_at'] or 'Active')+'</td><td>'+duration+'</td><td>'+esc(r['reason'])+'</td><td>'
     if role=='admin' and not r['ended_at']:
      body+='<form method="post" action="/ticket-sla/pauses/resume">'+self.token()+'<input type="hidden" name="id" value="'+str(r['id'])+'"><button>Resume SLA tracking</button></form>'
     body+='</td></tr>'
    body+='</table>'
    if role=='admin':
     body+='<h3>Start approved pause</h3><form method="post" action="/ticket-sla/pauses/start">'+self.token()+'<label>Approved exception ID</label><input type="number" min="1" name="exception_id" required><label>Reason for starting pause</label><textarea name="reason" maxlength="1000" required></textarea><button>Start pause</button></form>'
    return self.page('SLA Pause History',body+'</div>',u)
   if path.path=='/ticket-sla/exceptions':
    if not self.can(c,u,'ticket.manage'):return self.denied('SLA Exceptions')
    sla_exception_schema(c)
    rows=c.execute("SELECT e.*,k.title,x.username requester FROM sla_exception_requests e JOIN tickets k ON k.id=e.ticket_id AND k.tenant_id=e.tenant_id LEFT JOIN users x ON x.id=e.requested_by AND x.tenant_id=e.tenant_id WHERE e.tenant_id=? ORDER BY e.id DESC LIMIT 250",(t,)).fetchall()
    body='<div class="card"><h3>SLA exception requests</h3><p>Exception approvals are recorded for governance only. They do not yet pause clocks, extend deadlines or alter compliance calculations.</p><form method="post" action="/ticket-sla/exceptions/request">'+self.token()+'<label>Ticket ID</label><input name="ticket_id" type="number" min="1" required><label>Business justification</label><textarea name="reason" maxlength="1000" required></textarea><button>Submit exception request</button></form><table><tr><th>Ticket</th><th>Requester</th><th>Reason</th><th>State</th><th>Decision</th></tr>'
    for r in rows:
     body+='<tr><td><a href="/tickets/'+str(r['ticket_id'])+'">#'+str(r['ticket_id'])+' '+esc(r['title'])+'</a></td><td>'+esc(r['requester'] or '')+'</td><td>'+esc(r['reason'])+'</td><td>'+esc(r['state'])+'</td><td>'
     if role=='admin' and r['state']=='Pending' and r['requested_by']!=u['id']:
      body+='<form method="post" action="/ticket-sla/exceptions/decide">'+self.token()+'<input type="hidden" name="id" value="'+str(r['id'])+'"><input name="reason" placeholder="Decision reason" required maxlength="1000"><button name="decision" value="Approved">Approve</button><button name="decision" value="Rejected">Reject</button></form>'
     else:body+=esc(r['decision_reason'] or '')
     body+='</td></tr>'
    return self.page('SLA Exceptions',body+'</table></div>',u)
   if path.path=='/ticket-sla/resolution-cycles':
    if not self.can(c,u,'ticket.manage'):return self.denied('Resolution Cycle Review')
    ticket_resolution_history_schema(c);sla_pause_schema(c);service_sla_schema(c)
    events=c.execute("SELECT h.ticket_id,h.event_type,h.event_at,h.previous_resolved_at,k.title FROM ticket_resolution_history h JOIN tickets k ON k.id=h.ticket_id AND k.tenant_id=h.tenant_id WHERE h.tenant_id=? ORDER BY h.ticket_id,h.event_at,h.id",(t,)).fetchall()
    cycles=[];last_reopen={};last_resolution={};quality={'missing_start':0,'repeated_resolution':0,'invalid_event':0}
    for event in events:
     tid=event['ticket_id']
     if event['event_type']=='reopened':last_reopen[tid]=event['event_at']
     elif event['event_type']=='resolved':
      start=last_reopen.get(tid)
      end=event['event_at']
      flag='Complete boundary' if start else 'Initial boundary unknown'
      if not start:quality['missing_start']+=1
      if tid in last_resolution and (not start or start<=last_resolution[tid]):
       flag='Review event sequence';quality['repeated_resolution']+=1
      try:
       end_dt=datetime.fromisoformat(end.replace('Z','+00:00'))
       start_dt=datetime.fromisoformat(start.replace('Z','+00:00')) if start else None
       if end_dt.tzinfo is None:end_dt=end_dt.replace(tzinfo=timezone.utc)
       if start_dt and start_dt.tzinfo is None:start_dt=start_dt.replace(tzinfo=timezone.utc)
       seconds=0.0;intervals=0
       pauses=c.execute('SELECT started_at,ended_at FROM sla_pause_intervals WHERE tenant_id=? AND ticket_id=?',(t,tid)).fetchall()
       for pause in pauses:
        a=datetime.fromisoformat(pause['started_at'].replace('Z','+00:00'))
        b=datetime.fromisoformat(pause['ended_at'].replace('Z','+00:00')) if pause['ended_at'] else end_dt
        if a.tzinfo is None:a=a.replace(tzinfo=timezone.utc)
        if b.tzinfo is None:b=b.replace(tzinfo=timezone.utc)
        overlap_start=max(a,start_dt) if start_dt else a
        overlap_end=min(b,end_dt)
        if overlap_end>overlap_start:seconds+=(overlap_end-overlap_start).total_seconds();intervals+=1
       assessment='Not assessed: reopened cycle' if start else 'Not assessed: missing snapshot'
       if not start and flag=='Initial boundary unknown':
        snapshot=c.execute('SELECT due_at FROM ticket_sla_snapshots WHERE tenant_id=? AND ticket_id=?',(t,tid)).fetchone()
        if snapshot and snapshot['due_at']:
         try:
          original=datetime.fromisoformat(snapshot['due_at'].replace('Z','+00:00'))
          if original.tzinfo is None:original=original.replace(tzinfo=timezone.utc)
          from datetime import timedelta
          adjusted=original+timedelta(seconds=seconds)
          assessment='Provisional on time' if end_dt<=adjusted else 'Provisional late'
         except (ValueError,TypeError,AttributeError):assessment='Not assessed: invalid snapshot'
       if flag=='Review event sequence':assessment='Not assessed: event sequence'
       cycles.append((tid,event['title'],start or 'Initial cycle',end,intervals,round(seconds/3600,2),flag,assessment))
       last_resolution[tid]=end
      except (ValueError,TypeError,AttributeError):quality['invalid_event']+=1;continue
    body='<div class="card"><h3>Resolution cycles and attributed SLA pauses</h3><p>Shows recorded resolution events and pause hours overlapping each cycle. Initial cycles have no recorded start boundary; earlier events are not reconstructed. Data-quality flags identify missing cycle boundaries and inconsistent event sequences. Initial-cycle resolution is provisionally compared with the original SLA snapshot plus attributed pause time. Reopened cycles and invalid sequences remain unassessed. No aggregate compliance percentage is asserted.</p><table><tr><th>Ticket</th><th>Cycle begins</th><th>Resolved</th><th>Overlapping pauses</th><th>Pause hours</th><th>Data quality</th><th>Provisional SLA assessment</th></tr>'
    body+='<p>Initial boundary missing: '+str(quality['missing_start'])+' · Event sequence needs review: '+str(quality['repeated_resolution'])+' · Invalid event timestamps: '+str(quality['invalid_event'])+'</p>'
    for tid,title,start,end,n,hours,flag,assessment in cycles[-250:]:
     body+='<tr><td><a href="/tickets/'+str(tid)+'">#'+str(tid)+' '+esc(title)+'</a></td><td>'+esc(start)+'</td><td>'+esc(end)+'</td><td>'+str(n)+'</td><td>'+str(hours)+'</td></tr>'
    return self.page('Resolution Cycle Review',body+'</table></div>',u)
   if path.path=='/ticket-sla/resolution-events':
    if not self.can(c,u,'ticket.manage'):return self.denied('Resolution Event History')
    ticket_resolution_history_schema(c)
    rows=c.execute("SELECT h.ticket_id,h.event_type,h.event_at,h.reason,h.previous_resolved_at,x.username FROM ticket_resolution_history h LEFT JOIN users x ON x.id=h.actor_id AND x.tenant_id=h.tenant_id WHERE h.tenant_id=? ORDER BY h.id DESC LIMIT 250",(t,)).fetchall()
    body='<div class="card"><h3>Ticket resolution and reopening events</h3><p>Newly recorded events only. Older ticket lifecycle actions cannot be reconstructed automatically. This is a historical audit view, not yet an SLA pause or exception calculation.</p><table><tr><th>Ticket</th><th>Event</th><th>UTC time</th><th>Actor</th><th>Reason</th><th>Previous resolution</th></tr>'
    for r in rows:
     body+='<tr><td><a href="/tickets/'+str(r['ticket_id'])+'">#'+str(r['ticket_id'])+'</a></td><td>'+esc(r['event_type'])+'</td><td>'+esc(r['event_at'])+'</td><td>'+esc(r['username'] or '')+'</td><td>'+esc(r['reason'] or '')+'</td><td>'+esc(r['previous_resolved_at'] or '')+'</td></tr>'
    return self.page('Resolution Event History',body+'</table></div>',u)
   if path.path=='/ticket-sla/snapshot-compliance':
    if not self.can(c,u,'ticket.manage'):return self.denied('Snapshot SLA Compliance')
    service_sla_schema(c)
    ticket_lifecycle_schema(c)
    rows=c.execute("SELECT k.id,k.status,k.priority,k.due_at,ss.due_at snapshot_due,ss.target_hours,ss.policy_source,ss.service_id,r.resolved_at,sc.service_name FROM ticket_sla_snapshots ss JOIN tickets k ON k.id=ss.ticket_id AND k.tenant_id=ss.tenant_id LEFT JOIN ticket_resolutions r ON r.ticket_id=k.id AND r.tenant_id=k.tenant_id LEFT JOIN service_catalogue sc ON sc.id=ss.service_id AND sc.tenant_id=ss.tenant_id WHERE ss.tenant_id=? ORDER BY ss.created_at DESC LIMIT 5000",(t,)).fetchall()
    totals={};unresolved=0;invalid=0;changed=0
    for r in rows:
     if r['due_at']!=r['snapshot_due']:changed+=1
     if not r['resolved_at']:
      unresolved+=1;continue
     try:
      due=sla_effective_due(c,t,r['id'],r['snapshot_due'])
      done=datetime.fromisoformat(r['resolved_at'].replace('Z','+00:00'))
      if due.tzinfo is None:due=due.replace(tzinfo=timezone.utc)
      if done.tzinfo is None:done=done.replace(tzinfo=timezone.utc)
     except (ValueError,TypeError,AttributeError):invalid+=1;continue
     key=(r['service_name'] or 'General ticket',r['priority'],r['policy_source'])
     if key not in totals:totals[key]=[0,0]
     totals[key][0]+=1
     if done<=due:totals[key][1]+=1
    body='<div class="card"><h3>Ticket SLA snapshot compliance</h3><p>Compares recorded resolution time to the original SLA snapshot plus approved pause intervals. Includes up to 5,000 recent snapshotted tickets. Older tickets without snapshots are excluded. Reopening can replace the recorded resolution time.</p><table><tr><th>Service</th><th>Priority</th><th>Policy source</th><th>Measured</th><th>On time</th><th>On-time %</th></tr>'
    for (service,priority,source),(count,ontime) in sorted(totals.items()):
     body+='<tr><td>'+esc(service)+'</td><td>'+esc(priority)+'</td><td>'+esc(source)+'</td><td>'+str(count)+'</td><td>'+str(ontime)+'</td><td>'+str(round(100*ontime/count,1))+'%</td></tr>'
    body+='</table><p>Unresolved or without recorded resolution: '+str(unresolved)+'; invalid timestamps: '+str(invalid)+'; current deadlines different from snapshots: '+str(changed)+'.</p><p><a href="/ticket-sla">Back to SLA Monitoring</a></p></div>'
    return self.page('Snapshot SLA Compliance',body,u)
   if path.path=='/ticket-sla/service-targets':
    if role!='admin':return self.denied('Service SLA Targets')
    service_sla_schema(c)
    services=c.execute('SELECT id,service_name AS name FROM service_catalogue WHERE tenant_id=? ORDER BY name',(t,)).fetchall()
    body='<div class="card"><h3>Service-specific resolution targets</h3><p>Targets apply to new service tickets only. Existing ticket deadlines and snapshots are unchanged.</p><form method="post" action="/ticket-sla/service-targets">'+self.token()+'<label>Service</label><select name="service_id">'
    for item in services:body+='<option value="'+str(item['id'])+'">'+esc(item['name'])+'</option>'
    body+='</select><label>Priority</label><select name="priority">'+options([(p,p) for p in ('Low','Medium','High','Critical')])+'</select><label>Resolution hours (1-8760)</label><input type="number" name="hours" min="1" max="8760" required><button>Save target</button></form><table><tr><th>Service</th><th>Priority</th><th>Hours</th></tr>'
    rows=c.execute('SELECT s.service_name AS name,p.priority,p.target_hours FROM service_sla_targets p JOIN service_catalogue s ON s.id=p.service_id AND s.tenant_id=p.tenant_id WHERE p.tenant_id=? ORDER BY s.name,p.priority',(t,)).fetchall()
    for r in rows:body+='<tr><td>'+esc(r['name'])+'</td><td>'+esc(r['priority'])+'</td><td>'+str(r['target_hours'])+'</td></tr>'
    return self.page('Service SLA Targets',body+'</table></div>',u)
   if path.path=='/ticket-sla/compliance':
    if not self.can(c,u,'ticket.manage'):return self.denied('SLA Resolution Compliance')
    ticket_lifecycle_schema(c)
    rows=c.execute("SELECT k.id,k.category,k.priority,k.due_at,r.resolved_at FROM ticket_resolutions r JOIN tickets k ON k.id=r.ticket_id AND k.tenant_id=r.tenant_id WHERE r.tenant_id=? AND r.resolved_at IS NOT NULL ORDER BY r.resolved_at DESC LIMIT 5000",(t,)).fetchall()
    groups={};unknown=0
    for r in rows:
     try:
      due=datetime.fromisoformat(r['due_at'].replace('Z','+00:00'));done=datetime.fromisoformat(r['resolved_at'].replace('Z','+00:00'))
      if due.tzinfo is None:due=due.replace(tzinfo=timezone.utc)
      if done.tzinfo is None:done=done.replace(tzinfo=timezone.utc)
     except (ValueError,TypeError,AttributeError):
      unknown+=1;continue
     key=(r['category'] or 'Uncategorised',r['priority'] or 'Unknown')
     if key not in groups:groups[key]=[0,0]
     groups[key][0]+=1
     if done<=due:groups[key][1]+=1
    body='<div class="card"><h3>Historical resolution compliance</h3><p>Compares recorded resolution timestamps with ticket due dates for up to 5,000 recent resolved records. This is a retrospective due-date measure, not an SLA policy snapshot. Reopened tickets may have their original resolution record replaced.</p><table><tr><th>Ticket category</th><th>Priority</th><th>Measured</th><th>On time</th><th>On-time %</th></tr>'
    for (category,priority),(total,ontime) in sorted(groups.items()):
     body+='<tr><td>'+esc(category)+'</td><td>'+esc(priority)+'</td><td>'+str(total)+'</td><td>'+str(ontime)+'</td><td>'+str(round(100*ontime/total,1))+'%</td></tr>'
    body+='</table><p>Records with missing or invalid timestamps: '+str(unknown)+'</p><p><a href="/ticket-sla">Back to SLA Monitoring</a></p></div>'
    return self.page('SLA Resolution Compliance',body,u)
   if path.path=='/ticket-sla/trends':
    if not self.can(c,u,'ticket.manage'):return self.denied('SLA Alert Trends')
    ticket_sla_schema(c)
    rows=c.execute("SELECT substr(created_at,1,7) month,kind,COUNT(DISTINCT ticket_id) tickets,COUNT(*) deliveries FROM ticket_sla_alerts WHERE tenant_id=? GROUP BY substr(created_at,1,7),kind ORDER BY month DESC,kind LIMIT 100",(t,)).fetchall()
    body='<div class="card"><h3>Recorded SLA alert trends</h3><p>Monthly counts of distinct tickets with approaching or breached alerts, and notification deliveries. This is not a historical SLA attainment rate; alerts only exist after monitoring scans have run.</p><table><tr><th>Month (UTC)</th><th>Alert type</th><th>Distinct tickets</th><th>Deliveries</th></tr>'
    for r in rows:
     body+='<tr><td>'+esc(r['month'])+'</td><td>'+esc(r['kind'])+'</td><td>'+str(r['tickets'])+'</td><td>'+str(r['deliveries'])+'</td></tr>'
    body+='</table><p><a href="/ticket-sla">Back to SLA Monitoring</a></p></div>'
    return self.page('SLA Alert Trends',body,u)
   if path.path=='/ticket-sla/analytics':
    if not self.can(c,u,'ticket.manage'):return self.denied('SLA Analytics')
    rows=c.execute("SELECT k.id,k.priority,k.due_at,k.status,k.assignee_id,x.username agent FROM tickets k LEFT JOIN users x ON x.id=k.assignee_id AND x.tenant_id=k.tenant_id WHERE k.tenant_id=? AND k.status NOT IN ('Resolved','Closed')",(t,)).fetchall()
    current=datetime.now(timezone.utc);by_priority={};by_agent={}
    for r in rows:
     try:
      due=sla_effective_due(c,t,r['id'],r['due_at'])
      paused=bool(c.execute('SELECT 1 FROM sla_pause_intervals WHERE tenant_id=? AND ticket_id=? AND ended_at IS NULL',(t,r['id'])).fetchone())
      breached=not paused and due<current
     except (ValueError,TypeError):continue
     p=r['priority'];agent=r['agent'] or 'Unassigned'
     for group,key in ((by_priority,p),(by_agent,agent)):
      group.setdefault(key,[0,0]);group[key][0]+=1;group[key][1]+=int(breached)
    def table_for(data):
     out='<table><tr><th>Group</th><th>Open tickets</th><th>Currently breached</th><th>Breach %</th></tr>'
     for name,(total,breached) in sorted(data.items()):
      out+='<tr><td>'+esc(name)+'</td><td>'+str(total)+'</td><td>'+str(breached)+'</td><td>'+('%.1f'%(100*breached/total) if total else '0')+'%</td></tr>'
     return out+'</table>'
    body='<div class="card"><p>Current open-ticket SLA exposure based on effective due dates, excluding active pauses from breach counts. These figures are not historical SLA attainment rates.</p><h2>By priority</h2>'+table_for(by_priority)+'</div><div class="card"><h2>By assigned agent</h2>'+table_for(by_agent)+'</div><p><a href="/ticket-sla">Return to SLA monitoring</a></p>'
    return self.page('SLA Breach Analytics',body,u)
   if path.path=='/ticket-sla/history':
    if not self.can(c,u,'ticket.manage'):return self.denied('SLA Escalation History')
    ticket_sla_schema(c)
    rows=c.execute('SELECT a.ticket_id,a.kind,a.created_at,k.title,x.username recipient FROM ticket_sla_alerts a JOIN tickets k ON k.id=a.ticket_id AND k.tenant_id=a.tenant_id JOIN users x ON x.id=a.recipient_id AND x.tenant_id=a.tenant_id WHERE a.tenant_id=? ORDER BY a.created_at DESC LIMIT 250',(t,)).fetchall()
    if role!='admin':rows=[r for r in rows if c.execute('SELECT 1 FROM ticket_sla_alerts WHERE tenant_id=? AND ticket_id=? AND kind=? AND recipient_id=?',(t,r['ticket_id'],r['kind'],u['id'])).fetchone()]
    body='<div class="card"><h2>SLA alert and escalation history</h2><table><tr><th>Time</th><th>Ticket</th><th>Alert</th><th>Recipient</th></tr>'
    for r in rows:body+='<tr><td>'+esc(r['created_at'])+'</td><td><a href="/tickets/'+str(r['ticket_id'])+'">#'+str(r['ticket_id'])+' '+esc(r['title'])+'</a></td><td>'+esc(r['kind'])+'</td><td>'+esc(r['recipient'])+'</td></tr>'
    return self.page('SLA Escalation History',body+'</table><a href="/ticket-sla">Return to SLA monitoring</a></div>',u)
   if path.path=='/ticket-sla':
    if not self.can(c,u,'ticket.manage'):return self.denied('Ticket SLA Monitoring')
    rows=c.execute("SELECT k.id,k.title,k.status,k.priority,k.due_at,a.username assignee FROM tickets k LEFT JOIN users a ON a.id=k.assignee_id AND a.tenant_id=k.tenant_id WHERE k.tenant_id=? AND k.status NOT IN ('Resolved','Closed') ORDER BY k.due_at ASC LIMIT 500",(t,)).fetchall()
    current=datetime.now(timezone.utc);breached=0;approaching=0;table=''
    for r in rows:
     try:
      due=sla_effective_due(c,t,r['id'],r['due_at'])
      hours=(due-current).total_seconds()/3600
      paused=bool(c.execute('SELECT 1 FROM sla_pause_intervals WHERE tenant_id=? AND ticket_id=? AND ended_at IS NULL',(t,r['id'])).fetchone())
      label='Paused' if paused else 'Breached' if hours<0 else 'Approaching (2h)' if hours<=2 else 'Within target'
     except (ValueError,TypeError):label='Unknown'
     breached+=label=='Breached';approaching+=label=='Approaching (2h)'
     table+='<tr><td><a href="/tickets/'+str(r['id'])+'">#'+str(r['id'])+' '+esc(r['title'])+'</a></td><td>'+esc(r['priority'])+'</td><td>'+esc(r['assignee'] or 'Unassigned')+'</td><td>'+esc(r['due_at'])+'</td><td>'+label+'</td></tr>'
    body='<div class="grid"><div class="card"><h3>Breached</h3><div class="metric">'+str(breached)+'</div></div><div class="card"><h3>Approaching deadline</h3><div class="metric">'+str(approaching)+'</div></div></div><div class="card"><p>Uses effective SLA deadlines including recorded pauses. Original stored deadlines are unchanged. Monitoring does not change ticket status.</p>'
    if role=='admin':
     ticket_sla_schema(c)
     body+='<div class="card"><h3>Priority warning thresholds</h3><p>Configure hours before deadline when approaching alerts begin.</p>'
     for p in ('Low','Medium','High','Critical'):
      setting=c.execute('SELECT warning_hours FROM ticket_sla_policies WHERE tenant_id=? AND priority=?',(t,p)).fetchone()
      body+='<form method="post" action="/ticket-sla/policy">'+self.token()+'<input type="hidden" name="priority" value="'+p+'"><label>'+p+' (hours)</label><input type="number" name="hours" min="1" max="168" value="'+str(setting['warning_hours'] if setting else 2)+'"><button>Save</button></form>'
     body+='</div>'
    if role=='admin':body+='<form method="post" action="/ticket-sla/scan">'+self.token()+'<button>Scan deadlines and notify</button></form>'
    body+='<p><a href="/ticket-sla/history">View SLA escalation history</a> · <a href="/ticket-sla/analytics">SLA breach analytics</a> · <a href="/ticket-sla/trends">SLA alert trends</a> · <a href="/ticket-sla/compliance">Resolution compliance</a> · <a href="/ticket-sla/service-targets">Service SLA targets</a> · <a href="/ticket-sla/snapshot-compliance">Snapshot compliance</a> · <a href="/ticket-sla/resolution-events">Resolution events</a> · <a href="/ticket-sla/resolution-cycles">Resolution cycles</a> · <a href="/ticket-sla/exceptions">SLA exceptions</a> · <a href="/ticket-sla/pauses">SLA pauses</a></p><table><tr><th>Ticket</th><th>Priority</th><th>Agent</th><th>Due (UTC)</th><th>SLA state</th></tr>'+table+'</table></div>'
    return self.page('Ticket SLA Monitoring',body,u)
   if path.path=='/agent-performance':
     if role not in ('admin','agent'):return self.denied('Agent performance')
     ticket_lifecycle_schema(c)
     agents=c.execute("SELECT id,username FROM users WHERE tenant_id=? AND active=1 AND role IN ('admin','agent') ORDER BY username",(t,)).fetchall()
     body='<div class="card"><h2>Agent performance</h2><p>Actual recorded ticket and requester satisfaction metrics. Missing resolution timestamps are excluded from average duration.</p><table><tr><th>Agent</th><th>Active workload</th><th>Resolved / Closed</th><th>Average resolution hours</th><th>Average rating</th><th>Ratings</th></tr>'
     for agent in agents:
      aid=agent['id']
      active=c.execute("SELECT count(*) FROM tickets WHERE tenant_id=? AND assignee_id=? AND status NOT IN ('Resolved','Closed')",(t,aid)).fetchone()[0]
      resolved=c.execute("SELECT count(*) FROM tickets WHERE tenant_id=? AND assignee_id=? AND status IN ('Resolved','Closed')",(t,aid)).fetchone()[0]
      periods=c.execute("SELECT k.created_at,r.resolved_at FROM ticket_resolutions r JOIN tickets k ON k.id=r.ticket_id AND k.tenant_id=r.tenant_id WHERE r.tenant_id=? AND r.resolved_by=? AND k.status IN ('Resolved','Closed')",(t,aid)).fetchall()
      hours=[]
      for p in periods:
       try:hours.append(max(0,(datetime.fromisoformat(p['resolved_at'])-datetime.fromisoformat(p['created_at'])).total_seconds()/3600))
       except (ValueError,TypeError):pass
      ratings=c.execute('SELECT count(*) n,avg(stars) avg_stars FROM ticket_ratings WHERE tenant_id=? AND agent_id=?',(t,aid)).fetchone()
      body+='<tr><td>'+esc(agent['username'])+'</td><td>'+str(active)+'</td><td>'+str(resolved)+'</td><td>'+('%.1f'% (sum(hours)/len(hours)) if hours else 'N/A')+'</td><td>'+('%.2f'%ratings['avg_stars'] if ratings['avg_stars'] is not None else 'N/A')+'</td><td>'+str(ratings['n'])+'</td></tr>'
     return self.page('Agent Performance',body+'</table></div>',u)
   if path.path=='/tickets/bulk/history':
    if not self.can(c,u,'ticket.manage'):return self.denied('Bulk Ticket History')
    bulk_history_schema(c)
    sql='SELECT b.*,x.username FROM ticket_bulk_batches b JOIN users x ON x.id=b.actor_id AND x.tenant_id=b.tenant_id WHERE b.tenant_id=?'
    args=[t]
    if role!='admin':sql+=' AND b.actor_id=?';args.append(u['id'])
    rows=c.execute(sql+' ORDER BY b.id DESC LIMIT 100',tuple(args)).fetchall()
    body='<div class="card"><h2>Bulk operation history</h2><p>Tenant-scoped history. Agents see their own operations.</p><table><tr><th>Time</th><th>Performed by</th><th>Action</th><th>Updated</th><th>Skipped</th><th>Rejected</th></tr>'
    for r in rows:
     body+='<tr><td>'+esc(r['created_at'])+'</td><td>'+esc(r['username'])+'</td><td>'+esc(r['action'])+'</td><td>'+esc(r['succeeded_json'])+'</td><td>'+esc(r['skipped_json'])+'</td><td>'+esc(r['rejected_json'])+'</td></tr>'
    return self.page('Bulk Ticket History',body+'</table><p><a href="/tickets/bulk">Back to bulk management</a></p></div>',u)
   if path.path=='/tickets/bulk':
    if not self.can(c,u,'ticket.manage'):return self.denied('Bulk Ticket Management')
    rows=c.execute("SELECT id,title,status,priority,assignee_id FROM tickets WHERE tenant_id=? AND status NOT IN ('Resolved','Closed') ORDER BY id DESC LIMIT 100",(t,)).fetchall()
    agents=c.execute("SELECT id,username FROM users WHERE tenant_id=? AND active=1 AND role IN ('admin','agent') ORDER BY username",(t,)).fetchall()
    body='<div class="card"><h2>Bulk Ticket Management</h2><p>Select up to 50 active tickets. Agents may change only tickets assigned to them. Resolved and closed tickets are excluded to protect lifecycle controls.</p><form method="post" action="/tickets/bulk">'+self.token()+'<table><tr><th>Select</th><th>Ticket</th><th>Status</th><th>Priority</th></tr>'
    for r in rows:
     if role=='admin' or r['assignee_id']==u['id']:
      body+='<tr><td><input type="checkbox" name="selected" value="'+str(r['id'])+'"></td><td><a href="/tickets/'+str(r['id'])+'">'+esc(r['title'])+'</a></td><td>'+esc(r['status'])+'</td><td>'+esc(r['priority'])+'</td></tr>'
    body+='</table><label>Action</label><select name="action"><option value="priority">Change priority</option><option value="assign">Assign agent (administrators only)</option><option value="status">Change status (In Progress / Pending)</option></select><label>New status</label><select name="new_status"><option value="In Progress">In Progress</option><option value="Pending">Pending</option></select><label>Priority</label><select name="priority">'+options([(x,x) for x in ('Low','Medium','High','Critical')])+'</select><label>Assign to</label><select name="assignee_id">'+options([(x['id'],x['username']) for x in agents])+'</select><button>Apply to selected tickets</button></form></div>'
    return self.page('Bulk Ticket Management',body+'<p><a href="/tickets/bulk/history">View bulk operation history</a></p>',u)
   if path.path=='/tickets':
    status=q.get('status',[''])[0];term=q.get('q',[''])[0][:100]
    sql='SELECT t.*,r.username requester,a.username assignee FROM tickets t JOIN users r ON r.id=t.requester_id LEFT JOIN users a ON a.id=t.assignee_id WHERE t.tenant_id=?';args=[t]
    if role=='requester':sql+=' AND t.requester_id=?';args.append(u['id'])
    if status=='Open':sql+=" AND t.status NOT IN ('Resolved','Closed')"
    elif status in ['New','In Progress','Pending','Resolved','Closed']:sql+=' AND t.status=?';args.append(status)
    if q.get('priority',[''])[0] in ['Low','Medium','High','Critical']:sql+=' AND t.priority=?';args.append(q['priority'][0])
    if q.get('category',[''])[0] in ['Offboarding']:sql+=' AND t.category=?';args.append(q['category'][0])
    if term:sql+=' AND (t.title LIKE ? OR t.description LIKE ?)';args.extend(['%'+term+'%']*2)
    agent_filter=q.get('agent',[''])[0]
    if agent_filter.isdigit() and role!='requester' and c.execute("SELECT 1 FROM users WHERE id=? AND tenant_id=? AND active=1 AND role IN ('admin','agent')",(int(agent_filter),t)).fetchone():
     sql+=' AND t.assignee_id=?';args.append(int(agent_filter))
    start=q.get('from',[''])[0];end=q.get('to',[''])[0]
    if len(start)==10 and start[4]=='-' and start[7]=='-' and start.replace('-','').isdigit():sql+=' AND substr(t.created_at,1,10)>=?';args.append(start)
    if len(end)==10 and end[4]=='-' and end[7]=='-' and end.replace('-','').isdigit():sql+=' AND substr(t.created_at,1,10)<=?';args.append(end)

    page_num=max(1,min(100000,int(q.get('page',['1'])[0]) if q.get('page',['1'])[0].isdigit() else 1))
    total=c.execute('SELECT count(*) FROM ('+sql+')',args).fetchone()[0]
    page_count=max(1,(total+49)//50);page_num=min(page_num,page_count)
    rows=c.execute(sql+' ORDER BY t.id DESC LIMIT 50 OFFSET ?',args+[50*(page_num-1)]).fetchall()
    _qp=urllib.parse.urlencode([(k,v) for k,v in [('q',term),('status',status),('priority',q.get('priority',[''])[0]),('category',q.get('category',[''])[0]),('agent',q.get('agent',[''])[0]),('from',q.get('from',[''])[0]),('to',q.get('to',[''])[0])] if v])
    _base='/tickets?'+(_qp+'&' if _qp else '')
    nav=f'<p>Page {page_num} of {page_count} ({total} tickets) '+((f'<a href="{_base}page={page_num-1}">Previous</a>') if page_num>1 else 'Previous')+' | '+((f'<a href="{_base}page={page_num+1}">Next</a>') if page_num<page_count else 'Next')+'</p>'
    search='<form class="card" method="get"><label>Search tickets</label><input name="q" value="'+esc(term)+'" placeholder="Title or description"><label>Status</label><select name="status">'+options([('','All'),('Open','Open (all active)')]+[(x,x) for x in ['New','In Progress','Pending','Resolved','Closed']],status)+'</select><p><button>Filter</button> <a href="/tickets">Clear</a></p></form>'
    agent_choices=c.execute("SELECT id,username FROM users WHERE tenant_id=? AND active=1 AND role IN ('admin','agent') ORDER BY username",(t,)).fetchall() if role!='requester' else []
    agent_select='<label>Assigned agent</label><select name="agent">'+options([('','All agents')]+[(str(x['id']),x['username']) for x in agent_choices],q.get('agent',[''])[0])+'</select>' if role!='requester' else ''
    search=search.replace('<p><button>Filter</button>', '<label>From</label><input type="date" name="from" value="'+esc(q.get('from',[''])[0])+'"><label>To</label><input type="date" name="to" value="'+esc(q.get('to',[''])[0])+'">'+agent_select+'<p><button>Filter</button>')
    body=search+'<p><a class="btn" href="/tickets/new">New ticket</a></p><div class="card"><table><tr><th>ID</th><th>Title</th><th>Priority</th><th>Status</th><th>Assigned</th><th>SLA</th></tr>'+''.join(f'<tr><td><a href="/tickets/{r["id"]}">#{r["id"]}</a></td><td>{esc(r["title"])}</td><td>{esc(r["priority"])}</td><td>{esc(r["status"])}</td><td>{esc(r["assignee"] or "Unassigned")}</td><td>{"Overdue" if r["due_at"]<now() and r["status"] not in ("Closed","Resolved") else "Within target"}</td></tr>' for r in rows)+'</table></div>'
    body+=nav;return self.page('Tickets',body,u)
   if path.path.startswith('/tickets/') and path.path.split('/')[-1].isdigit():
    id=int(path.path.split('/')[-1]);r=c.execute('SELECT * FROM tickets WHERE id=? AND tenant_id=?',(id,t)).fetchone()
    if not r or (role=='requester' and r['requester_id']!=u['id']):return self.send('Not found',404)
    ticket_lifecycle_schema(c)
    agents=c.execute("SELECT id,username FROM users WHERE tenant_id=? AND role IN ('admin','agent')",(t,)).fetchall();com=c.execute('SELECT c.*,u.username FROM comments c JOIN users u ON u.id=c.author_id WHERE c.ticket_id=? ORDER BY c.id',(id,)).fetchall()
    body=f'<div class="card"><p><b>Status:</b> {esc(r["status"])} · <b>Priority:</b> {esc(r["priority"])} · <b>Category:</b> {esc(r["category"])}</p><p>{esc(r["description"])}</p><p class="muted">Created {esc(fmt_datetime(r['created_at'],tenant_locale(c,t)))} · SLA target {esc(fmt_datetime(r['due_at'],tenant_locale(c,t)))}</p></div>'
    if r['status'] in ('Resolved','Closed') and r['assignee_id']:
     rating=c.execute('SELECT stars,comment,created_at FROM ticket_ratings WHERE tenant_id=? AND ticket_id=?',(t,id)).fetchone()
     if rating:body+='<div class="card"><h3>Service rating</h3><p>'+str(rating['stars'])+' / 5 stars · '+esc(rating['comment'])+'</p></div>'
     elif r['requester_id']==u['id']:
      body+='<div class="card"><h3>Rate your resolving agent</h3><form method="post" action="/tickets/rate">'+self.token()+'<input type="hidden" name="ticket_id" value="'+str(id)+'"><label>Rating</label><select name="stars">'+options([(x,str(x)+' stars') for x in range(1,6)])+'</select><label>Feedback (optional)</label><textarea name="comment" maxlength="1000"></textarea><button>Submit rating</button></form></div>'
    # Read-only, requester-safe fulfilment timeline; never expose internal task notes.
    fulfilment_schema(c)
    task_rows=c.execute('SELECT f.id,f.title,f.state,f.created_at,f.completed_at,COALESCE(u.username,?) assigned_name FROM fulfilment_tasks f LEFT JOIN fulfilment_task_assignments a ON a.tenant_id=f.tenant_id AND a.task_id=f.id LEFT JOIN users u ON u.id=a.assignee_id AND u.tenant_id=a.tenant_id WHERE f.tenant_id=? AND f.ticket_id=? ORDER BY f.id',('Unassigned',t,id)).fetchall()
    if task_rows:
     completed=sum(1 for task in task_rows if task['state']=='Completed')
     body+='<div class="card"><h2>Service fulfilment timeline</h2><p>'+str(completed)+' of '+str(len(task_rows))+' steps completed ('+str(round(100*completed/len(task_rows)))+'%)</p><ol>'
     for task in task_rows:
      body+='<li><strong>'+esc(task['title'])+'</strong> · '+esc(task['state'])
      if role!='requester':body+=' · Assigned to '+esc(task['assigned_name'])
      if task['completed_at']:body+=' · Completed '+esc(task['completed_at'])
      body+='</li>'
     body+='</ol></div>'
    # v1.2.18: requester-safe chronological ticket activity.
    events=[]
    for x in com:
     if role!='requester' or not x['internal']:
      events.append((str(x['created_at']), 'Comment by '+str(x['username'])+': '+str(x['body'])[:180]))
    changes=c.execute("SELECT at,action FROM audit WHERE tenant_id=? AND object_type='ticket' AND object_id=? ORDER BY id DESC LIMIT 100",(t,id)).fetchall()
    for x in changes:
     if role!='requester' or x['action'] in ('update','reopen','comment','create'):
      events.append((str(x['at']),str(x['action']).capitalize()))
    events.sort(key=lambda x:x[0],reverse=True)
    body+='<div class="card"><h2>Ticket activity timeline</h2>'+(''.join('<p><small>'+esc(a)+'</small> · '+esc(b)+'</p>' for a,b in events[:100]) or '<p>No activity recorded yet.</p>')+'</div>'
    if r['status']=='Resolved' and role=='admin':
     body+='<div class="card"><h2>Reopen ticket</h2><form method="post" action="/tickets/reopen">'+self.token()+f'<input type="hidden" name="id" value="{id}"><label>Reason</label><textarea name="reason" required maxlength="1000"></textarea><p><button>Reopen ticket</button></p></form></div>'
    if role!='requester':
     body+='<div class="card"><h2>Manage ticket</h2><form method="post" action="/tickets/update">'+self.token()+f'<input type="hidden" name="id" value="{id}"><label>Status</label><select name="status">'+options([(x,x) for x in ['New','In Progress','Pending','Resolved','Closed']],r['status'])+'</select><label>Assign to</label><select name="assignee_id"><option value="">Unassigned</option>'+options([(a['id'],a['username']) for a in agents],r['assignee_id'])+'</select><p><button>Save changes</button></p></form><form method="post" action="/approvals/request">'+self.token()+f'<input type="hidden" name="ticket_id" value="{id}"><button>Request approval</button></form></div>'
    body+='<div class="card"><h2>Conversation</h2>'+''.join(f'<p><b>{esc(x["username"])}</b> <span class="muted">{esc(x["created_at"])} {"(internal)" if x["internal"] else ""}</span><p>{esc(x["body"])}</p></p><hr>' for x in com if role!='requester' or not x['internal'])+'<form method="post" action="/comments">'+self.token()+f'<input type="hidden" name="ticket_id" value="{id}"><label>Add comment</label><textarea name="body" required maxlength="4000"></textarea>'+('<label><input type="checkbox" name="internal" value="1" style="width:auto"> Internal note</label>' if role!='requester' else '')+'<p><button>Post comment</button></p></form></div>'
    service_engine_schema(c)
    linked=c.execute('SELECT l.answers_json,sc.service_name FROM service_request_links l JOIN service_catalogue sc ON sc.id=l.service_id AND sc.tenant_id=l.tenant_id WHERE l.tenant_id=? AND l.ticket_id=?',(t,id)).fetchone()
    if linked:
     body+='<div class="card"><h2>Service request details</h2><p><b>Service:</b> '+esc(linked['service_name'])+'</p>'
     try:
      for label,value in json.loads(linked['answers_json'] or '{}').items():body+='<p><b>'+esc(label)+':</b> '+esc(value)+'</p>'
     except (ValueError,TypeError,AttributeError):pass
     body+='</div>'
    body+=approval_timeline(c,t,id)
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
    clearance_schema(c)
    visible_clause="" if role=='admin' or role=='agent' else " AND id IN (SELECT asset_id FROM asset_user_assignments WHERE tenant_id=? AND (user_id=? OR user_id IN (SELECT subordinate_id FROM reporting_clearance WHERE tenant_id=? AND manager_id=? AND active=1)))" if role in ('supervisor','hod','branch_manager') else " AND id IN (SELECT asset_id FROM asset_user_assignments WHERE tenant_id=? AND user_id=?)"
    vis_args=() if role in ('admin','agent') else (t,u['id'],t,u['id']) if role in ('supervisor','hod','branch_manager') else (t,u['id'])
    total=c.execute('SELECT count(*) FROM assets WHERE tenant_id=?'+visible_clause,(t,)+vis_args).fetchone()[0]
    page_count=max(1,(total+49)//50);page_num=min(page_num,page_count)
    rows=c.execute('SELECT * FROM assets WHERE tenant_id=?'+visible_clause+' ORDER BY id DESC LIMIT 50 OFFSET ?',(t,)+vis_args+(50*(page_num-1),)).fetchall()
    nav=f'<p>Page {page_num} of {page_count} ({total} assets) '+((f'<a href="/assets?page={page_num-1}">Previous</a>') if page_num>1 else 'Previous')+' | '+((f'<a href="/assets?page={page_num+1}">Next</a>') if page_num<page_count else 'Next')+'</p>'
    body='<div class="card"><table><tr><th>Asset Tag</th><th>Name</th><th>Type</th><th>Location</th><th>Status</th><th>Condition</th></tr>'+''.join(f'<tr><td><a href="/assets/{a["id"]}">{esc(a["tag"])}</a></td><td>{esc(a["name"])}</td><td>{esc(a["kind"])}</td><td>{esc(a["location"])}</td><td>{esc(a["status"])}</td><td>{esc(a["condition"] or "Not recorded")}</td></tr>' for a in rows)+'</table></div>'
    if self.can(c,u,'asset.register'):
     kinds=c.execute('SELECT name FROM asset_types WHERE tenant_id=? ORDER BY name',(t,)).fetchall();locs=c.execute('SELECT name FROM asset_locations WHERE tenant_id=? ORDER BY name',(t,)).fetchall()
     body+='<div class="card"><h2>Register asset</h2><form method="post" action="/assets">'+self.token()+'<label>Asset tag</label><input name="tag" required maxlength="40"><label>Name</label><input name="name" required maxlength="160"><label>Serial number</label><input name="serial_number" maxlength="100"><label>Type</label><select name="kind">'+options([(x['name'],x['name']) for x in kinds])+'</select><label>Location</label><select name="location">'+options([(x['name'],x['name']) for x in locs])+'</select><label>Condition</label><select name="condition">'+options([(x,x) for x in ['New','Good','Fair','Poor']])+'</select>'+('<label><input type="checkbox" name="skip_approval" value="1" style="width:auto"> Approve immediately (authorised override; audited)</label>' if self.can(c,u,'asset.approval_bypass') else '')+'<p><button>Add asset</button></p></form></div>'
    body+=nav;return self.page('IT assets',body,u)
   if path.path.startswith('/assets/') and path.path.split('/')[-1].isdigit():
    aid=int(path.path.split('/')[-1]);a=c.execute('SELECT * FROM assets WHERE id=? AND tenant_id=?',(aid,t)).fetchone()
    if not a or not asset_visible(c,u,aid):return self.send('Not found',404)
    previous=None
    following=None
    fields=['tag','name','serial_number','kind','location','status','condition','issued_to','issue_date','return_date']
    body='<div class="card"><table>'+''.join('<tr><th>'+esc(k.replace('_',' ').title())+'</th><td>'+esc(a[k] or 'Not recorded')+'</td></tr>' for k in fields)+'</table></div>'
    body+='<p><a href="/assets">All assets</a> &nbsp; '+(('<a href="/assets/'+str(previous['id'])+'">&larr; Previous: '+esc(previous['tag'])+'</a>') if previous else 'Previous')+' &nbsp; | &nbsp; '+(('<a href="/assets/'+str(following['id'])+'">Next: '+esc(following['tag'])+' &rarr;</a>') if following else 'Next')+'</p>'
    movements=c.execute('SELECT m.*,u.username FROM asset_movements m JOIN users u ON u.id=m.actor_id WHERE m.tenant_id=? AND m.asset_id=? ORDER BY m.id DESC',(t,aid)).fetchall()
    body+='<p><a class="btn" href="/assets/handover/'+str(aid)+'">Generate handover form</a></p><div class="card"><h2>Asset lifecycle history</h2>'+''.join(f'<p>{esc(x["created_at"])} · {esc(x["username"])} · {esc(x["old_status"])} → {esc(x["new_status"])} · {esc(x["issued_to"])} · {esc(x["notes"])}</p>' for x in movements)+'</div>'
    if self.can(c,u,'asset.register'):
     kinds=c.execute('SELECT name FROM asset_types WHERE tenant_id=? ORDER BY name',(t,)).fetchall();locs=c.execute('SELECT name FROM asset_locations WHERE tenant_id=? ORDER BY name',(t,)).fetchall()
     body+='<div class="card"><h2>Edit Asset Details (name, type, location, condition, assignment and lifecycle)</h2><form method="post" action="/assets/update">'+self.token()+f'<input type="hidden" name="id" value="{aid}"><label>Asset name</label><input name="name" value="'+esc(a['name'])+'" required><label>Type</label><select name="kind">'+options([(x['name'],x['name']) for x in kinds],a['kind'])+'</select><label>Location</label><select name="location">'+options([(x['name'],x['name']) for x in locs],a['location'])+'</select><label>Condition</label><select name="condition">'+options([(x,x) for x in ['New','Good','Fair','Poor']],a['condition'])+'</select><label>State</label><select name="status">'+options([(x,x) for x in ['Available','Active','Issued','Returned','Under Maintenance','Damaged','Retired','Disposed']],a['status'])+'</select><label>Issued to</label><select name="issued_to"><option value="">Select recipient</option>'+options([(x['name'],x['name']) for x in c.execute("SELECT name FROM employees WHERE tenant_id=? AND active=1",(t,)).fetchall()]+[(x['name'],x['name']+" (Department)") for x in c.execute("SELECT name FROM departments WHERE tenant_id=?",(t,)).fetchall()],a['issued_to'])+'</select><label>Issue date (YYYY-MM-DD)</label><input type="date" name="issue_date" value="'+esc(a['issue_date'])+'"><label>Return date (YYYY-MM-DD)</label><input type="date" name="return_date" value="'+esc(a['return_date'])+'"><label>Notes</label><textarea name="notes"></textarea><p><button>Save changes</button></p></form></div>'
    if self.can(c,u,'asset.propose'):
     body+='<div class="card"><h2>Request serial number correction</h2><p>Current serial: '+esc(a['serial_number'])+'</p><form method="post" action="/serial-corrections/request">'+self.token()+'<input type="hidden" name="asset_id" value="'+str(aid)+'"><label>Correct serial number</label><input name="serial" maxlength="100" required><label>Reason for correction</label><textarea name="reason" required maxlength="500"></textarea><p><button>Submit for approval</button></p></form></div>'
    if role=='admin':
     body+='<div class="card"><h2>Archive asset</h2><p>Archiving retains the asset record, serial number, and linked history.</p><form method="post" action="/assets/archive">'+self.token()+'<input type="hidden" name="asset_id" value="'+str(aid)+'"><label>Reason</label><textarea name="reason" required maxlength="500"></textarea><p><button>Archive asset</button></p></form></div>'
    return self.page('Asset '+a['tag'],body,u)
   if path.path=='/approval-delegations':
    if role!='admin':return self.denied('Approval delegation')
    approval_escalation_schema(c)
    users=c.execute("SELECT id,username FROM users WHERE tenant_id=? AND active=1 AND role='admin' ORDER BY username",(t,)).fetchall()
    rows=c.execute('SELECT d.*,a.username approver,b.username delegate FROM approval_delegations d JOIN users a ON a.id=d.approver_id AND a.tenant_id=d.tenant_id JOIN users b ON b.id=d.delegate_id AND b.tenant_id=d.tenant_id WHERE d.tenant_id=? ORDER BY d.starts_at DESC',(t,)).fetchall()
    body='<div class="card"><h2>Delegation register</h2><p>Delegates may decide only during the configured UTC validity period. Both users must be active administrators.</p>'
    for d in rows:
     body+='<p>'+esc(d['approver'])+' to '+esc(d['delegate'])+' | '+esc(d['starts_at'])+' to '+esc(d['expires_at'])+' | '+('Active' if d['active'] else 'Disabled')+'</p>'
     if d['active']:body+='<form method="post" action="/approval-delegations/revoke">'+self.token()+'<input type="hidden" name="approver_id" value="'+str(d['approver_id'])+'"><input type="hidden" name="delegate_id" value="'+str(d['delegate_id'])+'"><input type="hidden" name="starts_at" value="'+esc(d['starts_at'])+'"><button>Revoke delegation</button></form>'
    body+='</div><div class="card"><form method="post" action="/approval-delegations/add">'+self.token()+'<label>Original approver</label><select name="approver_id">'+options([(x['id'],x['username']) for x in users])+'</select><label>Delegate</label><select name="delegate_id">'+options([(x['id'],x['username']) for x in users])+'</select><label>Start date UTC</label><input type="date" name="starts" required><label>End date UTC (inclusive)</label><input type="date" name="expires" required><button>Create delegation</button></form></div>'
    return self.page('Approval delegations',body,u)
   if path.path=='/approval-escalation-settings':
    if role!='admin':return self.denied('Escalation settings')
    approval_escalation_schema(c)
    admins=c.execute("SELECT id,username FROM users WHERE tenant_id=? AND role='admin' AND active=1 ORDER BY username",(t,)).fetchall()
    selected={x['user_id'] for x in c.execute('SELECT user_id FROM approval_escalation_recipients WHERE tenant_id=?',(t,)).fetchall()}
    body='<div class="card"><h2>Escalation recipients</h2><p>When none are selected, all active tenant administrators receive overdue escalation alerts.</p><form method="post" action="/approval-escalation-settings">'+self.token()
    for a in admins:body+='<label><input type="checkbox" style="width:auto" name="recipient" value="'+str(a['id'])+'" '+('checked' if a['id'] in selected else '')+'> '+esc(a['username'])+'</label>'
    body+='<button>Save recipients</button></form></div>'
    history=c.execute('SELECT ran_at,notifications_created FROM approval_scheduler_runs WHERE tenant_id=? ORDER BY ran_at DESC LIMIT 20',(t,)).fetchall()
    body+='<div class="card"><h3>Recent scheduler runs</h3>'+''.join('<p>'+esc(x['ran_at'])+' | '+str(x['notifications_created'])+' notifications</p>' for x in history)+'</div>'
    return self.page('Escalation settings',body,u)
   if path.path=='/approval-performance':
    if role!='admin':return self.denied('Approval performance')
    return self.page('Approval performance',approval_performance_view(c,t).replace('{{TOKEN}}',self.token())+'<div class="card"><a class="btn" href="/approval-delegations">Manage delegations</a> <a class="btn" href="/approval-escalation-settings">Escalation settings</a><form method="post" action="/approval-performance/scan">'+self.token()+'<button>Scan deadlines and send reminders</button></form></div>',u)
   if path.path=='/approvals':
    approval_flow_schema(c)
    rows=c.execute('SELECT p.*,t.title FROM approvals p JOIN tickets t ON t.id=p.ticket_id WHERE p.tenant_id=? ORDER BY p.id DESC',(t,)).fetchall();body='<div class="card"><table><tr><th>Ticket</th><th>State</th><th>Action</th></tr>'
    for a in rows:
     if role=='requester' and not c.execute('SELECT 1 FROM tickets WHERE id=? AND requester_id=?',(a['ticket_id'],u['id'])).fetchone():continue
     body+=f'<tr><td>#{a["ticket_id"]} {esc(a["title"])}</td><td>{esc(a["state"])}</td><td>'
     step=c.execute("SELECT approver_id,step_no FROM service_approval_steps WHERE tenant_id=? AND approval_id=? AND state='Pending'",(t,a['id'])).fetchone()
     if step:body+='<span>Level '+str(step['step_no'])+' pending</span> '
     if role=='admin' and a['state']=='Pending' and (not step or step['approver_id']==u['id'] or (approval_delegate(c,t,step['approver_id']) and approval_delegate(c,t,step['approver_id'])['delegate_id']==u['id'])):body+='<form method="post" action="/approvals/decide">'+self.token()+f'<input type="hidden" name="id" value="{a["id"]}"><input name="reason" placeholder="Reason required for rejection" maxlength="500"><button name="state" value="Approved">Approve</button> <button name="state" value="Rejected">Reject</button></form>'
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
   if path.path=='/audit-logs/export':
     if role!='admin':return self.denied('Audit Logs')
     prune_audit(c,t);_out=io.StringIO();_w=csv.writer(_out);_w.writerow(['id','actor','action','object_type','object_id','at'])
     for _r in c.execute('SELECT d.id,u.username,d.action,d.object_type,d.object_id,d.at FROM audit_details d JOIN users u ON u.id=d.actor_id WHERE d.tenant_id=? ORDER BY d.id',(t,)).fetchall():_w.writerow(list(_r))
     return self.send(_out.getvalue().encode('utf-8-sig'),200,ctype='text/csv; charset=utf-8',headers=[('Content-Disposition','attachment; filename="audit-log.csv"')])
   if path.path=='/audit-logs':
    if role!='admin':return self.denied('Audit Logs')
    rows=c.execute('SELECT d.*,u.username FROM audit_details d JOIN users u ON u.id=d.actor_id WHERE d.tenant_id=? ORDER BY d.id DESC LIMIT 200',(t,)).fetchall()
    body='<div class="card"><table><tr><th>Time</th><th>User</th><th>Action</th><th>Record</th><th>Before</th><th>After</th></tr>'+''.join(f'<tr><td>{esc(r["at"])}</td><td>{esc(r["username"])}</td><td>{esc(r["action"])}</td><td>{esc(r["object_type"])} #{r["object_id"]}</td><td>{esc(r["before_json"])}</td><td>{esc(r["after_json"])}</td></tr>' for r in rows)+'</table></div>'
    return self.page('Audit Logs',body,u)
  self.send('Not found',404)
 def do_POST(self):
  clear_tenant_context()
  path=urllib.parse.urlparse(self.path).path
  if path=='/stripe/webhook':
    _n=int(self.headers.get('Content-Length','0'));_raw=self.rfile.read(_n) if 0<=_n<=65536 else b''
    if not _stripe_signature_ok(_raw,self.headers.get('Stripe-Signature',''),os.environ.get('GENZ_STRIPE_WEBHOOK_SECRET','')):return self.send('Invalid signature',400)
    try:_ev=json.loads(_raw.decode())
    except Exception:return self.send('Invalid payload',400)
    _obj=(_ev.get('data') or {}).get('object') or {};_code=(_obj.get('metadata') or {}).get('tenant_code')
    if _ev.get('type')=='checkout.session.completed' and _code:_activate_paid_signup(_code)
    elif _ev.get('type') in ('checkout.session.expired','payment_intent.payment_failed') and _code:
     with registry_conn() as _rc:_rc.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) SELECT id,?,?,? FROM tenants WHERE code=?',('signup_payment_failed',_ev.get('type'),now(),_code))
    return self.send('ok',200,ctype='text/plain')
  if path.startswith('/api/v1/'):return self._api_post(path)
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
    if len(pw)<org_setting_int(c,r['tenant_id'],'password_min_length',12):return self.send('Password is shorter than your organization policy',400)
    c.execute('UPDATE users SET password=?,active=1 WHERE id=? AND tenant_id=?',(hashpw(pw),r['user_id'],r['tenant_id']))
    c.execute('UPDATE tenant_invitations SET used_at=? WHERE id=?',(int(time.time()),r['id']))
    c.execute('UPDATE tenant_invitations SET used_at=? WHERE tenant_id=? AND user_id=? AND used_at IS NULL',(int(time.time()),r['tenant_id'],r['user_id']))
    c.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) VALUES(?,?,?,?)',(r['tenant_id'],'invitation_accepted','tenant admin activated',now()))
    with registry_conn() as _rc:_rc.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) VALUES(?,?,?,?)',(r['tenant_id'],'invitation_accepted','tenant admin activated',now()))
    _un=c.execute('SELECT username,role FROM users WHERE id=?',(r['user_id'],)).fetchone();registry_sync_member(r['tenant_id'],_un['username'],r['user_id'],_un['role'],1)
   return self.page('Account activated','<div class="card"><p>Your account is active.</p><a href="/login">Sign in</a></div>')
  if path=='/forgot-password':
   tenant=(f.get('tenant') or '').strip().lower();username=(f.get('username') or '').strip()[:50]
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
    if len(pw)<org_setting_int(c,r['tenant_id'],'password_min_length',12):return self.send('Password is shorter than your organization policy',400)
    c.execute('UPDATE users SET password=? WHERE id=? AND tenant_id=?',(hashpw(pw),r['user_id'],r['tenant_id']))
    c.execute('UPDATE email_reset_tokens SET used_at=? WHERE user_id=? AND tenant_id=? AND used_at IS NULL',(current,r['user_id'],r['tenant_id']))
    c.execute('INSERT INTO audit_details(tenant_id,actor_id,action,object_type,object_id,before_json,after_json,at) VALUES(?,?,?,?,?,?,?,?)',(r['tenant_id'],r['user_id'],'password_reset','user',r['user_id'],'{}','{}',now()))
   revoke_user_sessions(r['user_id'],r['tenant_id'])
   return self.page('Password updated','<div class="card"><p>Your password has been updated. You can now sign in.</p><a href="/login">Sign in</a></div>')
  if path=='/login':
   throttle_key=((f.get('tenant') or '').strip().lower(),f.get('username') or '',self.client_address[0] if self.client_address else '')
   if login_throttled(throttle_key):return self.page('Sign in failed','<p class="err">Too many sign-in attempts. Wait a few minutes and try again.</p><a href="/login">Try again</a>')
   set_tenant_context(code=f.get('tenant'))
   if PG_MODE and not tenant_path_by_code(f.get('tenant')):login_failed(throttle_key);return self.page('Sign in failed','<p class="err">Invalid credentials.</p><a href="/login">Try again</a>')
   with conn() as c:r=c.execute('SELECT u.* FROM users u JOIN tenants t ON t.id=u.tenant_id WHERE t.name=? AND u.username=? AND NOT EXISTS (SELECT 1 FROM tenant_subscriptions s WHERE s.tenant_id=t.id AND s.status<>?)',((f.get('tenant') or '').strip().lower(),f.get('username'),'active')).fetchone()
   if not r or not tenant_active(r['tenant_id']) or not r['active'] or not check(f.get('password',''),r['password']):login_failed(throttle_key);return self.page('Sign in failed','<p class="err">Invalid credentials.</p><a href="/login">Try again</a>')
   LOGIN_FAILS.pop(throttle_key,None)
   _mfa=False
   try:_mfa=bool(r['totp_enabled'] and r['totp_secret'])
   except Exception:_mfa=False
   if _mfa:
    pending=create_session(r['id'],-r['tenant_id'],300);return self.page('Two-factor authentication','<div class="card" style="max-width:470px;margin:30px auto"><h2>Check your authenticator</h2><p>Enter the 6-digit code (or a recovery code).</p><form method="post" action="/login/mfa"><input type="hidden" name="pending" value="'+esc(pending)+'"><label>Code</label><input name="code" required autocomplete="one-time-code"><p><button>Verify</button></p></form></div>')
   with conn() as audit_conn:audit_conn.execute('INSERT INTO audit_details(tenant_id,actor_id,action,object_type,object_id,before_json,after_json,at) VALUES(?,?,?,?,?,?,?,?)',(r['tenant_id'],r['id'],'login','session',r['id'],'{}','{}',now()))
   sid=create_session(r['id'],r['tenant_id'],ttl=org_setting_int(conn(),r['tenant_id'],'session_hours',8)*3600);return self.redirect('/',[('Set-Cookie',f'sid={sid}; HttpOnly; SameSite=Lax; Path=/'+secure_cookie())])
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

    sid=create_session(_uid,_tid,ttl=org_setting_int(conn(),_tid,'session_hours',8)*3600);return self.redirect('/',[('Set-Cookie',f'sid={sid}; HttpOnly; SameSite=Lax; Path=/'+secure_cookie())])

  if path=='/signup':
    if not signup_enabled():return self.send('Registration is closed',403)
    _code=(f.get('code') or '').strip().lower();_name=(f.get('name') or '').strip();_email=(f.get('email') or '').strip().lower();_admin=(f.get('admin') or '').strip();_industry=f.get('industry') or 'General';_plan=f.get('plan') or 'Trial'
    _err=_signup_error(_code,_name,_email,_admin,_industry,_plan);_skey=('signup',_code,self.client_address[0] if self.client_address else '')
    if _err:login_failed(_skey);return self.send(_err,400)
    if login_throttled(_skey):return self.send('Too many sign-up attempts. Wait a few minutes and try again.',429)
    with registry_conn() as _rc:_exists=_rc.execute('SELECT 1 FROM tenants WHERE code=?',(_code,)).fetchone()
    if _exists:return self.send('That organization code is already taken. Choose another.',409)
    _base=os.environ.get('GENZ_PUBLIC_BASE_URL','').rstrip('/')
    if not (_base.startswith('https://') or _base.startswith('http://127.0.0.1:') or _base.startswith('http://localhost:')):return self.send('Online sign-up is not configured (GENZ_PUBLIC_BASE_URL).',500)
    _paid=PLAN_PRICES_CENTS[_plan]>0
    if _paid and not os.environ.get('GENZ_STRIPE_SECRET_KEY'):return self.send('Online payment is not configured yet. Choose the free Trial plan or contact Genz Technology Centre.',400)
    from datetime import date as _date,timedelta as _td
    _renewal=(_date.today()+_td(days=14 if _plan=='Trial' else 30)).isoformat()
    _tid,_token=_provision_signup(_code,_name,_industry,_plan,_email,_admin,'suspended' if _paid else 'active',_renewal,make_admin=not _paid)
    if _paid:
     try:_url=_stripe_checkout_url(_code,_plan,_base)
     except Exception as _e:return self.send('Your workspace was reserved, but checkout could not be started ('+esc(str(_e)[:120])+'). Contact Genz support with your organization code.',502)
     return self.redirect(_url)
    try:send_invite_email(_email,_base+'/tenant-activate?token='+urllib.parse.quote(_token))
    except Exception:return self.page('Workspace created','<div class="card"><p>Your workspace was created, but the invitation email could not be sent. Please contact Genz support (do not register again with the same code) — the invitation can be resent from the platform dashboard.</p></div>')
    return self.page('Workspace created','<div class="card"><h2>Welcome to Genz ITSM</h2><p>Your Trial workspace <b>'+esc(_name)+'</b> is ready. An invitation email with a single-use activation link (expires in 24 hours) was sent to <b>'+esc(_email)+'</b>.</p><p><a href="/login">Go to sign in</a></p></div>')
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
    keys=['asset.view','asset.register','asset.propose','asset.approve','asset.approval_bypass','asset.issue','asset.dispose','inventory.import','ticket.manage','reports.view','directory.manage','knowledge.view','knowledge.edit','knowledge.review','canned.use','canned.edit','users.manage','audit.view','announcements.manage']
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
   if path in ('/announcements/create','/announcements/update'):
    if not self.can(c,u,'announcements.manage'):return self.denied('Announcements Management')
    announcement_schema(c)
    title=(f.get('title') or '').strip()[:160];message=(f.get('body') or '').strip()[:4000]
    try:
     start_date=datetime.fromisoformat(f.get('starts','')).replace(tzinfo=timezone.utc)
     end_date=datetime.fromisoformat(f.get('expires','')).replace(tzinfo=timezone.utc)+timedelta(days=1)
    except ValueError:return self.send('Valid start and expiry dates required',400)
    if not title or not message or end_date<=start_date:return self.send('Invalid announcement details or expiry',400)
    if path.endswith('/create'):
     aid=c.execute('INSERT INTO announcements(tenant_id,title,body,created_by,created_at) VALUES(?,?,?,?,?)',(t,title,message,u['id'],now())).lastrowid
     c.execute('INSERT INTO announcement_lifecycle(tenant_id,announcement_id,starts_at,expires_at,active) VALUES(?,?,?,?,1)',(t,aid,start_date.isoformat(),end_date.isoformat()))
     self.audit_change(c,u,'create','announcement',aid,{}, {'title':title,'expires_at':end_date.isoformat()})
    else:
     item=c.execute('SELECT * FROM announcements WHERE id=? AND tenant_id=?',(f.get('id'),t)).fetchone()
     if not item:return self.send('Announcement not found',404)
     active=f.get('active')
     if active not in ('0','1'):return self.send('Invalid status',400)
     c.execute('UPDATE announcements SET title=?,body=? WHERE id=? AND tenant_id=?',(title,message,item['id'],t))
     c.execute('UPDATE announcement_lifecycle SET starts_at=?,expires_at=?,active=? WHERE tenant_id=? AND announcement_id=?',(start_date.isoformat(),end_date.isoformat(),int(active),t,item['id']))
     self.audit_change(c,u,'edit','announcement',item['id'],{'title':item['title']},{'title':title,'active':active,'expires_at':end_date.isoformat()})
    return self.redirect('/announcements')
   if path=='/announcements/read':
    announcement_schema(c)
    item=c.execute('SELECT a.id FROM announcements a JOIN announcement_lifecycle l ON l.tenant_id=a.tenant_id AND l.announcement_id=a.id WHERE a.id=? AND a.tenant_id=? AND l.active=1 AND l.starts_at<=? AND l.expires_at>?',(f.get('id'),t,now(),now())).fetchone()
    if not item:return self.send('Announcement unavailable',404)
    c.execute('INSERT OR IGNORE INTO announcement_reads(announcement_id,user_id,read_at) VALUES(?,?,?)',(item['id'],u['id'],now()))
    return self.redirect('/announcements')
   if path=='/users/erase':
     if role!='admin':return self.denied('User Administration')
     _target=c.execute('SELECT * FROM users WHERE id=? AND tenant_id=?',(f.get('id'),t)).fetchone()
     if not _target:return self.send('Not found',404)
     if _target['id']==u['id']:return self.send('Cannot erase your own account',400)
     if (f.get('confirm_username') or '').strip()!=_target['username']:return self.send('Type the username exactly to confirm erasure',400)
     if _target['role']=='admin' and _target['active'] and c.execute("SELECT count(*) FROM users WHERE tenant_id=? AND role='admin' AND active=1",(t,)).fetchone()[0]<=1:return self.send('Cannot erase the last active administrator',400)
     c.execute('UPDATE users SET username=?,password=?,active=0,recovery_email=NULL,email_verified=0,totp_secret=NULL,totp_enabled=0,recovery_codes=NULL WHERE id=? AND tenant_id=?',(f'deleted-user-{_target["id"]}',hashpw(secrets.token_urlsafe(32)),_target['id'],t))
     with registry_conn() as _rc:_rc.execute('DELETE FROM memberships WHERE tenant_id=? AND user_id=?',(t,_target['id']))
     revoke_user_sessions(_target['id'],t);self.audit_change(c,u,'erase','user',_target['id'],{'username':_target['username']},{'username':f'deleted-user-{_target["id"]}'});return self.redirect('/users')
   if path=='/api-tokens/create':
     if role!='admin':return self.denied('API Tokens')
     _name=(f.get('name') or '').strip()[:80];_scope=f.get('scopes') if f.get('scopes') in ('read','write') else 'read'
     if not _name:return self.send('Name required',400)
     _tok=secrets.token_urlsafe(32);c.execute('INSERT INTO api_tokens(tenant_id,user_id,name,token_hash,scopes,created_at) VALUES(?,?,?,?,?,?)',(t,u['id'],_name,hashlib.sha256(_tok.encode()).hexdigest(),_scope,now()));self.audit_change(c,u,'create','api_token',0,{},{'name':_name,'scopes':_scope});return self.page('API token created','<div class="card"><h2>API token created</h2><p>Copy it now — it will not be shown again:</p><p><code>'+esc(_tok)+'</code></p><p><a href="/api-tokens">Back to API tokens</a></p></div>',u)
   if path=='/api-tokens/revoke':
     if role!='admin':return self.denied('API Tokens')
     c.execute('UPDATE api_tokens SET revoked_at=? WHERE id=? AND tenant_id=? AND revoked_at IS NULL',(now(),f.get('id'),t));self.audit_change(c,u,'revoke','api_token',int(f.get('id') or 0) or 0,{},{'revoked':True});return self.redirect('/api-tokens')
   if path=='/webhooks/create':
     if role!='admin':return self.denied('Webhooks')
     _url=(f.get('url') or '').strip()[:500];_evs=f.get('event') or []
     if isinstance(_evs,str):_evs=[_evs]
     _evs=[e for e in _evs if e in ('ticket.created','ticket.updated','comment.added','asset.created')]
     if not _url.startswith('https://') and not _url.startswith('http://127.0.0.1'):return self.send('Webhook URL must use https',400)
     if not _evs:return self.send('Select at least one event',400)
     _sec=secrets.token_urlsafe(32);c.execute('INSERT INTO webhooks(tenant_id,url,events,secret,active,created_at) VALUES(?,?,?,?,1,?)',(t,_url,json.dumps(_evs),_sec,now()));self.audit_change(c,u,'create','webhook',0,{},{'url':_url,'events':_evs});return self.page('Webhook created','<div class="card"><h2>Webhook created</h2><p>Signing secret (shown once):</p><p><code>'+esc(_sec)+'</code></p><p><a href="/webhooks">Back to webhooks</a></p></div>',u)
   if path=='/webhooks/delete':
     if role!='admin':return self.denied('Webhooks')
     c.execute('DELETE FROM webhooks WHERE id=? AND tenant_id=?',(f.get('id'),t));self.audit_change(c,u,'delete','webhook',int(f.get('id') or 0) or 0,{},{'deleted':True});return self.redirect('/webhooks')
   if path=='/users/update':
    if role!='admin':return self.denied('User Administration')
    target=c.execute('SELECT * FROM users WHERE id=? AND tenant_id=?',(f.get('id'),t)).fetchone();username=f.get('username','').strip()[:50];newrole=f.get('role');active=f.get('active');pw=f.get('password','');email=(f.get('recovery_email') or '').strip().lower()[:254];verified=int(bool(email) and f.get('email_verified')=='1')
    if not target or not username or newrole not in USER_ROLES or active not in ('0','1') or (pw and len(pw)<org_setting_int(c,t,'password_min_length',12)):return self.send('Invalid user fields',400)
    if target['id']==u['id'] and (active=='0' or newrole!='admin'):return self.send('Cannot disable or demote your current admin session',400)
    try:c.execute('UPDATE users SET username=?,role=?,active=?,password=?,recovery_email=?,email_verified=? WHERE id=? AND tenant_id=?',(username,newrole,int(active),hashpw(pw) if pw else target['password'],email or None,verified,target['id'],t))
    except INTEGRITY_ERRORS:return self.send('Username already exists',409)
    if pw or active=='0':
     _ck=SimpleCookie();_ck.load(self.headers.get('Cookie',''));_sid=_ck.get('sid').value if _ck.get('sid') else None;revoke_user_sessions(target['id'],t,_sid if target['id']==u['id'] else None)
    registry_sync_member(t,username,target['id'],newrole,active)
    self.audit_change(c,u,'update','user',target['id'],{'username':target['username'],'role':target['role']},{'username':username,'role':newrole,'active':active,'password_changed':bool(pw)});return self.redirect('/users')
   if path in ('/knowledge/category','/knowledge/feedback'):
    knowledge_discovery_schema(c)
    article=c.execute("SELECT id FROM knowledge_articles WHERE tenant_id=? AND id=? AND status='Published'",(t,f.get('id'))).fetchone()
    if not article:return self.send('Article not found',404)
    if path=='/knowledge/feedback':
     if f.get('helpful') not in ('0','1'):return self.send('Invalid feedback',400)
     c.execute('INSERT INTO knowledge_feedback(tenant_id,article_id,user_id,helpful,created_at) VALUES(?,?,?,?,?) ON CONFLICT(tenant_id,article_id,user_id) DO UPDATE SET helpful=excluded.helpful,created_at=excluded.created_at',(t,article['id'],u['id'],int(f['helpful']),now()))
    else:
     if not self.can(c,u,'knowledge.edit'):return self.denied('Knowledge categorisation')
     category=f.get('category')
     if category not in ('General','Accounts','Security','Hardware','Network','Applications','Service Requests'):return self.send('Invalid category',400)
     c.execute('INSERT INTO knowledge_categories(tenant_id,article_id,category) VALUES(?,?,?) ON CONFLICT(tenant_id,article_id) DO UPDATE SET category=excluded.category',(t,article['id'],category))
     self.audit_change(c,u,'categorize','knowledge',article['id'],{}, {'category':category})
    return self.redirect('/knowledge')
   if path=='/knowledge/archive':
    if not self.can(c,u,'knowledge.edit'):return self.denied('Knowledge Archiving')
    knowledge_quality_schema(c)
    a=c.execute('SELECT id,title FROM knowledge_articles WHERE tenant_id=? AND id=?',(t,f.get('id'))).fetchone()
    if not a:return self.send('Article not found',404)
    action=f.get('action');reason=(f.get('reason') or '').strip()[:500]
    if action=='archive' and reason:
     c.execute('INSERT INTO knowledge_archives(tenant_id,article_id,archived_by,archived_at,reason) VALUES(?,?,?,?,?) ON CONFLICT(tenant_id,article_id) DO NOTHING',(t,a['id'],u['id'],now(),reason))
    elif action=='restore':c.execute('DELETE FROM knowledge_archives WHERE tenant_id=? AND article_id=?',(t,a['id']))
    else:return self.send('Archive reason required or invalid action',400)
    self.audit_change(c,u,action,'knowledge',a['id'],{}, {'reason':reason})
    return self.redirect('/knowledge/quality')
   if path in ('/knowledge/improvements','/knowledge/improvements/manage'):
    knowledge_governance_schema(c)
    if path=='/knowledge/improvements':
     article=c.execute("SELECT id FROM knowledge_articles WHERE id=? AND tenant_id=? AND status='Published'",(f.get('article_id'),t)).fetchone()
     if not article:return self.send('Article not found',404)
     reason=f.get('reason','')
     details=f.get('details','').strip()[:2000]
     if reason not in ('Outdated','Incorrect','Unclear','Missing information') or not details:return self.send('Invalid improvement request',400)
     c.execute('INSERT INTO knowledge_improvements(tenant_id,article_id,reported_by,reason,details,created_at,updated_at) VALUES(?,?,?,?,?,?,?)',(t,article['id'],u['id'],reason,details,now(),now()))
    else:
     if not self.can(c,u,'knowledge.edit'):return self.denied('Knowledge Improvements')
     r=c.execute('SELECT * FROM knowledge_improvements WHERE id=? AND tenant_id=?',(f.get('id'),t)).fetchone()
     if not r:return self.send('Not found',404)
     state=f.get('state','')
     if state not in ('Submitted','Assigned','In Review','Awaiting Approval','Completed','Rejected'):return self.send('Invalid state',400)
     assignee=f.get('assigned_to','')
     if assignee and not c.execute('SELECT 1 FROM users WHERE id=? AND tenant_id=? AND active=1',(assignee,t)).fetchone():return self.send('Invalid assignee',400)
     revision=f.get('revision_id','').strip()
     if state=='Completed':
      linked=c.execute("SELECT 1 FROM knowledge_review_requests WHERE id=? AND tenant_id=? AND article_id=? AND state='Approved'",(revision,t,r['article_id'])).fetchone() if revision.isdigit() else None
      if not linked:return self.send('An approved article revision is required before completion',400)
     c.execute('UPDATE knowledge_improvements SET state=?,assigned_to=?,revision_id=?,updated_at=? WHERE id=? AND tenant_id=?',(state,int(assignee) if assignee else None,int(revision) if revision.isdigit() else None,now(),r['id'],t))
     self.audit(c,u,'knowledge_improvement_update','knowledge',r['article_id'])
    if path=='/knowledge/improvements/manage':
     changed=c.execute('SELECT reported_by,assigned_to,state,article_id FROM knowledge_improvements WHERE tenant_id=? AND id=?',(t,f.get('id'))).fetchone()
     if changed:
      recipients={changed['reported_by']}
      if changed['assigned_to']:recipients.add(changed['assigned_to'])
      for recipient in recipients:
       if recipient!=u['id'] and c.execute('SELECT 1 FROM users WHERE tenant_id=? AND id=? AND active=1',(t,recipient)).fetchone():
        c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,recipient,'Knowledge improvement #'+str(f.get('id'))+' is now '+changed['state'],now(),'/knowledge/improvements'))
    return self.redirect('/knowledge/improvements')
   if path=='/knowledge/governance':
    if not self.can(c,u,'knowledge.edit'):return self.denied('Knowledge Governance')
    knowledge_governance_schema(c)
    a=c.execute('SELECT id FROM knowledge_articles WHERE tenant_id=? AND id=?',(t,f.get('id'))).fetchone()
    owner=c.execute('SELECT id FROM users WHERE tenant_id=? AND id=? AND active=1',(t,f.get('owner_id'))).fetchone()
    due=(f.get('review_due_at') or '').strip()
    if not a or not owner or len(due)!=10 or due[4]!='-' or due[7]!='-' or not due.replace('-','').isdigit():return self.send('Invalid governance fields',400)
    c.execute('INSERT INTO knowledge_governance(tenant_id,article_id,owner_id,review_due_at) VALUES(?,?,?,?) ON CONFLICT(tenant_id,article_id) DO UPDATE SET owner_id=excluded.owner_id,review_due_at=excluded.review_due_at',(t,a['id'],owner['id'],due))
    self.audit_change(c,u,'governance','knowledge',a['id'],{}, {'owner_id':owner['id'],'review_due_at':due})
    return self.redirect('/knowledge/governance')
   if path=='/knowledge/reviews/decide':
    if not self.can(c,u,'knowledge.review'):return self.denied('Knowledge Publication Approval')
    knowledge_governance_schema(c)
    r=c.execute("SELECT * FROM knowledge_review_requests WHERE id=? AND tenant_id=? AND state='Pending'",(f.get('id'),t)).fetchone()
    decision=f.get('decision');reason=(f.get('reason') or '').strip()[:500]
    if not r or r['requested_by']==u['id'] or decision not in ('Approved','Rejected') or (decision=='Rejected' and not reason):return self.send('Invalid review decision or reason',400)
    a=c.execute('SELECT * FROM knowledge_articles WHERE tenant_id=? AND id=?',(t,r['article_id'])).fetchone()
    if not a:return self.send('Article not found',404)
    baseline=c.execute('SELECT content_hash FROM knowledge_review_baselines WHERE tenant_id=? AND request_id=?',(t,r['id'])).fetchone()
    if decision=='Approved' and (not baseline or baseline['content_hash']!=knowledge_content_hash(a['title'],a['body'],a['status'])):
     return self.send('Revision is stale or predates version protection. Request a new review from the latest article.',409)
    if decision=='Approved':
     c.execute('INSERT INTO knowledge_versions(tenant_id,article_id,title,body,status,changed_by,changed_at) VALUES(?,?,?,?,?,?,?)',(t,a['id'],a['title'],a['body'],a['status'],u['id'],now()))
     c.execute('UPDATE knowledge_articles SET title=?,body=?,status=? WHERE tenant_id=? AND id=?',(r['proposed_title'],r['proposed_body'],r['proposed_status'],t,a['id']))
    c.execute("UPDATE knowledge_review_requests SET state=?,decided_by=?,decided_at=?,reason=? WHERE tenant_id=? AND id=? AND state='Pending'",(decision,u['id'],now(),reason,t,r['id']))
    self.audit_change(c,u,decision,'knowledge_review',r['id'],{'title':a['title'],'status':a['status']},{'title':r['proposed_title'],'status':r['proposed_status'],'reason':reason})
    return self.redirect('/knowledge/reviews')
   if path=='/knowledge':
    if not self.can(c,u,'knowledge.edit'):return self.denied('Knowledge Base Editing')
    title=f.get('title','').strip()[:160];body=f.get('body','').strip()[:8000];status=f.get('status')
    if not title or not body or status not in ('Draft','Published'):return self.send('Invalid article',400)
    id=c.execute('INSERT INTO knowledge_articles(tenant_id,title,body,status,created_by,created_at) VALUES(?,?,?,?,?,?)',(t,title,body,'Draft',u['id'],now())).lastrowid
    self.audit_change(c,u,'create','knowledge',id,{}, {'title':title,'status':'Draft'})
    if status=='Published':
     knowledge_governance_schema(c)
     rid=c.execute('INSERT INTO knowledge_review_requests(tenant_id,article_id,proposed_title,proposed_body,proposed_status,requested_by,requested_at) VALUES(?,?,?,?,?,?,?)',(t,id,title,body,'Published',u['id'],now())).lastrowid
     c.execute('INSERT INTO knowledge_review_baselines(tenant_id,request_id,content_hash) VALUES(?,?,?)',(t,rid,knowledge_content_hash(title,body,'Draft')))
    return self.redirect('/knowledge/reviews' if status=='Published' else '/knowledge')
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
    _lm=plan_limit_message(c,t,'assets',len(valid)-1)
    if _lm:return self.page('Import blocked','<div class="card"><p class="err">'+esc(_lm)+'</p></div>',u)
    setting=c.execute('SELECT approval_required FROM organization_settings WHERE tenant_id=?',(t,)).fetchone();pending=bool(setting and setting['approval_required']) and not (f.get('skip_approval')=='1' and self.can(c,u,'asset.approval_bypass'))
    for tag,name,kind,loc,condition,serial in valid:
     aid=c.execute('INSERT INTO assets(tenant_id,tag,name,kind,location,condition,serial_number,status,created_by) VALUES(?,?,?,?,?,?,?,?,?)',(t,tag,name,kind,loc,condition,serial,'Pending Approval' if pending else 'Active',u['id'])).lastrowid
     if pending:c.execute('INSERT INTO asset_approvals(tenant_id,asset_id,requested_by,created_at) VALUES(?,?,?,?)',(t,aid,u['id'],now()))
     self.audit_change(c,u,'import_approved_override' if not pending and f.get('skip_approval')=='1' else 'import','asset',aid,{}, {'tag':tag,'approval_bypassed':bool(not pending and f.get('skip_approval')=='1')})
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
     knowledge_governance_schema(c)
     rid=c.execute('INSERT INTO knowledge_review_requests(tenant_id,article_id,proposed_title,proposed_body,proposed_status,requested_by,requested_at) VALUES(?,?,?,?,?,?,?)',(t,item['id'],title,text,status,u['id'],now())).lastrowid
     c.execute('INSERT INTO knowledge_review_baselines(tenant_id,request_id,content_hash) VALUES(?,?,?)',(t,rid,knowledge_content_hash(item['title'],item['body'],item['status'])))
     self.audit_change(c,u,'propose_edit','knowledge',item['id'],before,{'title':title,'status':status})
     return self.redirect('/knowledge/reviews')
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
     # Notify authorized approvers within this tenant, excluding the requester.
     for reviewer in c.execute("SELECT * FROM users WHERE tenant_id=? AND active=1 AND id<>?",(t,u['id'])).fetchall():
      if reviewer['role']=='admin' and self.can(c,reviewer,'asset.approve'):
       c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,reviewer['id'],'Asset change awaiting approval: '+a['tag']+' (request #'+str(rid)+')',now(),'/change-requests?status=Pending'))
     return self.redirect('/change-requests')
    c.execute('UPDATE assets SET name=?,kind=?,location=?,condition=?,status=?,issued_to=?,issue_date=?,return_date=? WHERE id=? AND tenant_id=?',(*after.values(),a['id'],t))
    c.execute('INSERT INTO asset_movements(tenant_id,asset_id,actor_id,old_status,new_status,issued_to,issue_date,return_date,condition,notes,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)',(t,a['id'],u['id'],a['status'],status,recipient,issue,returned,condition,f.get('notes','')[:1000],now()))
    self.audit_change(c,u,'update','asset',a['id'],before,after);return self.redirect('/assets/'+str(a['id']))
   if path=='/settings/erase-tenant':
     if role!='admin':return self.denied('Organization erasure')
     with registry_conn() as _rc:_trow=_rc.execute('SELECT code FROM tenants WHERE id=?',(t,)).fetchone()
     if not _trow or (f.get('confirm_code') or '').strip().lower()!=_trow['code']:return self.send('Organization code confirmation does not match',400)
     _me=c.execute('SELECT password FROM users WHERE id=? AND tenant_id=?',(u['id'],t)).fetchone()
     if not _me or not check(f.get('password',''),_me['password']):return self.send('Current password is incorrect',403)
     erase_tenant(t);return self.redirect('/login')
   if path=='/settings' and role=='admin':
    name=f.get('display_name','').strip()[:160]
    if not name:return self.send('Name required',400)
    _loc=tenant_locale(c,t);_lang=f.get('language') if f.get('language') in LOCALES else _loc['language'];_tz=f.get('timezone') if f.get('timezone') in TIMEZONES else _loc['timezone'];_cur=f.get('currency') if f.get('currency') in CURRENCIES else _loc['currency'];_df=f.get('date_format') if f.get('date_format') in DATE_FORMATS else _loc['date_format']
    _sess=int(f.get('session_hours') or 8) if str(f.get('session_hours') or '') in ('4','8','12','24') else org_setting_int(c,t,'session_hours',8);_pwmin=int(f.get('password_min_length') or 12) if str(f.get('password_min_length') or '') in ('8','10','12','14') else org_setting_int(c,t,'password_min_length',12);_ret=int(f.get('audit_retention_days') or 365) if str(f.get('audit_retention_days') or '') in ('0','90','365','1095') else org_setting_int(c,t,'audit_retention_days',365)
    c.execute('UPDATE organization_settings SET display_name=?,industry=?,approval_required=?,language=?,timezone=?,currency=?,date_format=?,session_hours=?,password_min_length=?,audit_retention_days=? WHERE tenant_id=?',(name,f.get('industry','General')[:80],1 if f.get('approval_required')=='1' else 0,_lang,_tz,_cur,_df,_sess,_pwmin,_ret,t));prune_audit(c,t);self.audit_change(c,u,'update','settings',t,{}, {'display_name':name,'industry':f.get('industry','General'),'approval_required':f.get('approval_required')});return self.redirect('/settings')
   if path.startswith('/asset-clearance/'):
    if role!='admin':return self.denied('Asset clearance configuration')
    clearance_schema(c)
    def valid_user(v):return c.execute('SELECT id,role FROM users WHERE tenant_id=? AND id=? AND active=1',(t,v)).fetchone()
    action=path.rsplit('/',1)[-1]
    if action in ('assign','unassign'):
     aid=f.get('asset_id');asset=c.execute('SELECT id FROM assets WHERE tenant_id=? AND id=?',(t,aid)).fetchone()
     if not asset:return self.send('Invalid asset',400)
     if action=='assign':
      target=valid_user(f.get('user_id'))
      if not target:return self.send('Invalid user',400)
      c.execute('INSERT INTO asset_user_assignments(tenant_id,asset_id,user_id,assigned_at) VALUES(?,?,?,?) ON CONFLICT(tenant_id,asset_id) DO UPDATE SET user_id=excluded.user_id,assigned_at=excluded.assigned_at',(t,aid,target['id'],now()))
     else:c.execute('DELETE FROM asset_user_assignments WHERE tenant_id=? AND asset_id=?',(t,aid))
     self.audit(c,u,'asset_clearance_'+action,'asset',int(aid))
    elif action in ('report','revoke'):
     manager=valid_user(f.get('manager_id'));subordinate=valid_user(f.get('subordinate_id'))
     if not manager or not subordinate or manager['id']==subordinate['id'] or manager['role'] not in ('supervisor','hod','branch_manager'):return self.send('Invalid clearance relationship',400)
     if action=='report':c.execute('INSERT INTO reporting_clearance(tenant_id,manager_id,subordinate_id,active,created_at) VALUES(?,?,?,?,?) ON CONFLICT(tenant_id,manager_id,subordinate_id) DO UPDATE SET active=1,created_at=excluded.created_at',(t,manager['id'],subordinate['id'],1,now()))
     else:c.execute('UPDATE reporting_clearance SET active=0 WHERE tenant_id=? AND manager_id=? AND subordinate_id=?',(t,manager['id'],subordinate['id']))
     self.audit(c,u,'clearance_'+action,'user',subordinate['id'])
    else:return self.send('Unknown action',404)
    return self.redirect('/asset-clearance')
   if path=='/users' and role=='admin':
    username=f.get('username','').strip()[:50];pw=f.get('password','');newrole=f.get('role')
    if not username or len(pw)<org_setting_int(c,t,'password_min_length',12) or newrole not in USER_ROLES:return self.send('Invalid user fields',400)
    _lm=plan_limit_message(c,t,'users')
    if _lm:return self.send(_lm,403)
    try:id=c.execute('INSERT INTO users(tenant_id,username,role,password) VALUES(?,?,?,?)',(t,username,newrole,hashpw(pw))).lastrowid
    except INTEGRITY_ERRORS:return self.send('Username already exists',409)
    registry_sync_member(t,username,id,newrole,1)
    self.audit_change(c,u,'create','user',id,{}, {'username':username,'role':newrole});return self.redirect('/users')
   if path=='/catalogue/approval-policy':
    if role!='admin':return self.denied('Approval Policy')
    approval_flow_schema(c)
    sid=f.get('service_id')
    if not c.execute('SELECT 1 FROM service_catalogue WHERE tenant_id=? AND id=?',(t,sid)).fetchone():return self.send('Service not found',404)
    raw=[f.get('approver_'+str(i),'') for i in range(1,4)]
    if any(raw[i] and not raw[i-1] for i in range(1,3)):return self.send('Approval levels must be consecutive',400)
    ids=[int(x) for x in raw if str(x).isdigit()]
    if len(ids)!=len([x for x in raw if x]) or len(set(ids))!=len(ids):return self.send('Invalid or repeated approver',400)
    for uid in ids:
     if not c.execute("SELECT 1 FROM users WHERE id=? AND tenant_id=? AND role='admin' AND active=1",(uid,t)).fetchone():return self.send('Approver not eligible',400)
    c.execute('INSERT INTO service_approval_policy(tenant_id,service_id,approvers_json) VALUES(?,?,?) ON CONFLICT(tenant_id,service_id) DO UPDATE SET approvers_json=excluded.approvers_json',(t,sid,json.dumps(ids)))
    self.audit_change(c,u,'configure','approval_policy',int(sid),{}, {'approvers':ids})
    return self.redirect('/catalogue/service/'+str(sid))
   if path=='/catalogue/config':
    if role!='admin':return self.denied('Service Configuration')
    service_engine_schema(c);sid=f.get('service_id');item=c.execute('SELECT id FROM service_catalogue WHERE tenant_id=? AND id=?',(t,sid)).fetchone()
    if not item:return self.send('Service not found',404)
    fields=[]
    for line in [((f.get('builder_label_'+str(i)) or '').strip()+'|'+(f.get('builder_type_'+str(i)) or 'text')+'|'+(f.get('builder_required_'+str(i)) or 'optional')+'|'+(f.get('builder_choices_'+str(i)) or '')) for i in range(1,13) if (f.get('builder_label_'+str(i)) or '').strip()] if any(k.startswith('builder_label_') for k in f) else (f.get('fields') or '').splitlines():
     if not line.strip():continue
     parts=[x.strip() for x in line.split('|')]
     if len(parts)<3 or parts[1] not in ('text','select') or parts[2] not in ('required','optional') or len(parts[0])>80 or not parts[0]:return self.send('Invalid field definition',400)
     choices=[x.strip() for x in (parts[3] if len(parts)>3 else '').split(',') if x.strip()]
     if parts[1]=='select' and (not choices or len(choices)>30):return self.send('Select fields require 1 to 30 choices',400)
     if len(fields)>=12:return self.send('Maximum 12 form fields',400)
     fields.append({'key':'f'+str(len(fields)+1),'label':parts[0],'type':parts[1],'required':parts[2]=='required','choices':choices})
    priority=f.get('priority')
    if priority not in ('Low','Medium','High','Critical'):return self.send('Invalid priority',400)
    c.execute('INSERT INTO service_request_config(tenant_id,service_id,form_json,requires_approval,priority) VALUES(?,?,?,?,?) ON CONFLICT(tenant_id,service_id) DO UPDATE SET form_json=excluded.form_json,requires_approval=excluded.requires_approval,priority=excluded.priority',(t,sid,json.dumps(fields),int(f.get('requires_approval')=='1'),priority))
    self.audit_change(c,u,'configure','service',int(sid),{}, {'fields':fields,'priority':priority,'approval':f.get('requires_approval')=='1'})
    return self.redirect('/catalogue/service/'+str(sid))
   if path in ('/assignment-groups','/assignment-members','/service-route','/fulfilment/complete','/fulfilment/template','/fulfilment/assign','/fulfilment/dependency'):
    fulfilment_schema(c)
    if path in ('/fulfilment/assign','/fulfilment/dependency'):
     if role!='admin':return self.denied('Fulfilment administration')
     task=c.execute('SELECT * FROM fulfilment_tasks WHERE tenant_id=? AND id=? AND state=?',(t,f.get('id'),'Pending')).fetchone()
     if not task:return self.send('Pending task not found',404)
     if path=='/fulfilment/assign':
      agent=c.execute('SELECT 1 FROM assignment_members m JOIN users u ON u.id=m.user_id AND u.tenant_id=m.tenant_id WHERE m.tenant_id=? AND m.group_id=? AND m.user_id=? AND u.active=1',(t,task['group_id'],f.get('assignee_id'))).fetchone()
      if not agent:return self.send('Assignee must be an active group member',400)
      c.execute('INSERT INTO fulfilment_task_assignments(tenant_id,task_id,assignee_id,assigned_at) VALUES(?,?,?,?) ON CONFLICT(tenant_id,task_id) DO UPDATE SET assignee_id=excluded.assignee_id,assigned_at=excluded.assigned_at',(t,task['id'],f.get('assignee_id'),now()))
      c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,f.get('assignee_id'),'Fulfilment task assigned for ticket #'+str(task['ticket_id']),now(),'/fulfilment'))
     else:
      predecessor=c.execute('SELECT * FROM fulfilment_tasks WHERE tenant_id=? AND id=? AND ticket_id=? AND id<?',(t,f.get('depends_on_id'),task['ticket_id'],task['id'])).fetchone()
      if not predecessor:return self.send('Prerequisite must be an earlier task in the same ticket',400)
      c.execute('INSERT INTO fulfilment_task_dependencies(tenant_id,task_id,depends_on_id) VALUES(?,?,?) ON CONFLICT(tenant_id,task_id) DO UPDATE SET depends_on_id=excluded.depends_on_id',(t,task['id'],predecessor['id']))
     self.audit_change(c,u,'configure', 'fulfilment_task',task['id'],{}, {'action':path})
     return self.redirect('/fulfilment')
    if path=='/fulfilment/complete':
     if role not in ('admin','agent'):return self.denied('Fulfilment')
     task=c.execute('SELECT * FROM fulfilment_tasks WHERE tenant_id=? AND id=? AND state=?',(t,f.get('id'),'Pending')).fetchone()
     if not task:return self.send('Task unavailable or already completed',409)
     if role!='admin' and not c.execute('SELECT 1 FROM assignment_members WHERE tenant_id=? AND group_id=? AND user_id=?',(t,task['group_id'],u['id'])).fetchone():return self.denied('Fulfilment')
     if c.execute("SELECT 1 FROM approvals WHERE tenant_id=? AND ticket_id=? AND state!='Approved'",(t,task['ticket_id'])).fetchone():return self.send('Approval must be completed first',409)
     assignee=c.execute('SELECT assignee_id FROM fulfilment_task_assignments WHERE tenant_id=? AND task_id=?',(t,task['id'])).fetchone()
     if assignee and role!='admin' and assignee['assignee_id']!=u['id']:return self.denied('Task assigned to another agent')
     dep=c.execute('SELECT depends_on_id FROM fulfilment_task_dependencies WHERE tenant_id=? AND task_id=?',(t,task['id'])).fetchone()
     if dep and not c.execute("SELECT 1 FROM fulfilment_tasks WHERE tenant_id=? AND id=? AND ticket_id=? AND state='Completed'",(t,dep['depends_on_id'],task['ticket_id'])).fetchone():return self.send('Complete prerequisite task first',409)
     c.execute("UPDATE fulfilment_tasks SET state='Completed',completed_at=?,completed_by=? WHERE tenant_id=? AND id=? AND state='Pending'",(now(),u['id'],t,task['id']))
     self.audit_change(c,u,'complete','fulfilment_task',task['id'],{'state':'Pending'},{'state':'Completed'})
     return self.redirect('/fulfilment')
    if role!='admin':return self.denied('Assignment Groups')
    if path=='/fulfilment/template':
     service=c.execute('SELECT id FROM service_catalogue WHERE tenant_id=? AND id=?',(t,f.get('service_id'))).fetchone()
     if not service:return self.send('Service not found',404)
     titles=[x.strip()[:160] for x in (f.get('tasks') or '').splitlines() if x.strip()]
     if not titles or len(titles)>20 or len(set(titles))!=len(titles):return self.send('Provide 1 to 20 unique checklist tasks',400)
     c.execute('DELETE FROM fulfilment_templates WHERE tenant_id=? AND service_id=?',(t,service['id']))
     for i,title in enumerate(titles,1):c.execute('INSERT INTO fulfilment_templates(tenant_id,service_id,step_no,title) VALUES(?,?,?,?)',(t,service['id'],i,title))
     self.audit_change(c,u,'configure','fulfilment_template',service['id'],{}, {'tasks':titles})
     return self.redirect('/assignment-groups')
    if path=='/assignment-groups':
     name=(f.get('name') or '').strip()[:100]
     if not name:return self.send('Group name required',400)
     c.execute('INSERT INTO assignment_groups(tenant_id,name) VALUES(?,?) ON CONFLICT(tenant_id,name) DO NOTHING',(t,name))
    elif path=='/assignment-members':
     group=c.execute('SELECT id FROM assignment_groups WHERE tenant_id=? AND id=? AND active=1',(t,f.get('group_id'))).fetchone()
     agent=c.execute("SELECT id FROM users WHERE tenant_id=? AND id=? AND active=1 AND role IN ('admin','agent')",(t,f.get('user_id'))).fetchone()
     if not group or not agent:return self.send('Invalid group or agent',400)
     c.execute('INSERT INTO assignment_members(tenant_id,group_id,user_id) VALUES(?,?,?) ON CONFLICT(tenant_id,group_id,user_id) DO NOTHING',(t,group['id'],agent['id']))
    else:
     service=c.execute('SELECT id FROM service_catalogue WHERE tenant_id=? AND id=?',(t,f.get('service_id'))).fetchone()
     group=c.execute('SELECT id FROM assignment_groups WHERE tenant_id=? AND id=? AND active=1',(t,f.get('group_id'))).fetchone()
     if not service or not group:return self.send('Invalid service or group',400)
     c.execute('INSERT INTO service_group_routes(tenant_id,service_id,group_id) VALUES(?,?,?) ON CONFLICT(tenant_id,service_id) DO UPDATE SET group_id=excluded.group_id',(t,service['id'],group['id']))
    self.audit_change(c,u,'configure','assignment_group',0,{}, {'action':path})
    return self.redirect('/assignment-groups')
   if path=='/catalogue/request':
    service_engine_schema(c);sid=f.get('service_id');item=c.execute('SELECT * FROM service_catalogue WHERE tenant_id=? AND id=? AND active=1',(t,sid)).fetchone()
    if not item:return self.send('Service unavailable',404)
    config=c.execute('SELECT * FROM service_request_config WHERE tenant_id=? AND service_id=?',(t,sid)).fetchone();fields=json.loads(config['form_json']) if config else []
    details=(f.get('details') or '').strip()[:3000]
    if not details:return self.send('Request details required',400)
    answers={}
    for field in fields:
     value=(f.get('field_'+field['key']) or '').strip()
     if len(value)>200 or (field['required'] and not value) or (field['type']=='select' and value and value not in field['choices']):return self.send('Invalid or missing field: '+field['label'],400)
     answers[field['label']]=value
    priority=config['priority'] if config else 'Medium';requires=bool(config and config['requires_approval'])
    if requires:
     approval_flow_schema(c)
     policy_check=c.execute('SELECT approvers_json FROM service_approval_policy WHERE tenant_id=? AND service_id=?',(t,sid)).fetchone()
     if policy_check and u['id'] in json.loads(policy_check['approvers_json']):return self.send('Requester cannot be an assigned approver for this service. Contact an administrator.',403)
    service_sla_schema(c)
    sla=c.execute('SELECT target_hours FROM service_sla_targets WHERE tenant_id=? AND service_id=? AND priority=?',(t,sid,priority)).fetchone()
    target_hours=int(sla['target_hours']) if sla else industry_pack(tenant_industry(c,t))['sla_hours'][priority]
    due=(datetime.now(timezone.utc)+timedelta(hours=target_hours)).isoformat(timespec='seconds')
    description=details+'\n'+ '\n'.join(k+': '+v for k,v in answers.items())
    ticket_id=c.execute('INSERT INTO tickets(tenant_id,title,description,category,priority,status,requester_id,created_at,updated_at,due_at) VALUES(?,?,?,?,?,?,?,?,?,?)',(t,item['service_name'],description[:4000],'General',priority,'Pending' if requires else 'New',u['id'],now(),now(),due)).lastrowid
    c.execute('INSERT INTO service_request_links(tenant_id,ticket_id,service_id,answers_json,created_at) VALUES(?,?,?,?,?)',(t,ticket_id,sid,json.dumps(answers),now()))
    service_sla_schema(c)
    due=(datetime.now(timezone.utc)+timedelta(hours=target_hours)).isoformat(timespec='seconds')
    c.execute('INSERT INTO ticket_sla_snapshots(tenant_id,ticket_id,service_id,target_hours,due_at,policy_source,created_at) VALUES(?,?,?,?,?,?,?)',(t,ticket_id,sid,target_hours,due,'service' if sla else 'default',now()))
    if not requires:activate_fulfilment(c,t,ticket_id)
    if requires:
     c.execute('INSERT INTO approvals(tenant_id,ticket_id) VALUES(?,?)',(t,ticket_id))
     approval_flow_schema(c)
     policy=c.execute('SELECT approvers_json FROM service_approval_policy WHERE tenant_id=? AND service_id=?',(t,sid)).fetchone()
     chain=json.loads(policy['approvers_json']) if policy else []
     if chain:
      aid=c.execute('SELECT id FROM approvals WHERE tenant_id=? AND ticket_id=? ORDER BY id DESC LIMIT 1',(t,ticket_id)).fetchone()['id']
      approval_metrics_schema(c)
      for pos,uid in enumerate(chain,1):
       c.execute('INSERT INTO service_approval_steps(tenant_id,approval_id,step_no,approver_id,state) VALUES(?,?,?,?,?)',(t,aid,pos,uid,'Pending' if pos==1 else 'Waiting'))
       if pos==1:c.execute('INSERT INTO approval_stage_times(tenant_id,approval_id,step_no,activated_at) VALUES(?,?,?,?)',(t,aid,pos,now()))
      c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,chain[0],'Approval requested for ticket #'+str(ticket_id),now(),'/approvals'))

     if not chain:
      for reviewer in c.execute("SELECT id FROM users WHERE tenant_id=? AND role='admin' AND active=1 AND id<>?",(t,u['id'])).fetchall():
       c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,reviewer['id'],'Approval requested for ticket #'+str(ticket_id),now(),'/approvals'))
    self.audit_change(c,u,'request','service',int(sid),{}, {'ticket_id':ticket_id,'requires_approval':requires})
    return self.redirect('/tickets/'+str(ticket_id))
   if path=='/catalogue/service/update':
     if role!='admin':return self.denied('Service Catalogue Editing')
     item=c.execute('SELECT * FROM service_catalogue WHERE tenant_id=? AND id=?',(t,f.get('id'))).fetchone()
     name=(f.get('name') or '').strip()[:160];description=(f.get('description') or '').strip()[:2000];active=f.get('active')
     if not item or not name or active not in ('0','1'):return self.send('Invalid service update',400)
     duplicate=c.execute('SELECT 1 FROM service_catalogue WHERE tenant_id=? AND service_name=? AND id<>?',(t,name,item['id'])).fetchone()
     if duplicate:return self.send('Service name already exists',409)
     c.execute('UPDATE service_catalogue SET service_name=?,description=?,active=? WHERE tenant_id=? AND id=?',(name,description,int(active),t,item['id']))
     self.audit_change(c,u,'edit','service',item['id'],{'name':item['service_name'],'description':item['description']},{'name':name,'description':description,'active':active})
     return self.redirect('/catalogue/service/'+str(item['id']))
   if path=='/catalogue' and role=='admin':
    name=f.get('service_name','').strip()[:160]
    if not name:return self.send('Name required',400)
    id=c.execute('INSERT INTO service_catalogue(tenant_id,service_name,description) VALUES(?,?,?)',(t,name,f.get('description','')[:1000])).lastrowid;self.audit_change(c,u,'create','service',id,{}, {'name':name});return self.redirect('/catalogue')
   if path=='/asset-approvals/bulk':
    if not self.can(c,u,'asset.approve'):return self.denied('Asset Approval')
    raw=f.get('selected',[]);raw=[raw] if isinstance(raw,str) else raw
    ids=list(dict.fromkeys(int(v) for v in raw if str(v).isdigit()))
    decision=f.get('decision');reason=(f.get('reason') or '').strip()[:500]
    if not ids or len(ids)>100 or decision not in ('Approved','Rejected') or (decision=='Rejected' and not reason):return self.send('Select 1 to 100 assets and provide a rejection reason if rejecting',400)
    bypass=self.can(c,u,'asset.approval_bypass')
    stage=f.get('stage','preview')
    if stage not in ('preview','commit'):return self.send('Invalid approval stage',400)
    # Signed preview binds selection, decision, reason, tenant and reviewer to this session.
    payload=json.dumps([t,u['id'],ids,decision,reason],separators=(',',':'))
    signature=hmac.new(self.csrf().encode(),payload.encode(),hashlib.sha256).hexdigest()
    if stage=='commit' and not hmac.compare_digest(f.get('preview_signature',''),signature):return self.send('Confirmation expired or changed. Review the selection again.',403)
    if stage=='commit':c.execute('BEGIN IMMEDIATE')
    rows=[]
    for rid in ids:
     r=c.execute("SELECT p.*,a.tag,a.name,x.username requester FROM asset_approvals p JOIN assets a ON a.id=p.asset_id AND a.tenant_id=p.tenant_id JOIN users x ON x.id=p.requested_by AND x.tenant_id=p.tenant_id WHERE p.id=? AND p.tenant_id=? AND p.state='Pending'",(rid,t)).fetchone()
     if not r or (r['requested_by']==u['id'] and not bypass):return self.send('Selection includes an ineligible or already decided request. No changes applied.',409)
     rows.append(r)
    if stage=='preview':
     body='<div class="card"><h2>Review '+str(len(rows))+' asset '+('approvals' if decision=='Approved' else 'rejections')+'</h2><p>No records have been changed. Confirm only after reviewing every row.</p><table><tr><th>Asset tag</th><th>Asset name</th><th>Requested by</th><th>Current state</th><th>Proposed decision</th></tr>'
     for r in rows:body+='<tr><td>'+esc(r['tag'])+'</td><td>'+esc(r['name'])+'</td><td>'+esc(r['requester'])+'</td><td>Pending</td><td>'+esc(decision)+'</td></tr>'
     body+='</table><p><b>Reason:</b> '+esc(reason or 'Not specified')+'</p><form method="post" action="/asset-approvals/bulk">'+self.token()+'<input type="hidden" name="stage" value="commit"><input type="hidden" name="preview_signature" value="'+signature+'"><input type="hidden" name="decision" value="'+esc(decision)+'"><input type="hidden" name="reason" value="'+esc(reason)+'">'
     for rid in ids:body+='<input type="hidden" name="selected" value="'+str(rid)+'">'
     body+='<button type="submit">Confirm '+str(len(rows))+' '+('approvals' if decision=='Approved' else 'rejections')+'</button> <a href="/asset-approvals">Cancel and return to selection</a></form></div>'
     return self.page('Bulk Asset Approval Confirmation',body,u)
    for r in rows:
     c.execute('UPDATE asset_approvals SET state=?,reason=?,decided_by=?,decided_at=? WHERE id=? AND tenant_id=?',(decision,reason,u['id'],now(),r['id'],t))
     c.execute('UPDATE assets SET status=? WHERE id=? AND tenant_id=?',('Active' if decision=='Approved' else 'Rejected',r['asset_id'],t))
     c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,r['requested_by'],'Asset approval '+decision.lower()+': '+reason,now(),'/assets/'+str(r['asset_id'])))
     self.audit_change(c,u,'bulk_asset_'+decision.lower(),'asset',r['asset_id'],{'state':'Pending'},{'state':decision,'reason':reason,'self_approval':r['requested_by']==u['id']})
    return self.page('Bulk Approval Completed','<div class="card"><h2>Completed</h2><p>'+str(len(rows))+' asset requests '+esc(decision.lower())+'.</p><a href="/asset-approvals">Return to approval register</a></div>',u)
   if path=='/asset-approvals/decide':
    r=c.execute("SELECT * FROM asset_approvals WHERE id=? AND tenant_id=? AND state='Pending'",(f.get('id'),t)).fetchone();decision=f.get('decision');reason=f.get('reason','').strip()[:500]
    if not self.can(c,u,'asset.approve') or not r or (r['requested_by']==u['id'] and not self.can(c,u,'asset.approval_bypass')) or decision not in ('Approved','Rejected'):return self.denied('asset approval')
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
    priority=f.get('priority','Medium');priority=priority if priority in ['Low','Medium','High','Critical'] else 'Medium';cat=f.get('category','General');cat=cat if cat in pack_categories(tenant_industry(c,t)) else 'General'
    asset=f.get('asset_id') or None
    if asset and not c.execute("SELECT 1 FROM assets WHERE id=? AND tenant_id=? AND status='Active'",(asset,t)).fetchone():return self.send('Asset not approved or invalid',400)
    target_hours=industry_pack(tenant_industry(c,t))['sla_hours'][priority];due=(datetime.now(timezone.utc)+timedelta(hours=target_hours)).isoformat(timespec='seconds')
    id=c.execute('INSERT INTO tickets(tenant_id,title,description,category,priority,requester_id,asset_id,created_at,updated_at,due_at) VALUES(?,?,?,?,?,?,?,?,?,?)',(t,title,f.get('description','')[:4000],cat,priority,u['id'],asset,now(),now(),due)).lastrowid
    service_sla_schema(c)
    c.execute('INSERT INTO ticket_sla_snapshots(tenant_id,ticket_id,service_id,target_hours,due_at,policy_source,created_at) VALUES(?,?,?,?,?,?,?)',(t,id,None,target_hours,due,'default',now()))
    self.audit_change(c,u,'create','ticket',id,{}, {'title':title,'priority':priority,'category':cat});emit_event(c,t,'ticket.created',{'event':'ticket.created','ticket_id':id,'title':title,'priority':priority,'status':'New','requester_id':u['id']});return self.redirect('/tickets/'+str(id))
   if path=='/ticket-sla/pauses/start':
    if role!='admin':return self.denied('SLA Pause')
    sla_exception_schema(c);sla_pause_schema(c)
    r=c.execute("SELECT e.*,k.status FROM sla_exception_requests e JOIN tickets k ON k.id=e.ticket_id AND k.tenant_id=e.tenant_id WHERE e.id=? AND e.tenant_id=? AND e.state='Approved'",(f.get('exception_id'),t)).fetchone()
    if not r:return self.send('Approved exception not found',404)
    if r['status'] in ('Resolved','Closed'):return self.send('Cannot pause resolved or closed ticket',400)
    if c.execute('SELECT 1 FROM sla_pause_intervals WHERE tenant_id=? AND ticket_id=? AND ended_at IS NULL',(t,r['ticket_id'])).fetchone():return self.send('Ticket already paused',409)
    reason=f.get('reason','').strip()[:1000]
    if not reason:return self.send('Reason required',400)
    c.execute('INSERT INTO sla_pause_intervals(tenant_id,ticket_id,exception_id,started_at,started_by,reason) VALUES(?,?,?,?,?,?)',(t,r['ticket_id'],r['id'],now(),u['id'],reason))
    self.audit_change(c,u,'sla_pause_started','ticket',r['ticket_id'],{}, {'exception_id':r['id'],'reason':reason})
    return self.redirect('/ticket-sla/pauses')
   if path=='/ticket-sla/pauses/resume':
    if role!='admin':return self.denied('SLA Resume')
    sla_pause_schema(c)
    r=c.execute('SELECT * FROM sla_pause_intervals WHERE id=? AND tenant_id=? AND ended_at IS NULL',(f.get('id'),t)).fetchone()
    if not r:return self.send('Active pause not found',404)
    updated=c.execute('UPDATE sla_pause_intervals SET ended_at=?,ended_by=? WHERE id=? AND tenant_id=? AND ended_at IS NULL',(now(),u['id'],r['id'],t))
    if updated.rowcount!=1:return self.send('Pause already ended',409)
    self.audit_change(c,u,'sla_pause_resumed','ticket',r['ticket_id'],{}, {'pause_id':r['id'],'deadline_rule':'effective deadline includes recorded pause intervals'})
    return self.redirect('/ticket-sla/pauses')
   if path=='/ticket-sla/exceptions/request':
    if not self.can(c,u,'ticket.manage'):return self.denied('SLA Exceptions')
    sla_exception_schema(c)
    try:ticket_id=int(f.get('ticket_id','0'))
    except (ValueError,TypeError):return self.send('Invalid ticket ID',400)
    reason=f.get('reason','').strip()[:1000]
    if not reason:return self.send('Reason required',400)
    if not c.execute('SELECT 1 FROM tickets WHERE id=? AND tenant_id=?',(ticket_id,t)).fetchone():return self.denied('SLA Exceptions')
    c.execute('INSERT INTO sla_exception_requests(tenant_id,ticket_id,requested_by,reason,requested_at) VALUES(?,?,?,?,?)',(t,ticket_id,u['id'],reason,now()))
    self.audit_change(c,u,'sla_exception_requested','ticket',ticket_id,{}, {'reason':reason})
    return self.redirect('/ticket-sla/exceptions')
   if path=='/ticket-sla/exceptions/decide':
    if role!='admin':return self.denied('SLA Exceptions')
    sla_exception_schema(c)
    r=c.execute("SELECT * FROM sla_exception_requests WHERE id=? AND tenant_id=? AND state='Pending'",(f.get('id'),t)).fetchone()
    if not r:return self.send('Pending request not found',404)
    if r['requested_by']==u['id']:return self.denied('Self approval')
    decision=f.get('decision','');reason=f.get('reason','').strip()[:1000]
    if decision not in ('Approved','Rejected') or not reason:return self.send('Valid decision and reason required',400)
    changed=c.execute("UPDATE sla_exception_requests SET state=?,decided_by=?,decided_at=?,decision_reason=? WHERE id=? AND tenant_id=? AND state='Pending'",(decision,u['id'],now(),reason,r['id'],t))
    if changed.rowcount!=1:return self.send('Request already processed',409)
    self.audit_change(c,u,'sla_exception_'+decision.lower(),'ticket',r['ticket_id'],{'state':'Pending'},{'state':decision,'reason':reason})
    return self.redirect('/ticket-sla/exceptions')
   if path=='/ticket-sla/service-targets':
    if role!='admin':return self.denied('Service SLA Targets')
    service_sla_schema(c)
    try:sid=int(f.get('service_id','0'));hours=int(f.get('hours','0'))
    except (TypeError,ValueError):return self.send('Invalid service or hours',400)
    priority=f.get('priority','')
    if priority not in ('Low','Medium','High','Critical') or not 1<=hours<=8760:return self.send('Invalid target',400)
    if not c.execute('SELECT 1 FROM service_catalogue WHERE tenant_id=? AND id=?',(t,sid)).fetchone():return self.denied('Service SLA Targets')
    c.execute('INSERT INTO service_sla_targets(tenant_id,service_id,priority,target_hours,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(tenant_id,service_id,priority) DO UPDATE SET target_hours=excluded.target_hours,updated_at=excluded.updated_at',(t,sid,priority,hours,now()))
    self.audit_change(c,u,'service_sla_target_update','service',sid,{}, {'priority':priority,'target_hours':hours})
    return self.redirect('/ticket-sla/service-targets')
   if path=='/ticket-sla/policy':
    if role!='admin':return self.denied('SLA policy')
    priority=f.get('priority','')
    try:hours=int(f.get('hours',''))
    except (ValueError,TypeError):return self.send('Invalid warning hours',400)
    if priority not in ('Low','Medium','High','Critical') or not 1<=hours<=168:return self.send('Invalid SLA policy',400)
    ticket_sla_schema(c)
    c.execute('INSERT INTO ticket_sla_policies(tenant_id,priority,warning_hours) VALUES(?,?,?) ON CONFLICT(tenant_id,priority) DO UPDATE SET warning_hours=excluded.warning_hours',(t,priority,hours))
    self.audit_change(c,u,'sla_policy_update','sla_policy',0,{}, {'priority':priority,'warning_hours':hours})
    return self.redirect('/ticket-sla')
   if path=='/ticket-sla/scan':
    if role!='admin':return self.denied('SLA notification scan')
    count=ticket_sla_scan(c,t)
    return self.page('SLA scan completed','<div class="card"><p>New notifications: '+str(count)+'</p><a href="/ticket-sla">Return to SLA dashboard</a></div>',u)
   if path=='/tickets/bulk':
    if not self.can(c,u,'ticket.manage'):return self.denied('Bulk Ticket Management')
    ids=f.get('selected',[])
    if not isinstance(ids,list):ids=[ids]
    if not ids or len(ids)>50 or any(not str(x).isdigit() for x in ids):return self.send('Select 1 to 50 valid tickets',400)
    ids=list(dict.fromkeys(int(x) for x in ids))
    if len(ids)>50:return self.send('Maximum 50 tickets',400)
    action=f.get('action','');priority=f.get('priority','');assignee=f.get('assignee_id','');new_status=f.get('new_status','')
    if action not in ('priority','assign','status'):return self.send('Invalid action',400)
    if action=='status' and new_status not in ('In Progress','Pending'):return self.send('Invalid status',400)
    if action=='priority' and priority not in ('Low','Medium','High','Critical'):return self.send('Invalid priority',400)
    if action=='assign':
     if role!='admin':return self.denied('Bulk assignment')
     if not assignee.isdigit() or not c.execute("SELECT 1 FROM users WHERE tenant_id=? AND id=? AND active=1 AND role IN ('admin','agent')",(t,int(assignee))).fetchone():return self.send('Invalid agent',400)
    # Two-stage, session-bound confirmation. Recheck all permissions and states on commit.
    stage=f.get('stage','preview')
    if stage not in ('preview','commit'):return self.send('Invalid stage',400)
    payload=json.dumps([t,u['id'],ids,action,priority,assignee,new_status],separators=(',',':'))
    signature=hmac.new(self.csrf().encode(),payload.encode(),hashlib.sha256).hexdigest()
    if stage=='commit' and not hmac.compare_digest(signature,f.get('preview_signature','')):return self.send('Confirmation invalid or changed',403)
    if stage=='preview':
     details=[]
     for tid in ids:
      r=c.execute('SELECT id,title,status,priority,assignee_id FROM tickets WHERE tenant_id=? AND id=?',(t,tid)).fetchone()
      reason=''
      if not r:reason='Ticket unavailable in your organisation'
      elif r['status'] in ('Resolved','Closed'):reason='Ticket is resolved or closed'
      elif role!='admin' and r['assignee_id']!=u['id']:reason='Not assigned to you'
      elif action=='status':
       if r['status']=='New' and new_status=='Pending':reason='New tickets cannot move directly to Pending'
       elif r['status']==new_status:reason='Already in target status'
       elif new_status=='In Progress' and c.execute("SELECT 1 FROM approvals WHERE tenant_id=? AND ticket_id=? AND state='Pending' LIMIT 1",(t,tid)).fetchone():reason='Approval pending'
      details.append((tid,r,reason))
     body='<div class="card"><h2>Review bulk changes</h2><p>No records have been changed. Confirm only after reviewing each ticket.</p><table><tr><th>Ticket</th><th>Current status</th><th>Proposed action</th><th>Eligibility</th></tr>'
     target=priority if action=='priority' else assignee if action=='assign' else new_status
     for tid,r,reason in details:
      body+='<tr><td>#'+str(tid)+' '+esc(r['title'] if r else '')+'</td><td>'+esc(r['status'] if r else 'Unavailable')+'</td><td>'+esc(action+' → '+str(target))+'</td><td>'+esc(reason or 'Eligible')+'</td></tr>'
     body+='</table><form method="post" action="/tickets/bulk">'+self.token()+'<input type="hidden" name="stage" value="commit"><input type="hidden" name="preview_signature" value="'+esc(signature)+'">'
     for tid in ids:body+='<input type="hidden" name="selected" value="'+str(tid)+'">'
     for name,value in (('action',action),('priority',priority),('assignee_id',assignee),('new_status',new_status)):
      body+='<input type="hidden" name="'+name+'" value="'+esc(value)+'">'
     body+='<button type="submit">Confirm bulk operation</button> <a href="/tickets/bulk">Cancel</a></form></div>'
     return self.page('Confirm Bulk Ticket Changes',body,u)
    succeeded=[];skipped=[];rejected=[]
    for tid in ids:
     r=c.execute('SELECT * FROM tickets WHERE tenant_id=? AND id=?',(t,tid)).fetchone()
     if not r or r['status'] in ('Resolved','Closed') or (role!='admin' and r['assignee_id']!=u['id']):skipped.append(tid);continue
     if action=='status':
      # Only active-ticket transitions are supported; do not bypass service approvals.
      if r['status'] not in ('New','In Progress','Pending') or (r['status']=='New' and new_status=='Pending'):
       rejected.append(tid);continue
      pending=c.execute("SELECT 1 FROM approvals WHERE tenant_id=? AND ticket_id=? AND state='Pending' LIMIT 1",(t,tid)).fetchone()
      if pending and new_status=='In Progress':rejected.append(tid);continue
      if r['status']==new_status:skipped.append(tid);continue
      changed=c.execute("UPDATE tickets SET status=?,updated_at=? WHERE tenant_id=? AND id=? AND status=?",(new_status,now(),t,tid,r['status']))
      if changed.rowcount!=1:rejected.append(tid);continue
      before={'status':r['status']};after={'status':new_status}
      c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,r['requester_id'],'Ticket #'+str(tid)+' status changed to '+new_status,now(),'/tickets/'+str(tid)))
     elif action=='priority':
      c.execute('UPDATE tickets SET priority=?,updated_at=? WHERE tenant_id=? AND id=?',(priority,now(),t,tid))
      before={'priority':r['priority']};after={'priority':priority}
     else:
      c.execute('UPDATE tickets SET assignee_id=?,updated_at=? WHERE tenant_id=? AND id=?',(int(assignee),now(),t,tid))
      before={'assignee_id':r['assignee_id']};after={'assignee_id':int(assignee)}
      if int(assignee)!=r['assignee_id']:
       c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,int(assignee),'Ticket #'+str(tid)+' assigned to you',now(),'/tickets/'+str(tid)))
     self.audit_change(c,u,'bulk_'+action,'ticket',tid,before,after);succeeded.append(tid)
    bulk_history_schema(c)
    c.execute('INSERT INTO ticket_bulk_batches(tenant_id,actor_id,action,parameters_json,selected_json,succeeded_json,skipped_json,rejected_json,created_at) VALUES(?,?,?,?,?,?,?,?,?)',(t,u['id'],action,json.dumps({'priority':priority,'assignee_id':assignee,'status':new_status}),json.dumps(ids),json.dumps(succeeded),json.dumps(skipped),json.dumps(rejected),now()))
    summary='Updated: '+', '.join(map(str,succeeded))+'; skipped: '+', '.join(map(str,skipped))+'; rejected: '+', '.join(map(str,rejected))
    return self.page('Bulk Ticket Results','<div class="card"><p>'+esc(summary)+'</p><a href="/tickets/bulk">Return to bulk management</a></div>',u)
   if path=='/tickets/reopen':
    r=c.execute('SELECT * FROM tickets WHERE id=? AND tenant_id=?',(f.get('id'),t)).fetchone()
    if not r:return self.send('Ticket not found',404)
    if role!='admin':return self.denied('reopen ticket')
    if r['status']!='Resolved':return self.send('Only resolved tickets can be reopened',400)
    reason=f.get('reason','').strip()[:1000]
    if not reason:return self.send('Reopening reason required',400)
    ticket_lifecycle_schema(c)
    changed=c.execute("UPDATE tickets SET status='In Progress',updated_at=? WHERE id=? AND tenant_id=? AND status='Resolved'",(now(),r['id'],t))
    if changed.rowcount!=1:return self.send('Ticket state changed; please refresh',409)
    ticket_resolution_history_schema(c)
    previous=c.execute('SELECT resolved_at FROM ticket_resolutions WHERE tenant_id=? AND ticket_id=?',(t,r['id'])).fetchone()
    c.execute('INSERT INTO ticket_resolution_history(tenant_id,ticket_id,event_type,event_at,actor_id,reason,previous_resolved_at) VALUES(?,?,?,?,?,?,?)',(t,r['id'],'reopened',now(),u['id'],reason,previous['resolved_at'] if previous else None))
    c.execute('DELETE FROM ticket_resolutions WHERE tenant_id=? AND ticket_id=?',(t,r['id']))
    c.execute('INSERT INTO comments(ticket_id,author_id,body,internal,created_at) VALUES(?,?,?,?,?)',(r['id'],u['id'],'Ticket reopened: '+reason,0,now()))
    self.audit_change(c,u,'reopen','ticket',r['id'],{'status':'Resolved'},{'status':'In Progress','reason':reason})
    recipient=r['assignee_id'] if r['requester_id']==u['id'] else r['requester_id']
    if recipient and recipient!=u['id']:
     c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,recipient,'Ticket #'+str(r['id'])+' reopened: '+reason[:120],now(),'/tickets/'+str(r['id'])))
    return self.redirect('/tickets/'+str(r['id']))
   if path=='/tickets/rate':
    ticket_lifecycle_schema(c)
    r=c.execute('SELECT * FROM tickets WHERE id=? AND tenant_id=? AND requester_id=?',(f.get('ticket_id'),t,u['id'])).fetchone()
    if not r or r['status'] not in ('Resolved','Closed') or not r['assignee_id']:return self.send('Ticket unavailable for rating',403)
    try:stars=int(f.get('stars','0'))
    except ValueError:return self.send('Invalid rating',400)
    if stars not in range(1,6):return self.send('Rating must be 1-5',400)
    result=c.execute('INSERT INTO ticket_ratings(tenant_id,ticket_id,requester_id,agent_id,stars,comment,created_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(tenant_id,ticket_id) DO NOTHING',(t,r['id'],u['id'],r['assignee_id'],stars,(f.get('comment') or '')[:1000],now()))
    if not result.rowcount:return self.send('Ticket already rated',409)
    self.audit(c,u,'rate','ticket',r['id'])
    return self.redirect('/tickets/'+str(r['id']))
   if path=='/tickets/update' and role!='requester':
    r=c.execute('SELECT * FROM tickets WHERE id=? AND tenant_id=?',(f.get('id'),t)).fetchone()
    if not r:return self.send('Not found',404)
    status=f.get('status');assignee=f.get('assignee_id') or None
    if status not in ['New','In Progress','Pending','Resolved','Closed']:return self.send('Invalid status',400)
    if assignee and not c.execute("SELECT 1 FROM users WHERE id=? AND tenant_id=? AND role IN ('admin','agent')",(assignee,t)).fetchone():return self.send('Invalid assignee',400)
    if assignee and str(assignee)!=str(r['assignee_id'] or ''):
     c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,assignee,'Ticket #'+str(r['id'])+' assigned to you: '+r['title'],now(),'/tickets/'+str(r['id'])))
    ticket_lifecycle_schema(c)
    if status=='Resolved' and r['status']!='Resolved':
     ticket_resolution_history_schema(c)
     c.execute('INSERT INTO ticket_resolution_history(tenant_id,ticket_id,event_type,event_at,actor_id,reason,previous_resolved_at) VALUES(?,?,?,?,?,?,?)',(t,r['id'],'resolved',now(),u['id'],None,None))
     c.execute('INSERT INTO ticket_resolutions(tenant_id,ticket_id,resolved_at,resolved_by,closed_at) VALUES(?,?,?,?,NULL) ON CONFLICT(tenant_id,ticket_id) DO UPDATE SET resolved_at=excluded.resolved_at,resolved_by=excluded.resolved_by,closed_at=NULL',(t,r['id'],now(),u['id']))
     c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,r['requester_id'],'Ticket #'+str(r['id'])+' resolved. You can rate the agent before or after automatic closure.',now(),'/tickets/'+str(r['id'])))
    elif status not in ('Resolved','Closed') and r['status'] in ('Resolved','Closed'):
     c.execute('DELETE FROM ticket_resolutions WHERE tenant_id=? AND ticket_id=?',(t,r['id']))
    elif status=='Closed':
     c.execute('UPDATE ticket_resolutions SET closed_at=? WHERE tenant_id=? AND ticket_id=?',(now(),t,r['id']))
    c.execute('UPDATE tickets SET status=?,assignee_id=?,updated_at=? WHERE id=? AND tenant_id=?',(status,assignee,now(),r['id'],t));queue_email(c,t,assignee or r['assignee_id'],'Genz ITSM: Ticket #'+str(r['id'])+' is '+status,'Ticket #'+str(r['id'])+' status changed to '+status+'. Sign in to Genz ITSM to view it.');emit_event(c,t,'ticket.updated',{'event':'ticket.updated','ticket_id':r['id'],'status':status,'assignee_id':assignee});self.audit_change(c,u,'update','ticket',r['id'],{'status':r['status'],'assignee_id':r['assignee_id']},{'status':status,'assignee_id':assignee});return self.redirect('/tickets/'+str(r['id']))
   if path=='/comments':
    r=c.execute('SELECT * FROM tickets WHERE id=? AND tenant_id=?',(f.get('ticket_id'),t)).fetchone()
    if not r or (role=='requester' and r['requester_id']!=u['id']):return self.send('Not found',404)
    body=f.get('body','').strip()[:4000]
    if not body:return self.send('Comment required',400)
    c.execute('INSERT INTO comments(ticket_id,author_id,body,internal,created_at) VALUES(?,?,?,?,?)',(r['id'],u['id'],body,int(role!='requester' and f.get('internal')=='1'),now()));self.audit_change(c,u,'comment','ticket',r['id'],{}, {'comment_added':True});queue_email(c,t,(r['requester_id'] if role!='requester' and f.get('internal')!='1' else (r['assignee_id'] if role=='requester' else None)),'Genz ITSM: New comment on ticket #'+str(r['id']),'There is a new comment on your ticket. Sign in to Genz ITSM to view it.');emit_event(c,t,'comment.added',{'event':'comment.added','ticket_id':r['id'],'actor_id':u['id']});return self.redirect('/tickets/'+str(r['id']))
   if path=='/assets' and role!='requester':
    tag=f.get('tag','').strip()[:40];name=f.get('name','').strip()[:160]
    if not tag or not name:return self.send('Tag and name required',400)
    _lm=plan_limit_message(c,t,'assets')
    if _lm:return self.send(_lm,403)
    try:
     setting=c.execute('SELECT approval_required FROM organization_settings WHERE tenant_id=?',(t,)).fetchone()
     pending=bool(setting and setting['approval_required']) and not (f.get('skip_approval')=='1' and self.can(c,u,'asset.approval_bypass'))
     kind=f.get('kind','');location=f.get('location','');condition=f.get('condition','Good')
     if not c.execute('SELECT 1 FROM asset_types WHERE tenant_id=? AND name=?',(t,kind)).fetchone() or not c.execute('SELECT 1 FROM asset_locations WHERE tenant_id=? AND name=?',(t,location)).fetchone():return self.send('Invalid type or location',400)
     serial=(f.get('serial_number') or '').strip()[:100]
     if serial and c.execute("SELECT 1 FROM assets WHERE tenant_id=? AND lower(trim(serial_number))=lower(?)",(t,serial)).fetchone():return self.send('Serial number already registered in this organization: '+esc(serial),409)
     id=c.execute('INSERT INTO assets(tenant_id,tag,name,kind,location,status,created_by,condition,serial_number) VALUES(?,?,?,?,?,?,?,?,?)',(t,tag,name,kind,location,'Pending Approval' if pending else 'Active',u['id'],condition,serial)).lastrowid
     if pending:
      c.execute('INSERT INTO asset_approvals(tenant_id,asset_id,requested_by,created_at) VALUES(?,?,?,?)',(t,id,u['id'],now()))
      for admin in c.execute("SELECT id FROM users WHERE tenant_id=? AND role='admin' AND id<>?",(t,u['id'])).fetchall():c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,admin['id'],'Asset '+tag+' requires approval',now(),'/asset-approvals'))
    except INTEGRITY_ERRORS:return self.send('Asset tag already exists',409)
    self.audit_change(c,u,'create_approved_override' if f.get('skip_approval')=='1' and self.can(c,u,'asset.approval_bypass') else 'create','asset',id,{}, {'tag':tag,'name':name,'kind':kind,'location':location,'condition':condition,'status':'Pending Approval' if pending else 'Active'});emit_event(c,t,'asset.created',{'event':'asset.created','asset_id':id,'tag':tag,'status':'Pending Approval' if pending else 'Active'});return self.redirect('/assets')
   if path=='/approvals/request' and role!='requester':
    r=c.execute('SELECT id FROM tickets WHERE id=? AND tenant_id=?',(f.get('ticket_id'),t)).fetchone()
    if not r:return self.send('Not found',404)
    id=c.execute('INSERT INTO approvals(tenant_id,ticket_id) VALUES(?,?)',(t,r['id'])).lastrowid;self.audit_change(c,u,'request','approval',id,{}, {'ticket_id':r['id']});return self.redirect('/approvals')
   if path=='/approval-delegations/revoke' and role=='admin':
    approval_escalation_schema(c)
    result=c.execute('UPDATE approval_delegations SET active=0 WHERE tenant_id=? AND approver_id=? AND delegate_id=? AND starts_at=? AND active=1',(t,f.get('approver_id'),f.get('delegate_id'),f.get('starts_at')))
    if result.rowcount:self.audit(c,u,'revoke delegation','user',int(f.get('approver_id')))
    return self.redirect('/approval-delegations')
   if path=='/approval-escalation-settings' and role=='admin':
    approval_escalation_schema(c)
    raw=f.get('recipient',[]);values=raw if isinstance(raw,list) else [raw] if raw else []
    try:ids={int(x) for x in values}
    except ValueError:return self.send('Invalid recipient',400)
    for uid in ids:
     if not c.execute("SELECT 1 FROM users WHERE tenant_id=? AND id=? AND role='admin' AND active=1",(t,uid)).fetchone():return self.send('Recipient must be an active tenant administrator',400)
    c.execute('DELETE FROM approval_escalation_recipients WHERE tenant_id=?',(t,))
    for uid in ids:c.execute('INSERT INTO approval_escalation_recipients(tenant_id,user_id) VALUES(?,?)',(t,uid))
    self.audit(c,u,'configure escalation recipients','approval',t)
    return self.redirect('/approval-escalation-settings')
   if path=='/approval-delegations/add' and role=='admin':
    approval_escalation_schema(c)
    try:original=int(f.get('approver_id','0'));delegate=int(f.get('delegate_id','0'));start=datetime.fromisoformat(f.get('starts','')).replace(tzinfo=timezone.utc);end=datetime.fromisoformat(f.get('expires','')).replace(tzinfo=timezone.utc)+timedelta(days=1)
    except (ValueError,TypeError):return self.send('Invalid delegation details',400)
    if original==delegate or end<=start or (end-start).days>366:return self.send('Invalid delegation period or self-delegation',400)
    for uid in (original,delegate):
     if not c.execute("SELECT 1 FROM users WHERE tenant_id=? AND id=? AND role='admin' AND active=1",(t,uid)).fetchone():return self.send('Approver and delegate must be active tenant administrators',400)
    c.execute('INSERT INTO approval_delegations(tenant_id,approver_id,delegate_id,starts_at,expires_at,created_by) VALUES(?,?,?,?,?,?)',(t,original,delegate,start.isoformat(),end.isoformat(),u['id']))
    self.audit(c,u,'create delegation','user',original)
    return self.redirect('/approval-delegations')
   if path=='/approval-performance/scan' and role=='admin':
    n=approval_reminder_scan(c,t)
    self.audit(c,u,'scan approval deadlines','approval',t)
    return self.page('Deadline scan completed','<div class="card"><p>'+str(n)+' new notifications created. Repeated scans do not duplicate previously sent alerts.</p><a href="/approval-performance">Back to performance</a></div>',u)
   if path=='/approval-performance/target' and role=='admin':
    approval_performance_schema(c)
    try:sid=int(f.get('service_id','0'));level=int(f.get('step_no','0'));hours=int(f.get('target_hours','0'))
    except (ValueError,TypeError):return self.send('Invalid target',400)
    if level not in (1,2,3) or not 1<=hours<=720 or not c.execute('SELECT 1 FROM service_catalogue WHERE id=? AND tenant_id=?',(sid,t)).fetchone():return self.send('Invalid service or target',400)
    c.execute('INSERT INTO service_approval_targets(tenant_id,service_id,step_no,target_hours) VALUES(?,?,?,?) ON CONFLICT(tenant_id,service_id,step_no) DO UPDATE SET target_hours=excluded.target_hours',(t,sid,level,hours))
    self.audit(c,u,'set approval deadline','service',sid)
    return self.redirect('/approval-performance')
   if path=='/approvals/decide' and role=='admin':
    r=c.execute('SELECT * FROM approvals WHERE id=? AND tenant_id=? AND state=?',(f.get('id'),t,'Pending')).fetchone();state=f.get('state')
    if not r or state not in ['Approved','Rejected']:return self.send('Invalid approval',400)
    approval_flow_schema(c)
    step=c.execute("SELECT * FROM service_approval_steps WHERE tenant_id=? AND approval_id=? AND state='Pending' ORDER BY step_no LIMIT 1",(t,r['id'])).fetchone()
    if step:
     ticket=c.execute('SELECT requester_id FROM tickets WHERE id=? AND tenant_id=?',(r['ticket_id'],t)).fetchone()
     delegate=approval_delegate(c,t,step['approver_id'])
     if (step['approver_id']!=u['id'] and (not delegate or delegate['delegate_id']!=u['id'])) or (ticket and ticket['requester_id']==u['id']):return self.denied('Assigned Approval Level')
     if step['approver_id']!=u['id']:self.audit_change(c,u,'delegated_decision','approval',r['id'],{'assigned_approver':step['approver_id']},{'actual_approver':u['id'],'decision':state})
     reason=(f.get('reason') or '').strip()[:500]
     if state=='Rejected' and not reason:return self.send('Rejection reason required',400)
     c.execute('UPDATE service_approval_steps SET state=?,decided_at=?,reason=? WHERE tenant_id=? AND approval_id=? AND step_no=?',(state,now(),reason,t,r['id'],step['step_no']))
     approval_metrics_schema(c)
     requester=c.execute('SELECT requester_id FROM tickets WHERE id=? AND tenant_id=?',(r['ticket_id'],t)).fetchone()
     if requester:
      c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,requester['requester_id'],'Level '+str(step['step_no'])+' '+state.lower()+' for ticket #'+str(r['ticket_id']),now(),'/tickets/'+str(r['ticket_id'])))
     if state=='Approved':
      nxt=c.execute("SELECT * FROM service_approval_steps WHERE tenant_id=? AND approval_id=? AND state='Waiting' ORDER BY step_no LIMIT 1",(t,r['id'])).fetchone()
      if nxt:
       c.execute("UPDATE service_approval_steps SET state='Pending' WHERE tenant_id=? AND approval_id=? AND step_no=?",(t,r['id'],nxt['step_no']))
       c.execute('INSERT INTO approval_stage_times(tenant_id,approval_id,step_no,activated_at) VALUES(?,?,?,?) ON CONFLICT(tenant_id,approval_id,step_no) DO NOTHING',(t,r['id'],nxt['step_no'],now()))
       c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,nxt['approver_id'],'Approval requested for ticket #'+str(r['ticket_id']),now(),'/approvals'))
       self.audit_change(c,u,'approve_level','approval',r['id'],{}, {'level':step['step_no']})
       return self.redirect('/approvals')
     else:c.execute("UPDATE service_approval_steps SET state='Cancelled' WHERE tenant_id=? AND approval_id=? AND state='Waiting'",(t,r['id']))
     c.execute('UPDATE approvals SET state=?,decided_by=?,decided_at=? WHERE tenant_id=? AND id=?',(state,u['id'],now(),t,r['id']))
     if state=='Approved':activate_fulfilment(c,t,r['ticket_id'])
     return self.redirect('/approvals')
    if not step:
     requester=c.execute('SELECT requester_id FROM tickets WHERE id=? AND tenant_id=?',(r['ticket_id'],t)).fetchone()
     if requester:c.execute('INSERT INTO notifications(tenant_id,user_id,message,created_at,target_url) VALUES(?,?,?,?,?)',(t,requester['requester_id'],'Approval '+state.lower()+' for ticket #'+str(r['ticket_id']),now(),'/tickets/'+str(r['ticket_id'])))
     if state=='Approved':activate_fulfilment(c,t,r['ticket_id'])
     c.execute('UPDATE approvals SET state=?,decided_by=?,decided_at=? WHERE id=?',(state,u['id'],now(),r['id']));self.audit_change(c,u,state,'approval',r['id'],{'state':'Pending'},{'state':state});return self.redirect('/approvals')
  self.send('Forbidden',403)
if __name__=='__main__':
 init_registry();init();_migrate_tenants();_mfa_startup_warning();
 if os.environ.get('GENZ_APPROVAL_SCHEDULER','1')=='1':threading.Thread(target=approval_scheduler_worker,daemon=True,name='genz-approval-scheduler').start()
 print('Genz ITSM v0.8 at http://127.0.0.1:8080');ThreadingHTTPServer((os.environ.get('GENZ_BIND_HOST','127.0.0.1'),int(os.environ.get('GENZ_PORT','8080'))),H).serve_forever()
