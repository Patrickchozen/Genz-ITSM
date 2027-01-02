"""Genz ITSM local platform operator console: invitation, expiry, industry provisioning."""
import os, time, secrets, hashlib, hmac, html, urllib.parse, sqlite3, smtplib, ssl
from email.message import EmailMessage
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from datetime import date, timedelta
import app
PASSWORD=os.environ.get('GENZ_PLATFORM_ADMIN_PASSWORD','')
if len(PASSWORD)<12:raise SystemExit('Set GENZ_PLATFORM_ADMIN_PASSWORD (12+ characters) before starting.')
LOGIN_FAILS={}
def secure_cookie():return '; Secure' if os.environ.get('GENZ_SECURE_COOKIES')=='1' or os.environ.get('GENZ_PUBLIC_BASE_URL','').startswith('https://') else ''
def login_throttled(key):
 hits=[t for t in LOGIN_FAILS.get(key,[]) if t>time.time()-300];LOGIN_FAILS[key]=hits;return len(hits)>=5
def login_failed(key):LOGIN_FAILS.setdefault(key,[]).append(time.time())
def _plat_get(key):
 try:
  with app.registry_conn() as c:
   c.execute('CREATE TABLE IF NOT EXISTS platform_security(key TEXT PRIMARY KEY,value TEXT)');r=c.execute('SELECT value FROM platform_security WHERE key=?',(key,)).fetchone();return r['value'] if r else None
 except app.DB_ERRORS:return None
def _plat_set(key,value):
 with app.registry_conn() as c:
  c.execute('CREATE TABLE IF NOT EXISTS platform_security(key TEXT PRIMARY KEY,value TEXT)');c.execute('INSERT INTO platform_security(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',(key,value))
def _plat_consume_recovery(code):
 import json as _j
 raw=_plat_get('recovery_codes')
 if not raw:return False
 try:codes=_j.loads(raw)
 except Exception:return False
 h=app.recovery_hash(code)
 if h not in codes:return False
 codes.remove(h);_plat_set('recovery_codes',_j.dumps(codes));return True
def _plat_totp_ok(code):
 if _plat_consume_recovery(code):return True
 try:return bool(_plat_get('totp_enc')) and app.verify_totp(app.decrypt_secret(_plat_get('totp_enc')),code)
 except Exception:return False
TEMPLATES={
 'General':['IT Support','Account Access','Hardware Support'],
 'Manufacturing':['ERP Support','Production IT','Equipment Maintenance','Network Support'],
 'Retail':['POS Support','Inventory System','Store Network','Hardware Support'],
 'Healthcare':['Clinical Systems','Medical Device IT','User Access','Network Support'],
 'Education':['Classroom IT','Student Accounts','Learning Platform','Network Support'],
 'NGO':['Field Connectivity','Device Support','Account Access','Reporting Systems']}
def esc(x):return html.escape(str(x or ''),quote=True)
def invite_email(to,link):
 host=os.environ.get('GENZ_SMTP_HOST','');sender=os.environ.get('GENZ_SMTP_FROM','')
 if not host or not sender:return False
 msg=EmailMessage();msg['From']=sender;msg['To']=to;msg['Subject']='Activate your Genz ITSM organization account';msg.set_content('Your Genz ITSM administrator invitation expires in 24 hours. Open this link to set your password:\n'+link+'\nIf unexpected, contact your organization.')
 port=int(os.environ.get('GENZ_SMTP_PORT','587'));user=os.environ.get('GENZ_SMTP_USER','');password=os.environ.get('GENZ_SMTP_PASSWORD','')
 with smtplib.SMTP(host,port,timeout=12) as server:
  server.starttls(context=ssl.create_default_context())
  if user:server.login(user,password)
  server.send_message(msg)
 return True
class H(BaseHTTPRequestHandler):
 def log_message(self,*a):pass
 def send(self,body,status=200,headers=()):
  self.send_response(status);self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('Cache-Control','no-store');self.send_header('X-Frame-Options','DENY');self.send_header('Content-Security-Policy',"default-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
  for k,v in headers:self.send_header(k,v)
  self.end_headers();self.wfile.write(body.encode())
 def redirect(self,path,headers=()):return self.send('',303,[('Location',path),*headers])
 def session(self):
  from http.cookies import SimpleCookie
  try:cookie=SimpleCookie();cookie.load(self.headers.get('Cookie',''));sid=cookie.get('platformsid');row=app.get_session(sid.value) if sid else None;return (row['csrf'],row['expires_at']) if row and row['tenant_id']==0 and row['expires_at']>time.time() else None
  except:return None
 def csrf(self):return '<input type="hidden" name="csrf" value="'+esc(self.session()[0])+'">'
 def page(self,title,body):
  css='''<style>*{box-sizing:border-box}body{margin:0;background:#2c5e96;color:#11233c;font:15px system-ui}header{background:linear-gradient(110deg,#101f39,#2a5d90);color:white;padding:20px 5%;display:flex;justify-content:space-between}header a{color:white}main{max-width:1200px;margin:auto;padding:28px 20px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:15px}.card{background:white;padding:22px;border-radius:16px;box-shadow:0 4px 22px #1235a018;margin:16px 0}.metric{font-size:29px;font-weight:800;color:#285889}label{display:block;font-weight:600;margin-top:12px}input,select{width:100%;padding:11px;border:1px solid #aabdd4;border-radius:9px}button{border:0;background:#2c5d96;color:white;padding:10px 15px;border-radius:9px;cursor:pointer;font-weight:600}table{border-collapse:collapse;width:100%;min-width:760px}th,td{padding:12px;text-align:left;border-bottom:1px solid #e2eaf3}th{background:#2c5896}.scroll{overflow:auto}.actions{display:flex;gap:6px;align-items:center}.actions select{width:auto}.actions form{display:flex;gap:5px}.hint{color:#567}.metric-link{display:block;text-decoration:none;color:inherit;transition:transform .15s,box-shadow .15s}.metric-link:hover{transform:translateY(-4px);box-shadow:0 14px 28px #075bc033}.metric-link:focus-visible{outline:3px solid #2c7c96;outline-offset:3px}
header{background:#ffffff;color:#0f172a;border-bottom:1px solid #e2e8f0}
header a{color:#334155}
body{background:#f8fafc;color:#1e293b}
.card{background:#ffffff;border:1px solid #e2e8f0}
th{background:#f1f5f9}
button{background:#2563eb}
[data-theme="green"] header{border-bottom:2px solid #059669}
[data-theme="green"] body{background:#f6faf8}
[data-theme="green"] button{background:#059669}
[data-theme="green"] th{background:#ecf7f1}
[data-theme="dark"] body{background:#0f172a;color:#e2e8f0}
[data-theme="dark"] header{background:#0f172a;color:#e2e8f0;border-bottom:1px solid #1e293b}
[data-theme="dark"] header a{color:#cbd5e1}
[data-theme="dark"] .card{background:#1e293b;border-color:#334155}
[data-theme="dark"] th{background:#0f172a;color:#cbd5e1}
[data-theme="dark"] td,[data-theme="dark"] th{border-color:#334155}
[data-theme="dark"] input,[data-theme="dark"] select{background:#0f172a;color:#e2e8f0;border-color:#475569}
[data-theme="dark"] button{background:#2563eb}
</style>
'''
  from http.cookies import SimpleCookie as _SC2
  _ck2=_SC2()
  try:_ck2.load(self.headers.get('Cookie',''))
  except Exception:pass
  _theme=_ck2.get('genz-theme').value if _ck2.get('genz-theme') else 'default'
  if _theme not in ('default','green','dark'):_theme='default'
  return self.send('<!doctype html><html data-theme="'+_theme+'"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+esc(title)+'</title>'+css+'</head><body><header><strong>GENZ | Platform Super Admin</strong><a href="/mfa/setup">Two-factor (MFA)</a> | <label>Theme <select id="genz-theme" aria-label="Site theme"><option value="default">Default</option><option value="green">Green</option><option value="dark">Dark</option></select></label> <a href="/logout">Sign out</a></header><main><h1>'+esc(title)+'</h1>'+body+'</main><script>var _ts=document.getElementById("genz-theme");if(_ts){_ts.value=document.documentElement.dataset.theme||"default";_ts.addEventListener("change",function(){document.documentElement.dataset.theme=this.value;document.cookie="genz-theme="+this.value+";path=/;max-age=31536000;SameSite=Lax";});}</script></body></html>')
 def do_GET(self):
  if self.path=='/logout':
   from http.cookies import SimpleCookie as _SC
   _ck=_SC();_ck.load(self.headers.get('Cookie',''));_s=_ck.get('platformsid');app.delete_session(_s.value) if _s else None
   return self.redirect('/login',[('Set-Cookie','platformsid=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/')])
  if not self.session():return self.send('<main style="max-width:420px;margin:10vh auto;font:16px system-ui"><h1>Genz Platform Super Admin</h1><form method="post" action="/login"><label>Platform password</label><input type="password" name="password" required><button>Sign in</button></form></main>')
  if self.path=='/mfa/setup':
    import json as _j
    _enc=_plat_get('totp_enc')
    if _enc:
     _n=0
     try:_n=len(_j.loads(_plat_get('recovery_codes') or '[]'))
     except Exception:_n=0
     body='<div class="card"><h2>Two-factor authentication is ON</h2><p>Recovery codes remaining: '+str(_n)+'.</p><form method="post" action="/mfa/disable">'+self.csrf()+'<label>Current code</label><input name="code" required><p><button>Disable two-factor</button></p></form></div>'
    else:
     _secret=app.totp_generate_secret();_uri=app.totp_uri('platform-admin',_secret)
     body='<div class="card"><h2>Set up two-factor authentication</h2><p>Add this secret to your authenticator app (manual key entry), then confirm a code:</p><p><code>'+esc(_secret)+'</code></p><p class="hint">otpauth URI: '+esc(_uri)+'</p><form method="post" action="/mfa/enable">'+self.csrf()+'<input type="hidden" name="secret" value="'+esc(_secret)+'"><label>6-digit code</label><input name="code" required><p><button>Enable two-factor</button></p></form></div>'
    return self.page('Two-factor authentication',body)
  with app.registry_conn() as rc:
   reg_rows=rc.execute('SELECT id,code AS name,display_name,industry,plan,status,renewal_date,contact_email,db_file FROM tenants ORDER BY id DESC').fetchall()
   logs=rc.execute('SELECT * FROM platform_audit ORDER BY id DESC LIMIT 12').fetchall()
  rows=[]
  for _r in reg_rows:
   _d=dict(_r);_d['users']=_d['assets']=_d['tickets']=0
   _p=app.tenant_db_path(_d['id'])
   if _p:
    try:
     with app.conn(_p) as _tc:
      _d['users']=_tc.execute('SELECT count(*) FROM users WHERE tenant_id=?',(_d['id'],)).fetchone()[0];_d['assets']=_tc.execute('SELECT count(*) FROM assets WHERE tenant_id=?',(_d['id'],)).fetchone()[0];_d['tickets']=_tc.execute('SELECT count(*) FROM tickets WHERE tenant_id=?',(_d['id'],)).fetchone()[0]
    except Exception:_d['users']=_d['assets']=_d['tickets']=0
   rows.append(_d)
  active=sum(app.tenant_active(r['id']) for r in rows)
  query=urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
  view=query.get('view',['all'])[0]
  valid_views={'all','active','restricted','expired','expiring','users','assets','tickets'}
  if view not in valid_views:view='all'
  today=date.today()
  def expiry(r):
   try:return date.fromisoformat(r['renewal_date']) if r['renewal_date'] else None
   except (ValueError,TypeError):return None
  def matches(r):
   d=expiry(r)
   if view=='active':return app.tenant_active(r['id'])
   if view=='restricted':return not app.tenant_active(r['id'])
   if view=='expired':return bool(d and d<today)
   if view=='expiring':return bool(d and today<=d<=today+timedelta(days=30)) and app.tenant_active(r['id'])
   return True
  shown=[r for r in rows if matches(r)]
  if view in ('users','assets','tickets'):shown.sort(key=lambda r:r[view],reverse=True)
  stats=[('Organizations',len(rows),'all'),('Accessible',active,'active'),('Suspended or expired',len(rows)-active,'restricted'),('Expired subscriptions',sum(bool(expiry(r) and expiry(r)<today) for r in rows),'expired'),('Expiring in 30 days',sum(bool(expiry(r) and today<=expiry(r)<=today+timedelta(days=30)) and app.tenant_active(r['id']) for r in rows),'expiring'),('Users',sum(r['users'] for r in rows),'users'),('Assets',sum(r['assets'] for r in rows),'assets'),('Tickets',sum(r['tickets'] for r in rows),'tickets')]
  body='<div class="grid">'+''.join('<a class="card metric-link" href="/?view='+key+'" aria-label="View '+esc(label)+'"><span>'+esc(label)+'</span><div class="metric">'+str(n)+'</div><span class="hint">View details &rarr;</span></a>' for label,n,key in stats)+'</div>'
  body+='<p><strong>Showing:</strong> '+esc(view.replace('_',' ').title())+' | '+str(len(shown))+' organizations &nbsp; <a href="/">Clear filter</a></p>'

  body+='<div class="card"><h2>Organizations and subscriptions</h2><div class="scroll"><table><tr><th>Organization</th><th>Industry</th><th>Plan</th><th>Renewal</th><th>Users</th><th>Assets</th><th>Tickets</th><th>Manage</th></tr>'
  for r in shown:
   body+='<tr><td>'+esc(r['display_name'] or r['name'])+'<div class="hint">'+esc(r['name'])+' | '+('Accessible' if app.tenant_active(r['id']) else 'Restricted')+'</div></td><td>'+esc(r['industry'])+'</td><td>'+esc(r['plan'])+'</td><td>'+esc(r['renewal_date'] or 'No expiry')+'</td><td>'+str(r['users'])+'</td><td>'+str(r['assets'])+'</td><td>'+str(r['tickets'])+'</td><td><form method="post" action="/update">'+self.csrf()+'<input type="hidden" name="id" value="'+str(r['id'])+'"><select name="plan">'+''.join('<option '+('selected' if r['plan']==v else '')+'>'+v+'</option>' for v in ['Demo','Trial','Starter','Business','Enterprise'])+'</select><select name="status">'+''.join('<option '+('selected' if r['status']==v else '')+'>'+v+'</option>' for v in ['active','suspended'])+'</select><input type="date" name="renewal_date" value="'+esc(r['renewal_date'])+'"><button>Save</button></form><form method="post" action="/resend-invite">'+self.csrf()+'<input type="hidden" name="id" value="'+str(r['id'])+'"><button>Resend invite</button></form></td></tr>'
  body+='</table></div></div><div class="card"><h2>Onboard a new organization</h2><p class="hint">Creates a disabled tenant administrator and sends a single-use 24-hour invitation when SMTP is configured. Otherwise onboarding stops with a delivery error.</p><form method="post" action="/create">'+self.csrf()+'<div class="grid">'
  for key,label,typ in [('code','Unique tenant code','text'),('name','Organization name','text'),('email','Administrator email','email'),('admin','Administrator username','text')]:body+='<label>'+label+'<input name="'+key+'" type="'+typ+'" maxlength="120" required></label>'
  body+='</div><div class="grid"><label>Industry template<select name="industry">'+''.join('<option>'+esc(v)+'</option>' for v in TEMPLATES)+'</select></label><label>Plan<select name="plan">'+''.join('<option>'+v+'</option>' for v in ['Trial','Starter','Business','Enterprise'])+'</select></label><label>Subscription expiry date<input type="date" name="renewal_date" required></label></div><p><button>Create and invite administrator</button></p></form></div>'
  body+='<div class="card"><h2>Recent platform activity</h2>'+''.join('<p>'+esc(x['at'])+' | '+esc(x['action'])+' | '+esc(x['detail'])+'</p>' for x in logs)+'</div>'
  return self.page('Platform overview',body)
 def do_POST(self):
  n=int(self.headers.get('Content-Length','0'))
  if n<0 or n>16000:return self.send('Invalid request size',413)
  f={k:v[-1] for k,v in urllib.parse.parse_qs(self.rfile.read(n).decode('utf-8'),keep_blank_values=True).items()}
  path=urllib.parse.urlparse(self.path).path
  if path=='/login':
   _key=(self.client_address[0] if self.client_address else '',)
   if login_throttled(_key):return self.send('Too many sign-in attempts. Wait a few minutes and try again.',429)
   if not hmac.compare_digest(f.get('password',''),PASSWORD):login_failed(_key);time.sleep(.25);return self.send('Invalid password',403)
   LOGIN_FAILS.pop(_key,None)
   if _plat_get('totp_enc'):
    pending=app.create_session(0,-1,300);return self.send('<main style="max-width:420px;margin:10vh auto;font:16px system-ui"><h1>Genz Platform Super Admin</h1><h2>Check your authenticator</h2><form method="post" action="/login/mfa"><input type="hidden" name="pending" value="'+pending+'"><label>Code</label><input name="code" required><button>Verify</button></form></main>')
   sid=app.create_session(0,0,3600)
   return self.redirect('/',[('Set-Cookie',f'platformsid={sid}; HttpOnly; SameSite=Strict; Path=/'+secure_cookie())])
  if path=='/login/mfa':
    pending=f.get('pending','');prow=app.get_session(pending)
    if not prow or prow['tenant_id']!=-1 or prow['expires_at']<=time.time():return self.send('Two-factor session expired. Sign in again.',401)
    _mk=('mfa',pending,self.client_address[0] if self.client_address else '')
    if login_throttled(_mk):return self.send('Too many sign-in attempts. Wait a few minutes and try again.',429)
    if not _plat_totp_ok(f.get('code','')):login_failed(_mk);time.sleep(.25);return self.send('Invalid code',403)
    LOGIN_FAILS.pop(_mk,None);app.delete_session(pending);sid=app.create_session(0,0,3600);return self.redirect('/',[('Set-Cookie',f'platformsid={sid}; HttpOnly; SameSite=Strict; Path=/'+secure_cookie())])
  session=self.session()
  if not session:return self.send('Unauthorized',401)
  if not hmac.compare_digest(f.get('csrf',''),session[0]):return self.send('Invalid CSRF',403)
  try:
   with app.conn() as c:
    if path=='/create':
      code=f.get('code','').strip().lower();name=f.get('name','').strip();email=f.get('email','').strip();admin=f.get('admin','').strip();industry=f.get('industry');plan=f.get('plan');expiry=f.get('renewal_date','')
      if not 1<=len(code)<=40 or not all(ch.isascii() and (ch.islower() or ch.isdigit() or ch=='-') for ch in code) or not name or len(name)>120 or not email or '@' not in email or not admin or len(admin)>50 or industry not in TEMPLATES or plan not in ['Trial','Starter','Business','Enterprise'] or not expiry or date.fromisoformat(expiry)<date.today():return self.send('Invalid tenant details or expiry date',400)
      base=os.environ.get('GENZ_PUBLIC_BASE_URL','').rstrip('/')
      if not (base.startswith('https://') or base.startswith('http://127.0.0.1:') or base.startswith('http://localhost:')):return self.send('Configure GENZ_PUBLIC_BASE_URL first',400)
      if not os.environ.get('GENZ_SMTP_HOST') or not os.environ.get('GENZ_SMTP_FROM'):return self.send('SMTP must be configured before sending invitations',400)
      token=secrets.token_urlsafe(32);digest=hashlib.sha256(token.encode()).hexdigest()
      with app.registry_conn() as rc:
       tid=rc.execute('INSERT INTO tenants(code,display_name,industry,plan,status,contact_email,renewal_date,db_file,created_at) VALUES(?,?,?,?,?,?,?,?,?)',(code,name,industry,plan,'active',email,expiry,'',app.now())).lastrowid
       rc.execute('UPDATE tenants SET db_file=? WHERE id=?',(app.tenant_file_name(tid),tid))
       rc.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) VALUES(?,?,?,?)',(tid,'tenant_provisioned',industry+' / '+plan,app.now()))
      app.init_tenant_db(app.TENANT_DIR/app.tenant_file_name(tid),tid,code)
      with app.conn() as c:
       c.execute('INSERT INTO organization_settings(tenant_id,display_name,industry,approval_required) VALUES(?,?,?,1)',(tid,name,industry))
       c.execute('INSERT INTO tenant_subscriptions(tenant_id,plan,status,contact_email,created_at,renewal_date) VALUES(?,?,?,?,?,?)',(tid,plan,'active',email,app.now(),expiry))
       uid=c.execute('INSERT INTO users(tenant_id,username,role,password,active,recovery_email,email_verified) VALUES(?,?,?,?,0,?,0)',(tid,admin,'admin',app.hashpw(secrets.token_urlsafe(32)),email)).lastrowid
       c.execute('INSERT INTO tenant_invitations(tenant_id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)',(tid,uid,digest,int(time.time())+86400,app.now()))
       for kind in app.industry_pack(industry if fn=='platform_dashboard.py' else args.industry)['asset_types']:c.execute('INSERT OR IGNORE INTO asset_types(tenant_id,name) VALUES(?,?)',(tid,kind))
       for loc in app.industry_pack(industry if fn=='platform_dashboard.py' else args.industry)['locations']:c.execute('INSERT OR IGNORE INTO asset_locations(tenant_id,name) VALUES(?,?)',(tid,loc))
       for service in TEMPLATES[industry]:c.execute('INSERT INTO service_catalogue(tenant_id,service_name,description) VALUES(?,?,?)',(tid,service,'Industry starter service'))
       c.execute('INSERT INTO tenant_provisioning(tenant_id,template,provisioned_at) VALUES(?,?,?)',(tid,industry,app.now()))
       c.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) VALUES(?,?,?,?)',(tid,'tenant_provisioned',industry+' / '+plan,app.now()))
      app.registry_sync_member(tid,admin,uid,'admin',0)
      try:invite_email(email,base+'/tenant-activate?token='+urllib.parse.quote(token))
      except Exception:return self.send('Tenant created but invitation email delivery failed. Do not create another tenant. Configure SMTP and contact administrator to recover invitation.',502)
      with app.registry_conn() as audit:audit.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) VALUES(?,?,?,?)',(tid,'invitation_sent',email,app.now()))
      with app.conn() as audit:audit.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) VALUES(?,?,?,?)',(tid,'invitation_sent',email,app.now()))
    elif path=='/update':
      tid=int(f.get('id','0'));plan=f.get('plan');status=f.get('status');expiry=f.get('renewal_date','')
      if plan not in ['Demo','Trial','Starter','Business','Enterprise'] or status not in ['active','suspended'] or (expiry and len(expiry)!=10):return self.send('Invalid plan or status',400)
      if expiry:date.fromisoformat(expiry)
      with app.registry_conn() as rc:
       if not rc.execute('SELECT 1 FROM tenants WHERE id=?',(tid,)).fetchone():return self.send('Tenant not found',404)
       rc.execute('UPDATE tenants SET plan=?,status=?,renewal_date=? WHERE id=?',(plan,status,expiry or None,tid))
       rc.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) VALUES(?,?,?,?)',(tid,'subscription_updated',plan+' / '+status+' / '+expiry,app.now()))
      _tp=app.tenant_db_path(tid)
      if _tp:
       with app.conn(_tp) as tc:
        tc.execute('INSERT OR IGNORE INTO tenant_subscriptions(tenant_id,plan,status,created_at) VALUES(?,?,?,?)',(tid,plan,status,app.now()))
        tc.execute('UPDATE tenant_subscriptions SET plan=?,status=?,renewal_date=? WHERE tenant_id=?',(plan,status,expiry or None,tid))
        tc.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) VALUES(?,?,?,?)',(tid,'subscription_updated',plan+' / '+status+' / '+expiry,app.now()))
    elif path=='/resend-invite':
       tid=int(f.get('id','0'))
       with app.registry_conn() as rc:trow=rc.execute('SELECT contact_email FROM tenants WHERE id=?',(tid,)).fetchone()
       if not trow or not trow['contact_email']:return self.send('Tenant not found or no contact email',404)
       email=trow['contact_email']
       base=os.environ.get('GENZ_PUBLIC_BASE_URL','').rstrip('/')
       if not (base.startswith('https://') or base.startswith('http://127.0.0.1:') or base.startswith('http://localhost:')):return self.send('Configure GENZ_PUBLIC_BASE_URL first',400)
       if not os.environ.get('GENZ_SMTP_HOST') or not os.environ.get('GENZ_SMTP_FROM'):return self.send('SMTP must be configured before sending invitations',400)
       _tp=app.tenant_db_path(tid)
       if not _tp:return self.send('Tenant database not found',404)
       token=secrets.token_urlsafe(32);digest=hashlib.sha256(token.encode()).hexdigest()
       with app.conn(_tp) as c:
        adm=c.execute("SELECT id,username FROM users WHERE tenant_id=? AND role='admin' AND active=0 ORDER BY id LIMIT 1",(tid,)).fetchone()
        if not adm:return self.send('No pending administrator invitation to resend',400)
        c.execute('UPDATE tenant_invitations SET used_at=? WHERE tenant_id=? AND user_id=? AND used_at IS NULL',(int(time.time()),tid,adm['id']))
        c.execute('INSERT INTO tenant_invitations(tenant_id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)',(tid,adm['id'],digest,int(time.time())+86400,app.now()))
       try:invite_email(email,base+'/tenant-activate?token='+urllib.parse.quote(token))
       except Exception:return self.send('Invitation email delivery failed. Configure SMTP and try resending again.',502)
       with app.registry_conn() as rc:rc.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) VALUES(?,?,?,?)',(tid,'invitation_resent',email,app.now()))
    elif path=='/mfa/enable':
       import json as _j
       _secret=(f.get('secret') or '').strip().upper()
       if not app.verify_totp(_secret,f.get('code','')):return self.send('Invalid code. Check your authenticator and try again.',400)
       try:_plat_set('totp_enc',app.encrypt_secret(_secret))
       except RuntimeError as e:return self.send(str(e),500)
       _codes=[app.generate_recovery_code() for _ in range(8)];_plat_set('recovery_codes',_j.dumps([app.recovery_hash(x) for x in _codes]))
       return self.page('Two-factor authentication enabled','<div class="card"><h2>Two-factor authentication is ON</h2><p>Save these recovery codes somewhere safe - each works once and they will not be shown again:</p><p><code>'+'<br>'.join(esc(x) for x in _codes)+'</code></p><p><a href="/">Return to dashboard</a></p></div>')
    elif path=='/mfa/disable':
       if not _plat_totp_ok(f.get('code','')):return self.send('Invalid code.',400)
       _plat_set('totp_enc','');_plat_set('recovery_codes','[]')
       return self.redirect('/mfa/setup')
    else:return self.send('Not found',404)
  except (app.INTEGRITY_ERRORS+(ValueError,)):return self.send('Duplicate tenant or invalid details',409)
  return self.redirect('/')
if __name__=='__main__':
 app.init_registry();app.init();app._migrate_tenants();print('Genz Platform Admin (registry + DB-per-tenant): http://127.0.0.1:8090');ThreadingHTTPServer((os.environ.get('GENZ_PLATFORM_BIND_HOST','127.0.0.1'),int(os.environ.get('GENZ_PLATFORM_PORT','8090'))),H).serve_forever()
