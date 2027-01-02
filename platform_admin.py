"""Local platform operator CLI for Genz ITSM v0.6 (registry + DB-per-tenant). Not a public SaaS admin portal."""
import argparse, getpass, sqlite3, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import app

def audit(rc,tid,action,detail):
 rc.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) VALUES(?,?,?,?)',(tid,action,detail,app.now()))

def main():
 p=argparse.ArgumentParser(description='Local-only Genz platform tenant administration')
 sub=p.add_subparsers(dest='command',required=True)
 sub.add_parser('list')
 add=sub.add_parser('add')
 for x in ['code','name','industry','admin','email']:add.add_argument('--'+x,required=True)
 add.add_argument('--plan',choices=['Trial','Starter','Business','Enterprise'],default='Trial')
 for cmd in ['suspend','activate']:
  q=sub.add_parser(cmd);q.add_argument('code')
 args=p.parse_args();app.init_registry()
 with app.registry_conn() as rc:
  if args.command=='list':
   for r in rc.execute('SELECT id,code,display_name,status,plan,db_file FROM tenants ORDER BY id'):
    print(r['id'],r['code'],r['display_name'],r['status'],r['plan'],r['db_file'])
  elif args.command=='add':
   code=args.code.strip().lower()
   if not code or len(code)>40 or not all(ch.isascii() and (ch.islower() or ch.isdigit() or ch=='-') for ch in code):p.error('code must be lowercase letters, digits or hyphens (max 40)')
   if len(args.name)>120 or len(args.industry)>80 or len(args.admin)>50 or not args.email.strip():p.error('invalid field length or email')
   password=getpass.getpass('Initial administrator password (12+ characters): ')
   confirm=getpass.getpass('Confirm password: ')
   if len(password)<12 or password!=confirm:p.error('password too short or confirmation mismatch')
   try:
    with rc:
     tid=rc.execute('INSERT INTO tenants(code,display_name,industry,plan,status,contact_email,db_file,created_at) VALUES(?,?,?,?,?,?,?,?)',(code,args.name,args.industry,args.plan,'active',args.email,'',app.now())).lastrowid
     rc.execute('UPDATE tenants SET db_file=? WHERE id=?',(app.tenant_file_name(tid),tid))
     audit(rc,tid,'tenant_created',args.name+' / '+args.plan)
   except app.INTEGRITY_ERRORS as e:p.error('Tenant or administrator conflict: '+str(e))
   app.init_tenant_db(app.TENANT_DIR/app.tenant_file_name(tid),tid,code)
   with app.conn() as c:
    with c:
     c.execute('INSERT INTO organization_settings(tenant_id,display_name,industry,approval_required) VALUES(?,?,?,1)',(tid,args.name,args.industry))
     c.execute('INSERT INTO tenant_subscriptions(tenant_id,plan,status,contact_email,created_at) VALUES(?,?,?,?,?)',(tid,args.plan,'active',args.email,app.now()))
     uid=c.execute('INSERT INTO users(tenant_id,username,role,password,active) VALUES(?,?,?,?,1)',(tid,args.admin,'admin',app.hashpw(password))).lastrowid
     for kind in app.industry_pack(industry if fn=='platform_dashboard.py' else args.industry)['asset_types']:c.execute('INSERT OR IGNORE INTO asset_types(tenant_id,name) VALUES(?,?)',(tid,kind))
     for loc in app.industry_pack(industry if fn=='platform_dashboard.py' else args.industry)['locations']:c.execute('INSERT OR IGNORE INTO asset_locations(tenant_id,name) VALUES(?,?)',(tid,loc))
     c.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) VALUES(?,?,?,?)',(tid,'tenant_created',args.name+' / '+args.plan,app.now()))
   app.registry_sync_member(tid,args.admin,uid,'admin',1)
   print('Created tenant',code,'with administrator',args.admin)
  else:
   r=rc.execute('SELECT id FROM tenants WHERE code=?',(args.code,)).fetchone()
   if not r:p.error('Unknown tenant')
   status='suspended' if args.command=='suspend' else 'active'
   with rc:
    rc.execute('UPDATE tenants SET status=? WHERE id=?',(status,r['id']))
    audit(rc,r['id'],'tenant_'+status,'operator CLI')
   _tp=app.tenant_db_path(r['id'])
   if _tp:
    with app.conn(_tp) as tc:
     with tc:
      tc.execute('INSERT OR IGNORE INTO tenant_subscriptions(tenant_id,plan,status,created_at) VALUES(?,?,?,?)',(r['id'],'Trial',status,app.now()))
      tc.execute('UPDATE tenant_subscriptions SET status=? WHERE tenant_id=?',(status,r['id']))
   print(args.code,status)
if __name__=='__main__':main()
