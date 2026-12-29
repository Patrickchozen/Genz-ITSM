"""Local platform operator CLI for Genz ITSM v0.5. Not a public SaaS admin portal."""
import argparse, getpass, sqlite3, sys
from pathlib import Path
from datetime import datetime, timezone
sys.path.insert(0,str(Path(__file__).resolve().parent))
import app

def audit(c,tid,action,detail):
 c.execute('INSERT INTO platform_audit(tenant_id,action,detail,at) VALUES(?,?,?,?)',(tid,action,detail,app.now()))

def main():
 p=argparse.ArgumentParser(description='Local-only Genz platform tenant administration')
 sub=p.add_subparsers(dest='command',required=True)
 sub.add_parser('list')
 add=sub.add_parser('add')
 for x in ['code','name','industry','admin','email']:add.add_argument('--'+x,required=True)
 add.add_argument('--plan',choices=['Trial','Starter','Business','Enterprise'],default='Trial')
 for cmd in ['suspend','activate']:
  q=sub.add_parser(cmd);q.add_argument('code')
 args=p.parse_args();app.init()
 with app.conn() as c:
  if args.command=='list':
   for r in c.execute('SELECT t.id,t.name,COALESCE(o.display_name,t.name) display_name,COALESCE(s.status,"active") status,COALESCE(s.plan,"Demo") plan FROM tenants t LEFT JOIN organization_settings o ON o.tenant_id=t.id LEFT JOIN tenant_subscriptions s ON s.tenant_id=t.id ORDER BY t.id'):
    print(r['id'],r['name'],r['display_name'],r['status'],r['plan'])
  elif args.command=='add':
   code=args.code.strip().lower()
   if not code or len(code)>40 or not all(ch.isascii() and (ch.islower() or ch.isdigit() or ch=='-') for ch in code):p.error('code must be lowercase letters, digits or hyphens (max 40)')
   if len(args.name)>120 or len(args.industry)>80 or len(args.admin)>50 or not args.email.strip():p.error('invalid field length or email')
   password=getpass.getpass('Initial administrator password (12+ characters): ')
   confirm=getpass.getpass('Confirm password: ')
   if len(password)<12 or password!=confirm:p.error('password too short or confirmation mismatch')
   try:
    with c:
     tid=c.execute('INSERT INTO tenants(name) VALUES(?)',(code,)).lastrowid
     c.execute('INSERT INTO organization_settings(tenant_id,display_name,industry,approval_required) VALUES(?,?,?,1)',(tid,args.name,args.industry))
     c.execute('INSERT INTO tenant_subscriptions(tenant_id,plan,status,contact_email,created_at) VALUES(?,?,?,?,?)',(tid,args.plan,'active',args.email,app.now()))
     c.execute('INSERT INTO users(tenant_id,username,role,password,active) VALUES(?,?,?,?,1)',(tid,args.admin,'admin',app.hashpw(password)))
     for kind in ['Computer','Printer','Server','Network','POS','Television','Other']:c.execute('INSERT OR IGNORE INTO asset_types(tenant_id,name) VALUES(?,?)',(tid,kind))
     for loc in ['Main office','IT Department']:c.execute('INSERT OR IGNORE INTO asset_locations(tenant_id,name) VALUES(?,?)',(tid,loc))
     audit(c,tid,'tenant_created',args.name+' / '+args.plan)
   except sqlite3.IntegrityError as e:p.error('Tenant or administrator conflict: '+str(e))
   print('Created tenant',code,'with administrator',args.admin)
  else:
   r=c.execute('SELECT id FROM tenants WHERE name=?',(args.code,)).fetchone()
   if not r:p.error('Unknown tenant')
   status='suspended' if args.command=='suspend' else 'active'
   with c:
    c.execute('INSERT OR IGNORE INTO tenant_subscriptions(tenant_id,plan,status,created_at) VALUES(?,?,?,?)',(r['id'],'Trial',status,app.now()))
    c.execute('UPDATE tenant_subscriptions SET status=? WHERE tenant_id=?',(status,r['id']))
    audit(c,r['id'],'tenant_'+status,'operator CLI')
   print(args.code,status)
if __name__=='__main__':main()
