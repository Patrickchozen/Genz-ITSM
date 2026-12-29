"""Migrate Genz v0.6 SQLite layout (registry + tenant_dbs/) to Postgres schema-per-tenant.

Target: one Postgres database (create it first, e.g. 'genz'), containing
schema genz_platform (registry) + tenant_<id> schemas. Row ids preserved.
Requires:  python -m pip install "psycopg[binary]"
Run with the app stopped. Refuses to overwrite existing schemas unless --force.
Example:
  python migrate_sqlite_to_postgres.py --dsn "postgresql://genz:secret@127.0.0.1:5432/genz"
"""
import argparse, os, sqlite3, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import app

# dependency-safe copy order (referenced tables first)
ORDER=['users','departments','employees','assets','asset_types','asset_locations','organization_settings','tenant_subscriptions','tickets','comments','approvals','asset_approvals','asset_change_requests','asset_movements','audit','audit_details','service_catalogue','notifications','import_batches','outbound_notifications','handover_forms','user_permissions','knowledge_articles','canned_responses','serial_correction_requests','password_reset_requests','email_reset_tokens','platform_audit','tenant_invitations','tenant_provisioning']
SKIP={'tenants'}  # inserted by init_tenant_db

def reset_seq(conn,schema,table):
 try:
  r=conn.execute("SELECT pg_get_serial_sequence(%s,'id')",(f'{schema}."{table}"',)).fetchone()
  if r and r[0]:
   conn.execute(f'SELECT setval(%s,COALESCE((SELECT MAX(id) FROM "{schema}"."{table}"),1))',(r[0],))
 except Exception:
  pass

def main():
 p=argparse.ArgumentParser(description='Migrate SQLite registry+tenant DBs to Postgres schema-per-tenant')
 p.add_argument('--dsn',default=os.environ.get('GENZ_DATABASE_URL',''),help='Postgres DSN (or set GENZ_DATABASE_URL)')
 p.add_argument('--sqlite-registry',default=str(app.REGISTRY_DB))
 p.add_argument('--tenant-dir',default=str(app.TENANT_DIR))
 p.add_argument('--force',action='store_true',help='drop existing genz_platform/tenant_N schemas first')
 args=p.parse_args()
 if not args.dsn:p.error('pass --dsn or set GENZ_DATABASE_URL')
 if not app.psycopg:p.error('psycopg not installed: python -m pip install "psycopg[binary]"')
 reg_src=Path(args.sqlite_registry); tdir=Path(args.tenant_dir)
 if not reg_src.exists():p.error(f'sqlite registry not found: {reg_src}')
 app.PG_URL=args.dsn; app.PG_MODE=True; app.TENANT_DIR=tdir
 src=sqlite3.connect(reg_src); src.row_factory=sqlite3.Row
 tenants=src.execute('SELECT * FROM tenants ORDER BY id').fetchall()
 if not tenants:p.error('no tenants in sqlite registry')
 with app._pg_connect('public') as c:
  exists=c.execute("SELECT 1 FROM information_schema.schemata WHERE schema_name='genz_platform'").fetchone()
  if exists and not args.force:p.error('genz_platform schema already exists; use --force to drop and recreate (app must be stopped)')
  if args.force:
   for t in tenants:c.execute(f'DROP SCHEMA IF EXISTS tenant_{t["id"]} CASCADE')
   c.execute('DROP SCHEMA IF EXISTS genz_platform CASCADE')
 app.init_registry()
 with app.registry_conn() as rc:
  for t in tenants:
   rc.execute('INSERT INTO tenants(id,code,display_name,industry,plan,status,contact_email,renewal_date,db_file,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)',(t['id'],t['code'],t['display_name'],t['industry'],t['plan'],t['status'],t['contact_email'],t['renewal_date'],app.tenant_schema_name(t['id'],t['db_file']),t['created_at']))
  for r in src.execute('SELECT * FROM platform_audit ORDER BY id'):
   rc.execute('INSERT INTO platform_audit(id,tenant_id,action,detail,at) VALUES(?,?,?,?,?)',tuple(r))
  for r in src.execute('SELECT * FROM memberships ORDER BY tenant_id,username'):
   rc.execute('INSERT INTO memberships(tenant_id,user_id,username,role,active) VALUES(?,?,?,?,?)',tuple(r))
  for tbl in ['tenants','platform_audit']:reset_seq(rc,'genz_platform',tbl)
 for t in tenants:
  tid=t['id']; schema=app.tenant_schema_name(tid,t['db_file'])
  app.init_tenant_db(schema,tid,t['code'])
  lite=tdir/f'tenant_{tid}.sqlite3'
  if not lite.exists():p.error(f'tenant DB missing: {lite}')
  tsrc=sqlite3.connect(lite); tsrc.row_factory=sqlite3.Row
  copied={}
  with app.conn(schema) as dc:
   dc.execute('DELETE FROM asset_types');dc.execute('DELETE FROM asset_locations')  # drop init seeds; source rows are copied below
   for tb in ORDER:
    if tb not in [x[0] for x in tsrc.execute("SELECT name FROM sqlite_master WHERE type='table'")]:continue
    cols=[r[1] for r in tsrc.execute(f'PRAGMA table_info("{tb}")')]
    rows=tsrc.execute(f'SELECT {",".join(cols)} FROM "{tb}"').fetchall()
    if rows:
     suffix=(' ON CONFLICT(id) DO UPDATE SET '+','.join(f'{c}=EXCLUDED.{c}' for c in cols if c!='id')) if 'id' in cols else ' ON CONFLICT DO NOTHING'
     dc.executemany(f'INSERT INTO "{tb}"({",".join(cols)}) VALUES({",".join("?"*len(cols))})'+suffix,[tuple(r) for r in rows]);copied[tb]=len(rows)
   for tb in ORDER:
    if 'id' in [r[1] for r in tsrc.execute(f'PRAGMA table_info("{tb}")')]:reset_seq(dc,schema,tb)
  tsrc.close(); print(f'tenant {tid} ({t["code"]}) -> {schema}: {copied}')
 print('Postgres migration complete. Set GENZ_DATABASE_URL and restart app.py / platform_dashboard.py.')
 print('SQLite files were not modified; keep them as rollback until verified in Postgres.')

if __name__=='__main__':main()
