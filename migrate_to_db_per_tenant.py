"""Migrate the legacy shared Genz DB to registry + database-per-tenant (v0.6).

Reads genz_v03.sqlite3, creates genz_registry.sqlite3 and tenant_dbs/tenant_<id>.sqlite3
(one per tenant, row IDs preserved), and leaves the legacy file untouched.
Run with the app stopped. Refuses to overwrite existing targets unless --force.
"""
import argparse, sqlite3, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import app

def main():
 p=argparse.ArgumentParser(description='Migrate legacy shared DB to DB-per-tenant')
 p.add_argument('--source',default=str(app.DB))
 p.add_argument('--registry',default=str(app.REGISTRY_DB))
 p.add_argument('--tenant-dir',default=str(app.TENANT_DIR))
 p.add_argument('--force',action='store_true',help='overwrite existing registry/tenant DBs')
 args=p.parse_args()
 src_path=Path(args.source); reg_path=Path(args.registry); tdir=Path(args.tenant_dir)
 if not src_path.exists():p.error(f'source not found: {src_path}')
 targets=[reg_path]+[tdir/f'tenant_{i}.sqlite3' for i in range(1,100000) if (tdir/f'tenant_{i}.sqlite3').exists()][:0]
 existing=[reg_path]+sorted(tdir.glob('tenant_*.sqlite3')) if tdir.exists() else [reg_path]
 if not args.force and any(x.exists() for x in existing):
  p.error('targets already exist (registry or tenant DBs); use --force to overwrite')
 app.REGISTRY_DB=reg_path; app.TENANT_DIR=tdir; app.ROUTES.clear()
 tdir.mkdir(parents=True,exist_ok=True)
 if args.force:
  for x in existing:
   if x.exists():x.unlink()
 src=sqlite3.connect(src_path); src.row_factory=sqlite3.Row
 tenants=src.execute('SELECT * FROM tenants ORDER BY id').fetchall()
 if not tenants:p.error('no tenants in source DB')
 tables=[r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
 app.init_registry()
 summary=[]
 with app.registry_conn() as rc:
  for t in tenants:
   tid=t['id']; code=t['name']
   org=src.execute('SELECT * FROM organization_settings WHERE tenant_id=?',(tid,)).fetchone()
   sub=src.execute('SELECT * FROM tenant_subscriptions WHERE tenant_id=?',(tid,)).fetchone()
   db_file=f'tenant_{tid}.sqlite3'
   rc.execute('''INSERT INTO tenants(id,code,display_name,industry,plan,status,contact_email,renewal_date,db_file,created_at)
                 VALUES(?,?,?,?,?,?,?,?,?,?)''',(tid,code,org['display_name'] if org else code,org['industry'] if org else 'General',sub['plan'] if sub else 'Demo',sub['status'] if sub else 'active',sub['contact_email'] if sub else None,sub['renewal_date'] if sub else None,db_file,sub['created_at'] if sub else app.now()))
  for r in src.execute('SELECT * FROM platform_audit ORDER BY id'):
   rc.execute('INSERT INTO platform_audit(id,tenant_id,action,detail,at) VALUES(?,?,?,?,?)',tuple(r))
  for u in src.execute('SELECT * FROM users ORDER BY id'):
   rc.execute('INSERT OR REPLACE INTO memberships(tenant_id,user_id,username,role,active) VALUES(?,?,?,?,?)',(u['tenant_id'],u['id'],u['username'],u['role'],u['active']))
 for t in tenants:
  tid=t['id']; dest=tdir/f'tenant_{tid}.sqlite3'
  app.init_tenant_db(dest,tid,t['name'])
  copied={}
  with app.conn() as dc:
   with dc:
    dc.execute('PRAGMA foreign_keys=OFF')
    for tb in tables:
     if tb=='tenants':continue
     cols=[r[1] for r in src.execute(f'PRAGMA table_info("{tb}")')]
     dcols=[r[1] for r in dc.execute(f'PRAGMA table_info("{tb}")')]
     use=[c for c in cols if c in dcols]
     if tb=='comments':
      rows=src.execute(f"SELECT {','.join(use)} FROM comments WHERE ticket_id IN (SELECT id FROM tickets WHERE tenant_id=?)",(tid,)).fetchall()
     elif 'tenant_id' in cols:
      rows=src.execute(f"SELECT {','.join(use)} FROM \"{tb}\" WHERE tenant_id=?",(tid,)).fetchall()
     else:
      continue
     if rows:
      dc.executemany(f"INSERT OR REPLACE INTO \"{tb}\"({','.join(use)}) VALUES({','.join('?'*len(use))})",[tuple(r) for r in rows])
      copied[tb]=len(rows)
  summary.append((tid,t['name'],copied))
  print(f"tenant {tid} ({t['name']}): {copied}")
 print(f"Migrated {len(tenants)} tenant(s). Registry: {reg_path}")
 print('Legacy source untouched:',src_path)
 print('Restart app.py and platform_dashboard.py to use the new layout. Keep a backup of the legacy DB.')

if __name__=='__main__':main()
