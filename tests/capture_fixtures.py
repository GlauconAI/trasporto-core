"""Generated-only inputs; capability receipts here are synthetic test doubles."""
import hashlib
from pathlib import Path
from trasporto.integrity import digest

NOW='2026-11-12T12:00:00+00:00'
LATER='2026-11-12T13:00:00+00:00'
H='a'*64

def inputs(root,release='2026.10.5',agents=1):
    root=Path(root); state=root/'source-state';state.mkdir(exist_ok=True)
    file=state/'note.txt'; file.write_text('generated fixture\n'); file.chmod(0o600)
    packet=root/'packet.json';packet.write_text('{"generated":true}\n')
    binding={'namespace':'migration','migration_id':'migration-one','operation_id':'operation-one','generation_id':'generation-one','approved_plan_digest':H,'epoch':2,'checkpoint_digest':H,'packet':{'canonical_path':str(packet),'sha256':hashlib.sha256(packet.read_bytes()).hexdigest()},'freeze':{'watermark':'frozen-one','policy_digest':H,'provenance_digest':H},'source_identity_digest':H,'target_identity_digest':'b'*64}
    from trasporto.inventory import physical_identity
    roots=[{'id':'state','source_path':str(state),'identity_receipt_digest':physical_identity(state)}]
    resource={'id':'note','key':{'root_id':'state','path':'note.txt'},'disposition':'non-db-base','required':True,'database_type':None,'agent_id':None,'provider_id':None}
    profile={'schema':2,'profile_kind':'capture','source':{'identity_id':'host-a','openclaw_version':release,'roots':roots},'target':{'identity_id':'host-b','openclaw_version':release,'formal_roots_digest':H},'staging_root':str(root/'staging'),'resources':[resource],'compatibility_receipts':[]}
    entry={'key':resource['key'],'kind':'file','bytes':file.stat().st_size,'mode':0o600,'identity_digest':H,'nlink':1,'database_id':None,'link_payload_digest':None,'disposition':'non-db-base','required':True,'policy_rule_id':'note'}
    inventory={'schema':'trasporto-source-inventory-v2','binding':binding,'observed':{'start':NOW,'end':NOW},'roots':roots,'entries':[entry],'databases':[],'directory_metadata_digest':digest([])}
    receipt={'path':'synthetic-capability.json','bytes':1,'sha256':H}
    caps=[{'provider_id':'official-openclaw-v1','status':'integration-passed','backend_code_sha256':H,'capability_receipt':receipt,'release':release,'package_compatibility_receipt':None,'allowed_actions':['sqlite-create-global','sqlite-create-agent','sqlite-verify','sqlite-restore','archive-create','archive-verify','archive-audit-restore','derive-non-db'],'environment_digest':H,'platform_contract_digest':H,'observed':{'start':NOW,'end':NOW},'expires_at':LATER,'approved_amendment_digest':None}]
    budgets={k:v for k,v in [('deadline_seconds',60),('busy_timeout_ms',200),('pages_per_step',4),('max_steps',10000),('max_page_work',40000),('max_database_pages',10000),('max_entries',10000),('max_depth',32),('max_rows',10000),('max_row_bytes',1000000),('max_source_bytes',64*1024*1024),('max_artifact_bytes',64*1024*1024),('max_command_bytes',1000000),('max_memory_bytes',2*1024**3),('max_scratch_bytes',256*1024*1024),('max_wal_growth_bytes',0),('max_age_seconds',3600),('max_clock_skew_seconds',30)]}
    policy={'schema':'trasporto-capture-policy-v1','binding':binding,'now':NOW,'expires_at':LATER,'allowed_releases':[release],'accepted_compatibility_digests':[],'accepted_capability_digests':[H],'approved_amendment_digest':H,'execution_scope':'generated-only','budgets':budgets,'output_root':str(root/'capture-output'),'audit_root':str(root/'audit-output'),'forbidden_roots':[str(state)],'coverage_scope':'source-capture'}
    return profile,inventory,caps,policy

def layers_for(inv):
    entries=[]
    for e in inv['entries']:
        entries.append({'key':dict(e['key']),'kind':e['kind'],'bytes':e['bytes'],'mode':e['mode'],'sha256':H if e['kind']=='file' else None,'payload_path':None,'link_target':None,'source_archive_member':'payload/'+e['key']['path'],'authority':'archive-derived-non-db','database_id':e['database_id'],'base_entry_sha256':None,'policy_rule_id':e['policy_rule_id']})
    return [{'schema':'trasporto-layer-manifest-v1','binding':inv['binding'],'layer_id':'semantic','kind':'non-db-semantic','sequence':0,'native_generation_sha256':H,'official_archive_sha256':H,'entry_manifest_digest':digest(entries),'entries':entries,'payloads':[],'state':'raw_audit_only'}]

def quarantine_fixture(root,*,wal=False):
    import sqlite3
    root=Path(root);root.mkdir(mode=0o700,exist_ok=True);path=root/'openclaw-quarantine.sqlite'
    db=sqlite3.connect(path)
    db.executescript('''CREATE TABLE quarantined_databases (
      path TEXT NOT NULL PRIMARY KEY,
      kind TEXT NOT NULL,
      reason TEXT NOT NULL,
      quarantined_at INTEGER NOT NULL,
      writer_app_version TEXT,
      verified_generation TEXT
    ) STRICT;
    CREATE TABLE agent_integrity_verifications (
      path TEXT NOT NULL PRIMARY KEY, dev TEXT NOT NULL, ino TEXT NOT NULL,
      app_version TEXT NOT NULL, verified_at INTEGER NOT NULL,
      clean_close INTEGER NOT NULL CHECK (clean_close IN (0, 1))
    ) STRICT; PRAGMA user_version=2;''')
    rows=[('/historical/missing α','agent','a reason 雪'*40,123,None,'generation-retained'),('/historical/second','state','',124,'2026.10.5',None)]
    cache=[('/same/path','12','13','2026.10.5',456,1),('/other/path','14','15','2026.10.9',457,0)]
    db.executemany('INSERT INTO quarantined_databases VALUES(?,?,?,?,?,?)',rows);db.executemany('INSERT INTO agent_integrity_verifications VALUES(?,?,?,?,?,?)',cache);db.commit()
    if wal:db.execute('PRAGMA journal_mode=WAL');db.execute("INSERT INTO quarantined_databases VALUES('/wal','agent','pending',125,NULL,'later')");db.commit()
    else:db.close();db=None
    path.chmod(0o600);return path,rows,cache,db

def execution(root,inv,policy):
    from authority_store_fixtures import history
    from trasporto.authority_store import AuthorityStore
    from trasporto.capture import CaptureExecutionContext
    import copy
    root=Path(root);parent=root/'authority';parent.mkdir(mode=0o700);store=AuthorityStore(parent/'store',allowed_parent=parent,protected_roots=[root/'source-state']);steps=history('FREEZING');store.initialize(steps[0],operation_token='genesis');current=store.read_current()
    for n,proposal in enumerate(steps[1:]):store.commit(proposal,expected_head=current['head'],operation_token='step'+str(n));current=store.read_current()
    binding=inv['binding'];binding['checkpoint_digest']=digest(current['checkpoint']);binding['epoch']=current['checkpoint']['epoch'];op=current['registry']['events'][-1]['state']['operation'];binding.update(operation_id=op['id'],approved_plan_digest=op['plan_digest'],source_identity_digest=op['source_identity_digest'],target_identity_digest=op['host_identity_digest'])
    observer=lambda expected,phase:{'binding':copy.deepcopy(expected),'observed':{'start':policy['now'],'end':policy['now']},'provenance_digest':expected['freeze']['provenance_digest']}
    ctx=CaptureExecutionContext(expected_binding=binding,trusted_checkpoint=current['checkpoint'],expected_head=current['head'],current_reader=store.read_current,freeze_observer=observer,clock=lambda:policy['now'],receipt_root=root,namespace_guard=lambda *args:None)
    return ctx,store
