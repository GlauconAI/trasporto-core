"""New generated multiroot unit-cipher helper, not native acceptance evidence."""
import hashlib,json,os,sys
from pathlib import Path
from unittest.mock import patch
from trasporto.integrity import canonical,digest
from trasporto.transport import _metadata
from capture_fixtures import inputs as base_inputs
from s06_authority_fixtures import execution

def inputs(root,root_count,quarantine=False,unresolved=False,*,total_seconds=60):
    p,i,caps,cp=base_inputs(root);cp=dict(cp,budgets=dict(cp['budgets'],deadline_seconds=total_seconds));root=Path(root)
    for number in range(root_count):
        rid='state' if number==0 else 'root'+str(number);source=root/('source-state' if number==0 else 'source-'+rid);source.mkdir(mode=0o700,exist_ok=True);value={'identity':{'agent':'stable-agent-'+rid},'workspace':str(source/'work')};(source/'note.txt').write_bytes(canonical(value)+b'\n');(source/'note.txt').chmod(0o600);(source/'memory.txt').write_bytes(b'historical '+str(source).encode());(source/'memory.txt').chmod(0o640);(source/'empty').mkdir(mode=0o750);(source/'empty').chmod(0o750)
        if number:
            from trasporto.inventory import physical_identity
            p['source']['roots'].append({'id':rid,'source_path':str(source),'identity_receipt_digest':physical_identity(source)});p['resources'].append({'id':rid+'-note','key':{'root_id':rid,'path':'note.txt'},'disposition':'non-db-base','required':True,'database_type':None,'agent_id':None,'provider_id':None})
        for name in ('memory.txt','empty'):p['resources'].append({'id':rid+'-'+name.replace('.','-'),'key':{'root_id':rid,'path':name},'disposition':'non-db-base','required':True,'database_type':None,'agent_id':None,'provider_id':None})
    if quarantine:
        import sqlite3
        state=Path(p['source']['roots'][0]['source_path']);directory=state/'state';directory.mkdir(mode=0o700);db=sqlite3.connect(directory/'openclaw-quarantine.sqlite');__import__('trasporto.quarantine',fromlist=['SCHEMA_SQL']);db.executescript(';'.join(__import__('trasporto.quarantine',fromlist=['SCHEMA_SQL']).SCHEMA_SQL.values())+'; PRAGMA user_version=2;');db.execute('INSERT INTO agent_integrity_verifications VALUES(?,?,?,?,?,?)',('/same/inode', '1','2','2026.10.5',123,1))
        if unresolved:db.execute('INSERT INTO quarantined_databases VALUES(?,?,?,?,?,?)',('/historical/retain 雪','agent','history retained',123,None,'prior-generation'))
        db.commit();db.close();(directory/'openclaw-quarantine.sqlite').chmod(0o600);p['resources'].extend([{'id':'state-parent','key':{'root_id':'state','path':'state'},'disposition':'non-db-base','required':True,'database_type':None,'agent_id':None,'provider_id':None},{'id':'quarantine','key':{'root_id':'state','path':'state/openclaw-quarantine.sqlite'},'disposition':'native-db','required':True,'database_type':'quarantine-schema2','agent_id':None,'provider_id':'trasporto-quarantine-sqlite-v1'}])
    cp['forbidden_roots']=[r['source_path'] for r in p['source']['roots']];return p,i,caps,cp

def fixture_at(root,root_count=2,quarantine=False,unresolved=False,external_links=False,*,total_seconds=60):
    from trasporto.capture import plan_capture,capture_layers
    from trasporto.capture_backends import OfficialCaptureBackend
    from trasporto.inventory import inventory
    from trasporto.layers import AgeBackend,seal_layers
    from trasporto.restore import RestoreExecutionContext,plan_restore,COMPONENTS
    from trasporto.git_restore import GitBackend,tool_metadata,CONFIG_POLICY,capture_repositories
    root=Path(root).resolve();p,i,caps,cp=inputs(root,root_count,quarantine,unresolved,total_seconds=total_seconds);ctx,store=execution(root,i,cp);i=inventory(p,binding=i['binding'],policy=cp);tool=Path(sys.executable).resolve();launcher=root/'fake-launcher';launcher.write_bytes(b'unit double, never executable')
    official=OfficialCaptureBackend(runtime=tool,launcher=launcher,runtime_sha256=_metadata(tool,128*1024*1024)['sha256'],launcher_sha256=_metadata(launcher,10000)['sha256'],release='2026.10.5',profile_name='unit-only',source_state=root/'source-state',config_path=root/'source-state/openclaw.json')
    receipt=root/'unit-capability';receipt.write_bytes(b'synthetic, not native evidence');caps[0].update(backend_code_sha256=official.code_sha256,environment_digest=official.environment_digest,platform_contract_digest=official.platform_contract_digest,capability_receipt={'path':receipt.name,**_metadata(receipt,10000)});cp['accepted_capability_digests']=[caps[0]['capability_receipt']['sha256']]
    qbackend=None
    if quarantine:
        from trasporto.quarantine import QuarantineCaptureBackend,PROVIDER_ID
        from trasporto.inventory import physical_identity
        source=root/'source-state/state/openclaw-quarantine.sqlite';qbackend=QuarantineCaptureBackend(trusted_source_root=source.parent,expected_root_identity=physical_identity(source.parent),expected_source_identity=physical_identity(source),release='2026.10.5',namespace_guard=ctx.namespace_guard);caps.append(dict(caps[0],provider_id=PROVIDER_ID,backend_code_sha256=qbackend.code_sha256,environment_digest=qbackend.environment_digest,platform_contract_digest=qbackend.platform_contract_digest,allowed_actions=['quarantine-capture','quarantine-verify','quarantine-restore'],approved_amendment_digest=cp['approved_amendment_digest']))
    providers={'official-openclaw-v1':official,'execution_context':ctx}
    if qbackend:providers[qbackend.provider_id]=qbackend
    def create(run):
        file=run.output_root/'archive.bin';file.write_bytes(b'unit archive audit only');return {'artifact':run.file(file),'create_receipt':run.write('receipts/archive-create.json',{'verified':True}),'created':{'archiveRoot':'bundle','assets':[{'kind':'state' if r['id']=='state' else 'workspace','sourcePath':r['source_path'],'archivePath':'bundle/payload-'+r['id']} for r in p['source']['roots']]}}
    def verify(a,run):return run.write('receipts/archive-verify.json',{'ok':True})
    def restore(a,run):
        import shutil
        run.audit_root.mkdir(mode=0o700)
        for asset in a['created']['assets']:
            directory=run.audit_root/asset['archivePath'];directory.parent.mkdir(parents=True,exist_ok=True);shutil.copytree(asset['sourcePath'],directory,copy_function=shutil.copy2)
        manifest={'schemaVersion':1,'runtimeVersion':'2026.10.5','archiveRoot':'bundle','assets':a['created']['assets'],'sqliteSnapshots':[],'externalSymbolicLinks':[]};(run.audit_root/'bundle/manifest.json').write_text(json.dumps(manifest));return run.write('receipts/archive-restore.json',{'ok':True})
    captureplan=plan_capture(p,i,capabilities=caps,policy=cp)
    with patch.object(official,'create_archive',side_effect=create),patch.object(official,'verify_archive',side_effect=verify),patch.object(official,'restore_archive_audit',side_effect=restore):result=capture_layers(captureplan,trusted_plan_digest=digest(captureplan),backends=providers)
    if external_links:
        links=root/'source-links';links.mkdir(mode=0o700);refs=links/'refs';refs.mkdir(mode=0o750);outside=root/'external-sentinel';outside.write_bytes(b'owned generated external target');outside.chmod(0o600);(refs/'absolute').symlink_to(outside);(refs/'relative').symlink_to('.');p['source']['roots'].append({'id':'links','source_path':str(links),'identity_receipt_digest':__import__('trasporto.inventory',fromlist=['physical_identity']).physical_identity(links)});p['resources'].append({'id':'typed-references','key':{'root_id':'links','path':'refs'},'disposition':'external','required':True,'database_type':None,'agent_id':None,'provider_id':None});i=inventory(p,binding=cp['binding'],policy=cp)
        if external_links==2:
            second=root/'external-sentinel-2';second.write_bytes(b'second owned external target');second.chmod(0o600);(refs/'absolute-2').symlink_to(second);i=inventory(p,binding=cp['binding'],policy=cp)
    env={'HOME':str(root),'TMPDIR':str(root),'PATH':os.defpath};git=GitBackend(tool,tool_sha256=tool_metadata(tool)['sha256'],environment=env,timeout=10,max_stdout_bytes=10**6,execution_context=ctx,scratch_parent=root,budgets=cp['budgets']);capture={'root':cp['output_root'],'manifest':result['manifest'],'trusted_sha256':result['manifest_sha256']};sp={'schema':'trasporto-source-supplement-policy-v1','binding':i['binding'],'capture_policy':cp,'output_root':str(root/'supplement-output'),'git_configuration_policy_digest':CONFIG_POLICY,'repositories':[]};supplement=capture_repositories(p,i,capture=capture,policy=sp,backend=git)
    key=root/'unit-key';key.write_bytes(b'unit-only-not-a-real-key');key.chmod(0o600);age=AgeBackend(tool,tool_sha256=_metadata(tool,128*1024*1024)['sha256'],environment=env,execution_context=ctx,identity=key,recipient_digest=digest('unit-recipient'))
    def fake_seal(source,destination,**kw):
        source=Path(source);destination=Path(destination);destination.write_bytes(b'unit-cipher:'+source.read_bytes());destination.chmod(0o600);return {'schema':1,'algorithm':'age-1.3.2-X25519','operation':kw['operation'],'generation':kw['generation'],'plan_digest':kw['plan_digest'],'plaintext':_metadata(source,10**7),'ciphertext':_metadata(destination,10**7)}
    with patch('trasporto.transport.seal_file',side_effect=fake_seal):sealed=seal_layers(capture,supplement,policy={'schema':'trasporto-seal-policy-v1','binding':i['binding'],'capture_policy':cp,'output_root':str(root/'encrypted'),'recipient':'unit-recipient','chunk_bytes':10000,'max_ciphertext_bytes':100000},backend=age)
    scratch=root/'scratch';scratch.mkdir(mode=0o700);floor={'schema':'trasporto-deployment-floor-v1','deployment_lower_bound_bytes':64};fs=digest({'device':root.stat().st_dev});b=cp['budgets'];rb={'total_seconds':total_seconds,'command_seconds':10,'max_command_stdout':b['max_command_bytes'],'max_command_stderr':0,'max_entries':b['max_entries'],'max_depth':b['max_depth'],'max_payload_bytes':b['max_artifact_bytes'],'max_plaintext_bytes':b['max_source_bytes'],'max_output_bytes':b['max_artifact_bytes'],'max_memory_bytes':b['max_memory_bytes'],'max_scratch_bytes':b['max_scratch_bytes'],'max_rows':b['max_rows'],'max_row_bytes':b['max_row_bytes'],'max_database_pages':b['max_database_pages'],'busy_timeout_ms':b['busy_timeout_ms'],'pages_per_step':b['pages_per_step'],'max_steps':b['max_steps'],'max_page_work':b['max_page_work'],'max_age_seconds':3600,'max_clock_skew_seconds':30,'concurrency':1}
    policy={'schema':'trasporto-restore-policy-v1','binding':i['binding'],'now':cp['now'],'expires_at':cp['expires_at'],'trusted_transfer_digest':digest(sealed['manifest']),'trusted_transfer_file_sha256':sealed['manifest_sha256'],'trusted_capture_set_sha256':result['manifest_sha256'],'recipient_digest':digest('unit-recipient'),'trusted_receipts':sealed['trusted_receipts'],'accepted_capability_digests':cp['accepted_capability_digests'],'accepted_compatibility_digests':[],'approved_amendment_digest':cp['approved_amendment_digest'],'allowed_releases':['2026.10.5'],'input_root':str(root/'encrypted'),'output_root':str(root/'restored'),'scratch_parent':str(scratch),'forbidden_roots':cp['forbidden_roots'],'root_map':[{'root_id':r['id'],'staging_relative':r['id'],'formal_path_digest':digest('formal-'+r['id'])} for r in p['source']['roots']],'external_links':[__import__('trasporto.restore',fromlist=['_link_vector'])._link_vector(e,links) for layer in sealed['restore_input']['layers'] if layer['document']['kind']=='external-links' for e in layer['document']['entries'] if e['kind']=='symlink'] if external_links else [],'budgets':rb,'space_stages':[{'filesystem_identity_digest':fs,**{k:2*1024**3 for k in COMPONENTS},'observed_owned_bytes':0,'observed_free_bytes':40*1024**3}],'deployment_lower_bound_bytes':64,'deployment_floor_policy_digest':digest(floor),'git_configuration_policy_digest':CONFIG_POLICY,'projection':'clear-cache-v1' if quarantine else 'raw-audit-only','execution_scope':'offline-generated-only'}
    rc=RestoreExecutionContext(capture_context=ctx,expected_floor_policy=floor,free_space_reader=lambda:{fs:40*1024**3},namespace_guard=lambda *x:None,capture_policy=cp)
    plan=plan_restore(p,sealed['restore_input'],inventory=i,policy=policy)
    return {'profile':p,'inventory':i,'manifest':sealed['restore_input'],'policy':policy,'plan':plan,'backends':{**{k:v for k,v in providers.items() if k in {e['provider_id'] for e in plan['inputs']['manifest']['native_generation']['document']['entries']}},'execution_context':rc,'age-native-v1':age},'context':ctx,'store':store,'root':root,'scratch':scratch,'key':key}
