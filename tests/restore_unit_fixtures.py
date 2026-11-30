"""Synthetic unit-only provider doubles; not native interoperability evidence."""
import copy,hashlib,json,os,sys
from pathlib import Path
from unittest.mock import patch
from capture_fixtures import inputs,execution
from trasporto.integrity import canonical,digest
from trasporto.transport import _metadata


def fixture_at(root):
    from trasporto.capture import plan_capture,capture_layers
    from trasporto.capture_backends import OfficialCaptureBackend
    from trasporto.inventory import inventory
    from trasporto.layers import AgeBackend,seal_layers
    from trasporto.restore import RestoreExecutionContext,plan_restore,COMPONENTS
    from trasporto.git_restore import GitBackend,tool_metadata,CONFIG_POLICY,capture_repositories
    root=Path(root).resolve();p,i,caps,cp=inputs(root);ctx,store=execution(root,i,cp);i=inventory(p,binding=i['binding'],policy=cp);tool=Path(sys.executable).resolve();launcher=root/'fake-launcher';launcher.write_bytes(b'unit double, never executable')
    official=OfficialCaptureBackend(runtime=tool,launcher=launcher,runtime_sha256=_metadata(tool,128*1024*1024)['sha256'],launcher_sha256=_metadata(launcher,10000)['sha256'],release='2026.10.5',profile_name='unit-only',source_state=root/'source-state',config_path=root/'source-state/openclaw.json')
    receipt=root/'unit-capability';receipt.write_bytes(b'synthetic, not native evidence');caps[0].update(backend_code_sha256=official.code_sha256,environment_digest=official.environment_digest,platform_contract_digest=official.platform_contract_digest,capability_receipt={'path':receipt.name,**_metadata(receipt,10000)});cp['accepted_capability_digests']=[caps[0]['capability_receipt']['sha256']]
    def create(run):
        file=run.output_root/'archive.bin';file.write_bytes(b'unit archive audit only');return {'artifact':run.file(file),'create_receipt':run.write('receipts/archive-create.json',{'verified':True}),'created':{'archiveRoot':'bundle','assets':[{'kind':'state','sourcePath':str(root/'source-state'),'archivePath':'bundle/payload'}]}}
    def verify(a,run):return run.write('receipts/archive-verify.json',{'ok':True})
    def restore(a,run):
        run.audit_root.mkdir(mode=0o700);directory=run.audit_root/'bundle/payload';directory.mkdir(parents=True);path=directory/'note.txt';path.write_bytes((root/'source-state/note.txt').read_bytes());path.chmod(0o600)
        manifest={'schemaVersion':1,'runtimeVersion':'2026.10.5','archiveRoot':'bundle','assets':a['created']['assets'],'sqliteSnapshots':[],'externalSymbolicLinks':[]};(run.audit_root/'bundle/manifest.json').write_text(json.dumps(manifest));return run.write('receipts/archive-restore.json',{'ok':True})
    captureplan=plan_capture(p,i,capabilities=caps,policy=cp)
    with patch.object(official,'create_archive',side_effect=create),patch.object(official,'verify_archive',side_effect=verify),patch.object(official,'restore_archive_audit',side_effect=restore):result=capture_layers(captureplan,trusted_plan_digest=digest(captureplan),backends={'official-openclaw-v1':official,'execution_context':ctx})
    env={'HOME':str(root),'TMPDIR':str(root),'PATH':os.defpath};git=GitBackend(tool,tool_sha256=tool_metadata(tool)['sha256'],environment=env,timeout=10,max_stdout_bytes=10**6,execution_context=ctx,scratch_parent=root,budgets=cp['budgets']);capture={'root':cp['output_root'],'manifest':result['manifest'],'trusted_sha256':result['manifest_sha256']};sp={'schema':'trasporto-source-supplement-policy-v1','binding':i['binding'],'capture_policy':cp,'output_root':str(root/'supplement-output'),'git_configuration_policy_digest':CONFIG_POLICY,'repositories':[]};supplement=capture_repositories(p,i,capture=capture,policy=sp,backend=git)
    key=root/'unit-key';key.write_bytes(b'unit-only-not-a-real-key');key.chmod(0o600);age=AgeBackend(tool,tool_sha256=_metadata(tool,128*1024*1024)['sha256'],environment=env,execution_context=ctx,identity=key,recipient_digest=digest('unit-recipient'))
    def fake_seal(source,destination,**kw):
        source=Path(source);destination=Path(destination);destination.write_bytes(b'unit-cipher:'+source.read_bytes());destination.chmod(0o600);return {'schema':1,'algorithm':'age-1.3.2-X25519','operation':kw['operation'],'generation':kw['generation'],'plan_digest':kw['plan_digest'],'plaintext':_metadata(source,10**7),'ciphertext':_metadata(destination,10**7)}
    with patch('trasporto.transport.seal_file',side_effect=fake_seal):sealed=seal_layers(capture,supplement,policy={'schema':'trasporto-seal-policy-v1','binding':i['binding'],'capture_policy':cp,'output_root':str(root/'encrypted'),'recipient':'unit-recipient','chunk_bytes':10000,'max_ciphertext_bytes':100000},backend=age)
    scratch=root/'scratch';scratch.mkdir(mode=0o700);floor={'schema':'trasporto-deployment-floor-v1','deployment_lower_bound_bytes':64};fs=digest({'device':root.stat().st_dev});b=cp['budgets'];rb={'total_seconds':60,'command_seconds':10,'max_command_stdout':b['max_command_bytes'],'max_command_stderr':0,'max_entries':b['max_entries'],'max_depth':b['max_depth'],'max_payload_bytes':b['max_artifact_bytes'],'max_plaintext_bytes':b['max_source_bytes'],'max_output_bytes':b['max_artifact_bytes'],'max_memory_bytes':b['max_memory_bytes'],'max_scratch_bytes':b['max_scratch_bytes'],'max_rows':b['max_rows'],'max_row_bytes':b['max_row_bytes'],'max_database_pages':b['max_database_pages'],'busy_timeout_ms':b['busy_timeout_ms'],'pages_per_step':b['pages_per_step'],'max_steps':b['max_steps'],'max_page_work':b['max_page_work'],'max_age_seconds':3600,'max_clock_skew_seconds':30,'concurrency':1}
    policy={'schema':'trasporto-restore-policy-v1','binding':i['binding'],'now':cp['now'],'expires_at':cp['expires_at'],'trusted_transfer_digest':digest(sealed['manifest']),'trusted_transfer_file_sha256':sealed['manifest_sha256'],'trusted_capture_set_sha256':result['manifest_sha256'],'recipient_digest':digest('unit-recipient'),'trusted_receipts':sealed['trusted_receipts'],'accepted_capability_digests':cp['accepted_capability_digests'],'accepted_compatibility_digests':[],'approved_amendment_digest':cp['approved_amendment_digest'],'allowed_releases':['2026.10.5'],'input_root':str(root/'encrypted'),'output_root':str(root/'restored'),'scratch_parent':str(scratch),'forbidden_roots':cp['forbidden_roots'],'root_map':[{'root_id':'state','staging_relative':'state','formal_path_digest':digest('formal')}],'external_links':[],'budgets':rb,'space_stages':[{'filesystem_identity_digest':fs,**{k:2*1024**3 for k in COMPONENTS},'observed_owned_bytes':0,'observed_free_bytes':40*1024**3}],'deployment_lower_bound_bytes':64,'deployment_floor_policy_digest':digest(floor),'git_configuration_policy_digest':CONFIG_POLICY,'projection':'raw-audit-only','execution_scope':'offline-generated-only'}
    rc=RestoreExecutionContext(capture_context=ctx,expected_floor_policy=floor,free_space_reader=lambda:{fs:40*1024**3},namespace_guard=lambda *x:None,capture_policy=cp)
    plan=plan_restore(p,sealed['restore_input'],inventory=i,policy=policy)
    return {'profile':p,'inventory':i,'manifest':sealed['restore_input'],'policy':policy,'plan':plan,'backends':{'execution_context':rc,'age-native-v1':age},'context':ctx,'store':store,'root':root,'scratch':scratch,'key':key}

def fake_unseal(source,destination,**kw):
    data=Path(source).read_bytes()
    if not data.startswith(b'unit-cipher:'):raise ValueError('bad unit ciphertext')
    Path(destination).write_bytes(data[len(b'unit-cipher:'):]);Path(destination).chmod(0o600)


def projection_fixture(root):
    from capture_fixtures import quarantine_fixture
    from trasporto.quarantine import QuarantineCaptureBackend,SCHEMA_CONTRACT
    from trasporto.inventory import physical_identity
    from trasporto.restore import ProjectionExecutionContext
    import trasporto.quarantine as module
    root=Path(root).resolve();raw,decisions,cache,_=quarantine_fixture(root/'raw');p,inv,caps,cp=inputs(root);ctx,store=execution(root,inv,cp);backend=QuarantineCaptureBackend(trusted_source_root=raw.parent,expected_root_identity=physical_identity(raw.parent),expected_source_identity=physical_identity(raw),release='2026.10.5',namespace_guard=ctx.namespace_guard);descriptor={'path':raw.name,**_metadata(raw,10**7)};context={'schema':'trasporto-projection-context-v1','binding':inv['binding'],'raw_generation_sha256':'a'*64,'raw_artifact':descriptor,'raw_restore':descriptor,'provider_id':backend.provider_id,'schema_contract_digest':SCHEMA_CONTRACT,'provider_policy_digest':digest(cp),'transform_id':'trasporto-quarantine-runtime-projection-v1','transform_code_sha256':_metadata(Path(module.__file__).resolve(),8*1024*1024)['sha256'],'transform_policy_digest':digest({'schema':'trasporto-quarantine-clear-cache-policy-v1','statement':'DELETE FROM agent_integrity_verifications','amendment_digest':cp['approved_amendment_digest']}),'target_identity_digest':inv['binding']['target_identity_digest'],'formal_roots_digest':'b'*64,'physical_database_identity_digest':physical_identity(raw),'observed':{'start':cp['now'],'end':cp['now']}};backend.projection_context=ProjectionExecutionContext(capture_context=ctx,capture_policy=cp,expected_context=context,budgets=cp['budgets']);return raw,decisions,cache,backend,context,cp
