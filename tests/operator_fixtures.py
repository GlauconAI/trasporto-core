"""Generated raw guard data; no transport or runtime authority."""
import copy
import datetime as dt
from trasporto.integrity import digest
import authority_store_fixtures as f

def seal(value,field):return f.seal(value,field)

def case():
    identity=seal({'schema':'trasporto-darwin-identity-v1','platform_uuid_digest':digest('fixture-uuid'),
                   'home_digest':digest('fixture-home'),'system_paths_digest':digest({})},'identity_digest')
    tools=[{'id':name,'path':'/opt/fixture/'+name,'sha256':digest(name)}
           for name in ('guard','node','app','python')]
    argv=['/opt/fixture/node','/opt/fixture/app','gateway','--port','18789']
    op=f.operation();op.update(executable=argv[0],executable_digest=digest('node'),argv_digest=digest(argv),
                              host_identity_digest=identity['identity_digest'])
    actions=[{'schema':2,'kind':'genesis','registry_id':'registry-1','initial_state':f.initial_state()},
             {'schema':2,'kind':'freeze','operation':op},{'schema':2,'kind':'release'},
             {'schema':2,'kind':'issue','issued_at':f.stamp(),'expires_at':f.stamp(f.NOW+dt.timedelta(seconds=300))}]
    history=[];reg=None
    for action in actions:
        proposal=f.propose(reg,action);history.append(proposal);reg=proposal['registry']
    permit=history[-1]['permit'];state=reg['events'][-1]['state'];cp=f.checkpoint(reg)
    launch={k:permit[k] for k in ('registry_id','operation','generation','plan_digest','host','host_identity_digest','executable','executable_digest','command_kind')}
    launch.update(argv=argv,gate={'schema':2,'registry_id':reg['registry_id'],'epoch':state['epoch'],'phase':state['phase'],
                                 'operation':op['id'],'generation':op['target_generation'],'permit_digest':permit['permit_digest']})
    service={'schema':'trasporto-service-binding-v1','program_arguments':['/opt/fixture/guard',*argv],
             'working_directory':'/opt/fixture','environment_digest':digest({})}
    caps={'schema':'trasporto-guard-capabilities-v1','platform':'darwin','official_version':'2026.10.5',
          'help_digest':digest('checked-fixture-help'),'service_prefix_argv':[],'required_tool_ids':['guard','node','app','python'],
          'guard_tool_id':'guard','runtime_tool_id':'node','application_tool_id':'app','validator_tool_id':'python','lifecycle_execution':False}
    policy=seal({'schema':'trasporto-guard-policy-v1','authority_peer':'fixture-peer','store_identity_digest':digest('fixture-store'),
          'capabilities_digest':digest(caps),'max_request_seconds':60,'max_control_age_seconds':30,'max_probe_age_seconds':30,
          'clock_skew_seconds':0,'evidence_requirements':f.requirements(['source-writers','target-writers'])},'policy_digest')
    inputs={'schema':'trasporto-guard-inputs-v1','launch_request':launch,'expected_checkpoint':cp,
            'permit_digest':permit['permit_digest'],'authorization_digest':permit['authorization_digest'],
            'package':{'schema':'trasporto-package-v1','distribution':'trasporto-core','version':'0.1.0a5','artifact_sha256':digest('fixture-wheel')},
            'tools':tools,'identity':identity,'service':service}
    bound={'registry_id':reg['registry_id'],'operation':op['id'],'source':op['source'],'target':op['target'],
           **{k:op[k] for k in ('parent_generation','target_generation','plan_digest','source_identity_digest','host_identity_digest')},
           'epoch':state['epoch'],**{k:permit[k] for k in ('predecessor_snapshot_digest','action_digest')}}
    writers=[f.evidence(k,bound) for k in ('source-writers','target-writers')]
    for record in writers:
        record['observed_from']=f.stamp();seal(record,'evidence_digest')
    observation=seal({'schema':'trasporto-host-observation-v1',**{k:copy.deepcopy(inputs[k]) for k in ('identity','package','tools','service')},
                     'official_version':caps['official_version'],'observed_at':f.stamp(),
                     'raw_result_digest':digest('fixture-measurements'),'writer_evidence':writers},'observation_digest')
    return copy.deepcopy({'inputs':inputs,'capabilities':caps,'policy':policy,'registry':reg,'permit':permit,
            'permit_policy':f.policy(reg)['permit_policy'],'observation':observation,'now':f.NOW,
            'requested_at':f.stamp(),'expires_at':f.stamp(f.NOW+dt.timedelta(seconds=60)),
            'challenge':digest('fixture-challenge'),'history':history})

def record_for(request,plan,*,checkpoint=None):
    return {'schema':'trasporto-current-checkpoint-v1','challenge':request['challenge'],
            'operation_id':request['operation_id'],'target_identity_digest':request['target_identity_digest'],
            'checkpoint':copy.deepcopy(checkpoint or plan['inputs']['expected_checkpoint']),
            'observed_at':request['requested_at'],'expires_at':request['expires_at'],
            'authority_peer':plan['policy']['authority_peer'],'transport_receipt_digest':digest('fixture-transport')}
