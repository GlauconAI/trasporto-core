"""Fixed generic synthetic data, never an authority issuer or deployment source."""
import copy
import datetime as dt
from trasporto.integrity import digest

NOW=dt.datetime(2030,1,1,12,tzinfo=dt.timezone.utc)
POLICY={'schema':1,'max_lifetime_seconds':600,'allowed_command_kinds':['gateway-start']}

def rehash(registry):
    previous='0'*64
    for number,event in enumerate(registry['events'],1):
        event['sequence']=number;event['previous_hash']=previous
        event['event_hash']=digest({'registry_id':registry['registry_id'],'sequence':number,'previous_hash':previous,'state':event['state']})
        previous=event['event_hash']
    registry['registry_digest']=digest({k:v for k,v in registry.items() if k!='registry_digest'})
    return registry

def checkpoint(registry,sequence=None):
    sequence=len(registry['events']) if sequence is None else sequence
    events=registry['events'][:sequence]
    return {'registry_id':registry['registry_id'],'epoch':events[-1]['state']['epoch'],'sequence':sequence,
            'head_hash':events[-1]['event_hash'],'snapshot_digest':digest({'schema':1,'registry_id':registry['registry_id'],'events':events})}

def fixture(phase='PERMIT_ISSUED'):
    op={'id':'move-1','source':'host-a','target':'host-b','parent_generation':digest('generation-a'),
        'target_generation':digest('generation-b'),'plan_digest':digest('plan'),'release_digest':None,
        'environment_digest':digest('environment'),'prestage_digest':digest('prestage'),
        'host_identity_digest':digest('identity-b'),'executable':'/opt/example/bin/openclaw',
        'executable_digest':digest('binary'),'command_kind':'gateway-start',
        'argv_digest':digest(['/opt/example/bin/openclaw','gateway','start'])}
    state={'epoch':1,'phase':'ACTIVE','active_host':'host-a','active_generation':op['parent_generation'],
           'active_permit_digest':None,'hosts':[{'id':'host-a','role':'ACTIVE_WRITER'},{'id':'host-b','role':'PREPARED_OFFLINE'}],
           'operation':None,'automatic_failover_allowed':False,'automatic_rollback_allowed':False}
    states=[copy.deepcopy(state)]
    state.update(epoch=2,phase='FREEZING',operation=copy.deepcopy(op));states.append(copy.deepcopy(state))
    op['release_digest']=digest('release');state['operation']=copy.deepcopy(op)
    state.update(phase='RELEASED',active_host=None,active_generation=None)
    state['hosts']=[{'id':'host-a','role':'RELEASED'},{'id':'host-b','role':'RECOVERY_TARGET'}];states.append(copy.deepcopy(state))
    permit={'schema':1,'registry_id':'registry-1','operation':op['id'],'epoch':2,'host':op['target'],'generation':op['target_generation'],
            **{k:op[k] for k in ('plan_digest','release_digest','environment_digest','prestage_digest','host_identity_digest','executable','executable_digest','command_kind','argv_digest')},
            'issued_at':'2030-01-01T11:59:00+00:00','expires_at':'2030-01-01T12:05:00+00:00'}
    permit['permit_digest']=digest(permit)
    state.update(phase='PERMIT_ISSUED',active_permit_digest=permit['permit_digest']);states.append(copy.deepcopy(state))
    state.update(phase='VERIFYING',active_host=op['target'],active_generation=op['target_generation'])
    state['hosts'][1]['role']='ACTIVE_WRITER';states.append(copy.deepcopy(state))
    state['phase']='ACTIVE';states.append(copy.deepcopy(state))
    index={'GENESIS':1,'FREEZING':2,'RELEASED':3,'PERMIT_ISSUED':4,'VERIFYING':5,'ACTIVE':6}[phase]
    registry=rehash({'schema':1,'registry_id':'registry-1','events':[{'state':s} for s in states[:index]]})
    gate={'schema':1,'registry_id':'registry-1','epoch':2,'phase':states[index-1]['phase'],'operation':op['id'],
          'generation':op['target_generation'],'permit_digest':permit['permit_digest']}
    request={'registry_id':'registry-1','operation':op['id'],'generation':op['target_generation'],'plan_digest':op['plan_digest'],
             'host':op['target'],'host_identity_digest':op['host_identity_digest'],'executable':op['executable'],
             'executable_digest':op['executable_digest'],'command_kind':op['command_kind'],
             'argv':[op['executable'],'gateway','start'],'gate':gate}
    return registry,permit,request,checkpoint(registry)
