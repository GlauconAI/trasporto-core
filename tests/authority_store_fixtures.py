"""Generic generated data only; expected hashes use the shared canonical primitive."""
import copy
import datetime as dt
from contextlib import contextmanager, ExitStack
from trasporto.integrity import digest

NOW = dt.datetime(2030, 1, 1, 12, tzinfo=dt.timezone.utc)
KINDS = ('genesis', 'freeze', 'release', 'issue', 'observe-activation',
         'hard-accept', 'renew', 'revoke', 'fail')
REQUIRED = {'genesis': [], 'freeze': ['environment', 'prestage'],
            'release': ['source-writers', 'target-writers'],
            'issue': ['source-writers', 'target-writers', 'environment', 'prestage'],
            'observe-activation': ['source-writers', 'target-writers'],
            'hard-accept': ['source-writers', 'target-writers', 'hard-acceptance'],
            'renew': ['source-writers', 'target-writers', 'environment', 'prestage'],
            'revoke': [], 'fail': []}

def seal(value, field):
    value[field] = digest({k: v for k, v in value.items() if k != field})
    return value

def stamp(now=NOW):
    return now.astimezone(dt.timezone.utc).isoformat()

def requirements(kinds):
    return seal({'schema': 2, 'writer_classes': ['process', 'scheduled'],
                 'target_class_counts': {'process': 1, 'scheduled': 3},
                 'hard_checks': ['data', 'control'],
                 'rules': [{'kind': k, 'producers': ['probe'], 'max_age_seconds': 300,
                            'min_observation_seconds': 60 if k == 'hard-acceptance' else 0}
                           for k in kinds]}, 'requirements_digest')

def operation():
    return {'id': 'move-1', 'source': 'host-a', 'target': 'host-b',
            'parent_generation': digest('old'), 'target_generation': digest('new'),
            'plan_digest': digest('plan'), 'release_digest': None,
            'environment_digest': digest('environment'), 'prestage_digest': digest('prestage'),
            'source_identity_digest': digest('identity-a'), 'host_identity_digest': digest('identity-b'),
            'executable': '/opt/example/bin/openclaw', 'executable_digest': digest('binary'),
            'command_kind': 'gateway-start',
            'argv_digest': digest(['/opt/example/bin/openclaw', 'gateway', 'start'])}

def initial_state(target_role='PREPARED_OFFLINE'):
    return {'epoch': 1, 'phase': 'ACTIVE', 'active_host': 'host-a',
            'active_generation': digest('old'), 'active_permit_digest': None,
            'hosts': [{'id': 'host-a', 'role': 'ACTIVE_WRITER'},
                      {'id': 'host-b', 'role': target_role}], 'operation': None,
            'automatic_failover_allowed': False, 'automatic_rollback_allowed': False}

def checkpoint(registry):
    event = registry['events'][-1]
    return {'registry_id': registry['registry_id'], 'epoch': event['state']['epoch'],
            'sequence': len(registry['events']), 'head_hash': event['event_hash'],
            'snapshot_digest': registry['registry_digest']}

def policy(registry):
    return seal({'schema': 2, 'trusted_checkpoint': checkpoint(registry) if registry else None,
                 'authorized_principals': ['operator'], 'max_authorization_seconds': 300,
                 'permit_policy': {'schema': 2, 'max_lifetime_seconds': 600,
                                   'allowed_command_kinds': ['gateway-start']},
                 'hard_window_seconds': 60,
                 'evidence_requirements': {k: requirements(REQUIRED[k]) for k in KINDS}}, 'policy_digest')

def binding(registry=None, action=None):
    op = action['operation'] if action and action['kind'] == 'freeze' else operation()
    if registry and (not action or action['kind'] != 'freeze'):
        op = registry['events'][-1]['state']['operation']
    return {'registry_id': registry['registry_id'] if registry else 'registry-1',
            'operation': op['id'], 'source': op['source'], 'target': op['target'],
            'parent_generation': op['parent_generation'], 'target_generation': op['target_generation'],
            'plan_digest': op['plan_digest'], 'epoch': 2,
            'source_identity_digest': op['source_identity_digest'],
            'host_identity_digest': op['host_identity_digest'],
            'predecessor_snapshot_digest': registry['registry_digest'] if registry else '0'*64,
            'action_digest': digest(action or {'schema': 2, 'kind': 'release'})}

def evidence(kind, bound, *, target_count=0, now=NOW):
    source = kind == 'source-writers'
    result = {'writer_count': 0 if source else target_count,
              'classes': {'process': 0, 'scheduled': 0} if source or target_count == 0
              else {'process': 1, 'scheduled': 3}}
    if kind == 'environment': result = {'environment_digest': digest('environment')}
    if kind == 'prestage': result = {'prestage_digest': digest('prestage')}
    if kind == 'hard-acceptance': result = {'checks': {'data': True, 'control': True}}
    return seal({'schema': 2, 'kind': kind, 'producer': 'probe', 'binding': copy.deepcopy(bound),
                 'host': bound['source' if source else 'target'],
                 'physical_identity_digest': bound['source_identity_digest' if source else 'host_identity_digest'],
                 'observed_from': stamp(now-dt.timedelta(seconds=60)), 'observed_until': stamp(now),
                 'raw_result_digest': digest('raw-generated-result'), 'result': result}, 'evidence_digest')

def inputs(registry, action, now=NOW):
    pol = policy(registry)
    kinds = REQUIRED.get(action['kind'], [])
    bound = binding(registry, action) if kinds else None
    phase = registry['events'][-1]['state']['phase'] if registry else None
    target_count = int(action['kind'] in ('observe-activation', 'hard-accept') or
                       action['kind'] == 'renew' and phase != 'PERMIT_ISSUED')
    records = sorted([evidence(k, bound, target_count=target_count, now=now) for k in kinds], key=lambda x: x['kind'])
    state = registry['events'][-1]['state'] if registry else None
    op = action.get('operation') if action['kind'] == 'freeze' else state['operation'] if state else None
    epoch = state['epoch'] + 1 if action['kind'] == 'freeze' else state['epoch'] if state else 1
    if bound: bound['epoch'] = epoch
    for record in records:
        record['binding']['epoch'] = epoch; seal(record, 'evidence_digest')
    auth = seal({'schema': 2, 'authorization_id': 'approval', 'principal': 'operator',
                 'registry_id': registry['registry_id'] if registry else action['registry_id'],
                 'operation': op['id'] if op else None, 'epoch': epoch,
                 'predecessor_snapshot_digest': registry['registry_digest'] if registry else '0'*64,
                 'action_digest': digest(action), 'evidence_set_digest': digest(records),
                 'policy_digest': pol['policy_digest'], 'issued_at': stamp(now),
                 'expires_at': stamp(now+dt.timedelta(seconds=120))}, 'authorization_digest')
    return {'evidence': records, 'authorization': auth, 'policy': pol, 'now': now}

def propose(registry, action, now=NOW):
    from trasporto.authority_events import propose_event
    return propose_event(registry, action, **inputs(registry, action, now))

def history(phase='PERMIT_ISSUED', target_role='PREPARED_OFFLINE'):
    actions = [{'schema': 2, 'kind': 'genesis', 'registry_id': 'registry-1',
                'initial_state': initial_state(target_role)},
               {'schema': 2, 'kind': 'freeze', 'operation': operation()},
               {'schema': 2, 'kind': 'release'},
               {'schema': 2, 'kind': 'issue', 'issued_at': stamp(),
                'expires_at': stamp(NOW+dt.timedelta(seconds=300))},
               {'schema': 2, 'kind': 'observe-activation'},
               {'schema': 2, 'kind': 'hard-accept'}]
    count = {'GENESIS': 1, 'FREEZING': 2, 'RELEASED': 3, 'PERMIT_ISSUED': 4, 'VERIFYING': 5, 'ACTIVE': 6}[phase]
    result=[]; registry=None
    for action in actions[:count]:
        p=propose(registry, action); result.append(p); registry=p['registry']
    return result

# Test-only discovery trap; real datetime types remain intact for exact-type APIs.

@contextmanager
def no_discovery():
    import sys
    from unittest.mock import patch
    targets=('builtins.open','io.open','os.open','os.fdopen','os.read','os.write',
             'os.stat','os.lstat','os.fstat','os.scandir','os.listdir','os.access',
             'os.readlink','os.getenv','os.getcwd','os.getcwdb','os.getuid','os.getpid','os.uname',
             'os.mkdir','os.makedirs','os.rmdir','os.unlink','os.remove','os.rename','os.replace',
             'os.urandom','os.path.expanduser','os.system','os.popen','os.fork',
             'os.posix_spawn','os.posix_spawnp','os.execv','os.execve','os.spawnv','os.spawnve',
             'subprocess.run','subprocess.Popen','subprocess.call',
             'subprocess.check_call','subprocess.check_output',
             'socket.socket','socket.create_connection','socket.getaddrinfo','socket.gethostname',
             'http.client.HTTPConnection.connect','http.client.HTTPSConnection.connect',
             'urllib.request.urlopen','time.time','time.time_ns','time.monotonic',
             'time.monotonic_ns','time.perf_counter','time.sleep')
    previous=sys.getprofile()
    def clock(frame,event,arg):
        if event=='c_call' and getattr(arg,'__name__',None) in ('now','utcnow','today'):
            owner=getattr(arg,'__self__',None)
            if owner is dt.datetime or owner is dt.date:raise AssertionError('clock discovery')
    with ExitStack() as stack:
        for target in targets:stack.enter_context(patch(target,side_effect=AssertionError('discovery: '+target)))
        sys.setprofile(clock)
        try:yield
        finally:sys.setprofile(previous)
