"""Explicit offline CLI; only the opt-in generated lab executes backup tools."""
import argparse
from contextlib import closing
import hashlib
import json
import sqlite3
import sys
from pathlib import Path
from . import __version__, readiness
from .integrity import SafeError,canonical,digest,exclusive_json,fresh_directory,read_json,safe_path
from .profiles import validate_profile,discover_agents
from .plans import make_plan,verify_plan,write_plan
from .openclaw import command_plan,ACTIONS

class Parser(argparse.ArgumentParser):
    def error(self,message):
        self.exit(2,'error: invalid command arguments; use --help\n')

def _parser():
    parser=Parser(description='Trasporto offline alpha: synthetic demo and explicit generated official lab; commands adapter is PLAN ONLY. Service/Channel/multi-host acceptance remains pending.')
    parser.add_argument('--json',action='store_true',help='machine-readable concise results')
    commands=parser.add_subparsers(dest='command',required=True)
    def add(name,help):
        p=commands.add_parser(name,help=help,description=help);p.add_argument('--json',action='store_true',default=argparse.SUPPRESS);return p
    p=add('check-handoff','offline two-host evidence review only; not launch authorization')
    group=p.add_mutually_exclusive_group(required=True)
    group.add_argument('--example',action='store_true')
    group.add_argument('--evidence')
    p.add_argument('--phase',choices=readiness.PHASES)
    add('version','show alpha version')
    add('authority-demo','fixed in-memory synthetic read-only authority verification; no inputs or execution')
    p=add('validate-profile','validate explicit private deployment JSON');p.add_argument('--profile',required=True)
    p=add('plan','write immutable private metadata plan to a fresh absolute output directory')
    p.add_argument('--profile',required=True);p.add_argument('--operation',required=True);p.add_argument('--output',required=True)
    p=add('verify-plan','verify plan using a separately trusted operator SHA-256 digest')
    p.add_argument('--plan',required=True);p.add_argument('--trusted-digest',required=True)
    p=add('commands','emit official argv only; does not execute, stop, start or install anything')
    p.add_argument('--profile',required=True);p.add_argument('--action',required=True,choices=ACTIONS)
    p.add_argument('--executable',required=True);p.add_argument('--openclaw-profile',required=True)
    p.add_argument('--archive');p.add_argument('--restore-target');p.add_argument('--wrapper');p.add_argument('--runtime-path');p.add_argument('--port',type=int)
    p=add('demo','generated synthetic SQLite/workspace round-trip only; no HOME or OpenClaw reads')
    p.add_argument('--output',required=True);p.add_argument('--agents',type=int,default=2)
    p=add('lab','generated isolated official backup and age lab ONLY; never services or live inputs')
    p.add_argument('--output',required=True)
    p.add_argument('--openclaw-executable',required=True);p.add_argument('--age-executable',required=True);p.add_argument('--age-keygen-executable',required=True)
    p.add_argument('--node-executable',help='optional explicit physical Node runtime for an OpenClaw script launcher')
    p=add('check-release','scan tracked public allowlist; optional fresh local export, never network/push')
    p.add_argument('--repository',required=True);p.add_argument('--output')
    return parser

def demo(output,agents):
    """Generate every byte locally. Only this function opens a generated SQLite DB."""
    if type(agents) is not int or not 1<=agents<=100:raise SafeError('demo agent count must be 1 through 100')
    output=fresh_directory(output)
    fixture=output/'synthetic-source';fixture.mkdir(mode=0o700)
    state=fixture/'state';state.mkdir(mode=0o700)
    workspace=fixture/'workspace';workspace.mkdir(mode=0o700)
    config={'agents':{'entries':{f'worker-{i+1}':{} for i in range(agents)}},'synthetic':True}
    exclusive_json(state/'openclaw.json',config)
    database=state/'fixture.sqlite'
    with closing(sqlite3.connect(database)) as db:
        with db:
            db.execute('CREATE TABLE synthetic (id INTEGER PRIMARY KEY, value TEXT NOT NULL)')
            db.executemany('INSERT INTO synthetic(value) VALUES (?)',[(f'generated fixture {i+1}',) for i in range(agents)])
    database.chmod(0o600)
    for name in discover_agents(config):
        home=workspace/name;home.mkdir(mode=0o700)
        (home/'note 空.txt').write_bytes(f'Synthetic workspace for {name}\n'.encode())
        (home/'note 空.txt').chmod(0o600)
    profile={'schema':1,'machine_id':'operator-a',
             'source':{'machine_id':'host-a','state_root':str(state),'workspace_root':str(workspace),'openclaw_version':'2026.10.5'},
             'target':{'machine_id':'host-b','state_root':str(output/'target-state'),'workspace_root':str(output/'target-workspace'),'openclaw_version':'2026.10.5'},
             'staging_root':str(output/'staging'),
             'resources':[{'id':'config','root':'state','path':'openclaw.json','policy':'include','required':True},
                          {'id':'database','root':'state','path':'fixture.sqlite','policy':'include','required':True}]+
                         [{'id':name,'root':'workspace','path':name,'policy':'include','required':True} for name in discover_agents(config)]}
    validate_profile(profile);plan=make_plan(profile,'synthetic-demo');write_plan(output/'plan.json',plan)
    from .archive import create_synthetic,extract_synthetic
    archive=output/'synthetic-fixture.tar';trusted=create_synthetic(fixture,archive)
    staging=output/'staging';staging.mkdir(mode=0o700)
    restored=extract_synthetic(archive,staging/'restored',trusted_digest=trusted,
                               forbidden_roots=[fixture,output/'target-state',output/'target-workspace'])
    def files(root):return {p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}
    original=files(fixture);received=files(restored)
    if original!=received:raise SafeError('synthetic byte identity check failed')
    report={'mode':'synthetic-offline-only','agents':agents,'files':len(original),'byte_identity':True,
            'plan_digest':digest(plan),'archive_digest':trusted,'service_commands_executed':False,
            'unverified':['service','channel','multi-host','official-archive','encrypted-transport']}
    exclusive_json(output/'demo-report.json',report)
    return report


def _authority_demo_fixture():
    """Fixed synthetic bytes only. No inputs, real issuer, persistence or clock."""
    import copy
    op={'id':'synthetic-move','source':'host-a','target':'host-b','parent_generation':digest('synthetic-a'),
        'target_generation':digest('synthetic-b'),'plan_digest':digest('synthetic-plan'),'release_digest':None,
        'environment_digest':digest('synthetic-environment'),'prestage_digest':digest('synthetic-prestage'),
        'host_identity_digest':digest('synthetic-identity'),'executable':'/opt/example/bin/openclaw',
        'executable_digest':digest('synthetic-executable'),'command_kind':'gateway-start',
        'argv_digest':digest(['/opt/example/bin/openclaw','gateway','start'])}
    state={'epoch':1,'phase':'ACTIVE','active_host':'host-a','active_generation':op['parent_generation'],
           'active_permit_digest':None,'hosts':[{'id':'host-a','role':'ACTIVE_WRITER'},{'id':'host-b','role':'PREPARED_OFFLINE'}],
           'operation':None,'automatic_failover_allowed':False,'automatic_rollback_allowed':False}
    states=[copy.deepcopy(state)]
    state.update(epoch=2,phase='FREEZING',operation=copy.deepcopy(op));states.append(copy.deepcopy(state))
    op['release_digest']=digest('synthetic-release');state['operation']=copy.deepcopy(op)
    state.update(phase='RELEASED',active_host=None,active_generation=None)
    state['hosts']=[{'id':'host-a','role':'RELEASED'},{'id':'host-b','role':'RECOVERY_TARGET'}];states.append(copy.deepcopy(state))
    permit={'schema':1,'registry_id':'synthetic-registry','operation':op['id'],'epoch':2,'host':op['target'],
            'generation':op['target_generation'],**{key:op[key] for key in ('plan_digest','release_digest','environment_digest','prestage_digest','host_identity_digest','executable','executable_digest','command_kind','argv_digest')},
            'issued_at':'2030-01-01T11:59:00+00:00','expires_at':'2030-01-01T12:05:00+00:00'}
    permit['permit_digest']=digest(permit)
    state.update(phase='PERMIT_ISSUED',active_permit_digest=permit['permit_digest']);states.append(copy.deepcopy(state))
    registry={'schema':1,'registry_id':'synthetic-registry','events':[]};previous='0'*64
    for number,state in enumerate(states,1):
        event={'sequence':number,'previous_hash':previous,'state':state}
        event['event_hash']=digest({'registry_id':registry['registry_id'],**event});previous=event['event_hash'];registry['events'].append(event)
    registry['registry_digest']=digest(registry)
    checkpoint={'registry_id':registry['registry_id'],'epoch':2,'sequence':len(states),'head_hash':previous,'snapshot_digest':registry['registry_digest']}
    request={'registry_id':registry['registry_id'],'operation':op['id'],'generation':op['target_generation'],'plan_digest':op['plan_digest'],
             'host':op['target'],'host_identity_digest':op['host_identity_digest'],'executable':op['executable'],
             'executable_digest':op['executable_digest'],'command_kind':op['command_kind'],'argv':[op['executable'],'gateway','start'],
             'gate':{'schema':1,'registry_id':registry['registry_id'],'epoch':2,'phase':'PERMIT_ISSUED','operation':op['id'],
                     'generation':op['target_generation'],'permit_digest':permit['permit_digest']}}
    return registry,permit,request,checkpoint


def authority_demo():
    """Exercise real verifiers with fixed in-memory data, not live authority.

    The synthetic checkpoint constructed here has NO external provenance. It is
    valid only for this synthetic illustration and cannot authorize production.
    """
    import datetime as dt
    from . import authority
    registry,permit,request,checkpoint=_authority_demo_fixture()
    policy={'schema':1,'max_lifetime_seconds':600,'allowed_command_kinds':['gateway-start']}
    now=dt.datetime(2030,1,1,12,tzinfo=dt.timezone.utc)
    authority.verify_document_digest(registry,digest_field='registry_digest',expected_digest=registry['registry_digest'])
    authority.verify_registry(registry,trusted_checkpoint=checkpoint)
    first={'schema':1,'registry_id':registry['registry_id'],'events':registry['events'][:1]};first['registry_digest']=digest(first)
    lineage=authority.verify_successor(first,registry,trusted_previous_digest=first['registry_digest'])
    authority.verify_permit(permit,registry=registry,trusted_checkpoint=checkpoint,policy=policy,now=now)
    result=authority.evaluate_launch(registry,permit,request,trusted_checkpoint=checkpoint,policy=policy,now=now)
    return {'mode':'synthetic-readonly-authority','synthetic_only':True,**result,
            'successor_current_snapshot_trusted':lineage['current_snapshot_trusted'],
            'unverified':['checkpoint-provenance','runtime-identity','service-custody','distributed-fencing','production-adoption']}

def main(argv=None):
    parser=_parser();args=parser.parse_args(argv)
    try:
        if args.command=='version':report={'version':__version__,'status':'offline-alpha'}
        elif args.command=='check-handoff':
            if args.example:
                if args.phase: raise SafeError('example takes no phase')
                print(canonical(readiness.example()).decode())
                return 0
            if not args.phase: raise SafeError('phase required')
            report=readiness.review(read_json(args.evidence,max_bytes=262144),args.phase)
        elif args.command=='validate-profile':
            profile=validate_profile(read_json(args.profile));report={'valid':True,'schema':profile['schema'],'resources':len(profile['resources'])}
        elif args.command=='plan':
            profile=validate_profile(read_json(args.profile));plan=make_plan(profile,args.operation)
            out=fresh_directory(args.output);write_plan(out/'plan.json',plan)
            report={'planned':True,'trusted_digest':digest(plan),'generation':plan['generation'],'blocker_count':len(plan['blockers']),
                    'notice':'metadata plan only; digest must travel through a trusted channel'}
        elif args.command=='verify-plan':
            verify_plan(read_json(args.plan),args.trusted_digest);report={'verified':True,'scope':'plan document integrity, not authentication or current file bytes'}
        elif args.command=='commands':
            report=command_plan(validate_profile(read_json(args.profile)),args.action,executable=args.executable,profile_name=args.openclaw_profile,
                                archive=args.archive,restore_target=args.restore_target,wrapper=args.wrapper,runtime_path=args.runtime_path,port=args.port)
        elif args.command=='demo':report=demo(args.output,args.agents)
        elif args.command=='authority-demo':report=authority_demo()
        elif args.command=='lab':
            from .lab import run_lab
            report=run_lab(args.output,openclaw_executable=args.openclaw_executable,age_executable=args.age_executable,age_keygen_executable=args.age_keygen_executable,node_executable=args.node_executable)
        else:
            from .release import check_release
            report=check_release(args.repository,output=args.output)
        if args.json:print(canonical(report).decode())
        elif args.command=='commands':print(json.dumps(report,indent=2,ensure_ascii=False))
        else:print('; '.join(f'{key}: {value}' for key,value in report.items()))
        return 2 if report.get('blocker_count',0) else 0
    except SafeError as exc:
        error={'error':str(exc)}
        print(canonical(error).decode() if args.json else 'error: '+str(exc),file=sys.stderr)
        return 2
    except (OSError,ValueError,TypeError,sqlite3.Error):
        print('{"error":"operation refused: invalid input or local I/O failure"}' if args.json else 'error: operation refused: invalid input or local I/O failure',file=sys.stderr)
        return 2
