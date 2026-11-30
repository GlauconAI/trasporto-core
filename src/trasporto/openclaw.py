"""Legacy profile1 2026.10.5 argv plans and fixed profile2 offline command plans.

Operator supplies the executable and named isolated profile; archive metadata
never selects a program. gateway install starts a service when an OPERATOR runs
it. A generated plan does not prove release, activation or verification.
"""
from .integrity import SafeError,identifier,safe_path,overlaps,contains
from .profiles import validate_legacy_profile as validate_profile,SUPPORTED_VERSION

ACTIONS=('backup-create','backup-verify','backup-restore','gateway-status','gateway-stop','gateway-start','gateway-install')

def command_plan(profile,action,*,executable,profile_name,archive=None,restore_target=None,wrapper=None,runtime_path=None,port=None):
    profile=validate_profile(profile)
    if action not in ACTIONS:raise SafeError('unsupported command capability')
    identifier(profile_name);executable=safe_path(executable)
    base=[str(executable),'--profile',profile_name]
    side='target' if action in ('backup-restore','gateway-start','gateway-install') else 'source'
    roots=[safe_path(profile[s][k]) for s in ('source','target') for k in ('state_root','workspace_root')]
    staging=safe_path(profile['staging_root'])
    warning='PLAN ONLY: not executed; operator review and separate authorization required.'
    if action.startswith('backup-'):
        archive=safe_path(archive)
        if action=='backup-create':
            if any(overlaps(archive,root) for root in roots):raise SafeError('backup output overlaps live roots')
            if archive.exists():raise SafeError('fresh backup output required')
            argv=base+['backup','create','--output',str(archive),'--verify','--json']
        elif action=='backup-verify':argv=base+['backup','verify',str(archive),'--json']
        else:
            target=safe_path(restore_target)
            if not contains(staging,target,strict=True) or any(overlaps(target,root) for root in roots) or target.exists():
                raise SafeError('fresh restore target beneath explicit staging root required')
            argv=base+['backup','restore',str(archive),'--target',str(target),'--json']
            warning+=' Restore is staged only; this does not activate live state.'
    elif action=='gateway-install':
        wrapper=safe_path(wrapper);runtime_path=safe_path(runtime_path)
        if type(port) is not int or not 1<=port<=65535:raise SafeError('explicit service port required')
        argv=base+['gateway','install','--wrapper',str(wrapper),'--port',str(port),'--runtime-path',str(runtime_path)]
        warning+=' WARNING: gateway install installs AND STARTS the service when executed.'
    else:argv=base+['gateway',action.removeprefix('gateway-')]
    state=profile[side]['state_root']
    return {'schema':1,'openclaw_version':SUPPORTED_VERSION,'plan_only':True,'executed':False,'argv':argv,
            'env':{'OPENCLAW_STATE_DIR':state,'OPENCLAW_CONFIG_PATH':str(safe_path(state)/'openclaw.json')},
            'warning':warning,'acceptance':'unverified: actual service, channel and official archive operations'}

CAPTURE_ACTIONS=('sqlite-create-global','sqlite-create-agent','sqlite-verify','sqlite-restore','archive-create','archive-verify','archive-audit-restore')

def capture_command_plan(action,*,runtime,launcher,profile_name,environment,protected_roots,
                         agent_id=None,repository=None,artifact=None,scratch=None,target=None):
    """Fixed offline actions; no arbitrary tail or executable from a manifest."""
    if action not in CAPTURE_ACTIONS or type(environment) is not dict or not isinstance(protected_roots,(list,tuple)) or not protected_roots:raise SafeError('backend-refused')
    identifier(profile_name);runtime=safe_path(runtime);launcher=safe_path(launcher)
    roots=[safe_path(r) for r in protected_roots];argv=[str(runtime),str(launcher),'--profile',profile_name,'backup']
    if action.startswith('sqlite-'):argv.append('sqlite')
    def output(path,others=()):
        path=safe_path(path)
        if path.exists() or any(overlaps(path,p) for p in roots+[runtime,launcher,*others]):raise SafeError('path-unsafe')
        return str(path)
    if action in ('sqlite-create-global','sqlite-create-agent'):
        if artifact is not None or scratch is not None or target is not None:raise SafeError('backend-refused')
        if action=='sqlite-create-global':
            if agent_id is not None:raise SafeError('backend-refused')
            selector=['--global']
        else:identifier(agent_id);selector=['--agent',agent_id]
        argv+=['create',*selector,'--repository',output(repository),'--json']
    else:
        if agent_id is not None or repository is not None:raise SafeError('backend-refused')
        if action=='archive-create':
            if scratch is not None or target is not None:raise SafeError('backend-refused')
            argv+=['create','--output',output(artifact),'--verify','--json']
        else:
            artifact=safe_path(artifact)
            if any(overlaps(artifact,p) for p in roots):raise SafeError('path-unsafe')
            if action=='sqlite-verify':
                if target is not None:raise SafeError('backend-refused')
                scratch=safe_path(scratch)
                import os,stat
                if not scratch.is_dir() or scratch.stat().st_uid!=os.getuid() or stat.S_IMODE(scratch.stat().st_mode)!=0o700 or any(overlaps(scratch,p) for p in roots+[artifact,runtime,launcher]):raise SafeError('path-unsafe')
                argv+=['verify',str(artifact),'--scratch',str(scratch),'--json']
            elif action=='archive-verify':
                if target is not None or scratch is not None:raise SafeError('backend-refused')
                argv+=['verify',str(artifact),'--json']
            else:
                if scratch is not None:raise SafeError('backend-refused')
                argv+=['restore',str(artifact),'--target',output(target,[artifact]),'--json']
    return {'plan_only':True,'executed':False,'argv':argv,'env':dict(environment)}
