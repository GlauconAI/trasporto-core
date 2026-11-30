"""Generated S04/S05/S06 materialization + independent S07 fixture lineage.

No live HOME, services, business writers or remote providers. Not executed while
implementation is prioritized; callers own the temporary directory lifetime.
"""
import copy
import datetime as dt
from types import SimpleNamespace
from trasporto.integrity import digest
from trasporto import acceptance as ac,materialize


def post_activation_fixture(root,*,old_roots=False):
    from s06_fixtures import materialization_fixture,materialization_controls,materialization_backend
    from authority_store_fixtures import propose,binding,checkpoint,stamp
    f=materialization_fixture(root,total_seconds=300,old_roots=old_roots);c=materialization_controls(f);b=materialization_backend(f,c)
    receipt=materialize.materialize_runtime(c.plan,trusted_plan_digest=digest(c.plan),evidence=c.evidence,authorization=c.grant,backend=b)
    reg=copy.deepcopy(f.store.read_current()['registry']);future_proposals=[]
    start=max(dt.datetime.fromisoformat(f.context.clock()),
        dt.datetime.fromisoformat(reg['events'][-1]['admitted_at'].replace('Z','+00:00')))
    for action,when in [({'schema':2,'kind':'release'},start),
        ({'schema':2,'kind':'issue','issued_at':stamp(start),'expires_at':stamp(start+dt.timedelta(seconds=600))},start),
        ({'schema':2,'kind':'observe-activation'},start),
        ({'schema':2,'kind':'renew','issued_at':stamp(start+dt.timedelta(seconds=500)),
          'expires_at':stamp(start+dt.timedelta(seconds=1100))},start+dt.timedelta(seconds=500))]:
        proposal=propose(reg,action,when);future_proposals.append(proposal);reg=proposal['registry']
    bound=binding(reg,{'schema':2,'kind':'hard-accept'});now=start+dt.timedelta(seconds=900)
    resources=[]
    for category in sorted(ac.CATEGORIES-set(('source-writer','target-writer'))):
        resources.append(dict(category=category,subject_id=category if category in ('plugin','skill') else 'fixture-'+category,
            host_id=bound['source' if category=='source-writer' else 'target'],required=True,
            producer_ids=['fixture-probe'],max_age_seconds=3600))
    for side in ('source','target'):
        for writer in b.requirements['writer_classes']:
            resources.append(dict(category=side+'-writer',subject_id=writer,host_id=bound[side],required=True,producer_ids=['fixture-probe'],max_age_seconds=3600))
    inventory={'schema':'trasporto-acceptance-inventory-v1','resources':resources}
    checks=ac.derive_required_checks(inventory);rows=[];raw=[]
    for index,check in enumerate(checks):
        source=check['category']=='source-writer';result={'status':'pass','continuous':True}
        if check['category'] in ('source-writer','target-writer'):result['count']=0 if source else b.requirements['target_class_counts'][check['subject_id']]
        producer=dict(schema='trasporto-generated-continuous-probe-v1',record_id='generated-'+str(index),
            check_id=check['check_id'],producer_id='fixture-probe',host_id=check['host_id'],
            physical_identity_digest=bound['source_identity_digest' if source else 'host_identity_digest'],
            binding=copy.deepcopy(bound),observed_from=stamp(start),observed_until=stamp(now),
            expires_at=stamp(now+dt.timedelta(seconds=300)),collector_semantics='continuous-interval',raw_result=result)
        raw.append(producer)
        row={k:copy.deepcopy(producer[k]) for k in ac.OBS_FIELDS if k in producer}
        row.update(source_proof_digest=digest(producer),raw_result_digest=digest(result),result=copy.deepcopy(result));rows.append(row)
    pol=dict(schema='trasporto-acceptance-policy-v1',inventory_digest=digest(inventory),requirements=checks,
        hard_window_seconds=900,soft_window_seconds=86400,clock_skew_seconds=0,max_input_bytes=1000000,
        max_records=100,max_checks=100,max_depth=64,max_work_units=100000,total_seconds=300)
    pol['policy_digest']=digest(pol)
    historical=ac.FixtureAcceptanceContext(backend=b,materialization_plan=c.plan,trusted_plan_digest=digest(c.plan),
        trusted_journal_head_digest=receipt['journal_head_digest'],inventory=inventory,selected_inventory_digest=digest(inventory),
        observations=rows,selected_observation_digests=[digest(r) for r in rows],binding=bound,
        freeze_watermark_digest=digest(c.evidence['current_checkpoint']))
    source=ac.FixtureObservationSource(reader=lambda:copy.deepcopy(raw),registry_reader=lambda:copy.deepcopy(reg),
        trusted_checkpoint=checkpoint(reg),selected_raw_digests=[digest(r) for r in raw],selected_inventory_digest=digest(inventory))
    return SimpleNamespace(fixture=f,controls=c,backend=b,context=ac.PostActivationFixtureContext(historical=historical,source=source),
        policy=pol,binding=bound,now=now,raw=raw,rows=rows,registry=reg,future_proposals=future_proposals)
