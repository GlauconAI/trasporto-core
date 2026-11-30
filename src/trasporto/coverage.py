"""Pure exact-set joins. Capture coverage is separate from restore readiness."""
import unicodedata
from .integrity import SafeError,digest
from .capture import validate

def _key(k):return k['root_id'],k['path']
def _alias(k):return k[0],unicodedata.normalize('NFC',k[1]).casefold()
def _fail():raise SafeError('coverage-conflict')

def reconcile_layers(inventory,layers,*,policy):
    validate('Inventory',inventory);validate('Policy',policy)
    if inventory['binding']!=policy['binding'] or type(layers) is not list or len(layers)>10000:_fail()
    source={};aliases=set();dbs={};dbkeys=set();identities=set()
    for e in inventory['entries']:
        key=_key(e['key']);alias=_alias(key)
        if key in source or alias in aliases:_fail()
        source[key]=e;aliases.add(alias)
        if e['kind']=='file' and e['database_id'] is not None:
            if e['identity_digest'] in identities:_fail()
            identities.add(e['identity_digest'])
        if e['disposition']=='native-db' and e['kind']!='directory' and e['database_id'] is None:_fail()
    for db in inventory['databases']:
        key=_key(db['key']);dbid=db['database_id']
        if dbid in dbs or key in dbkeys or key not in source or source[key]['database_id']!=dbid or source[key]['disposition']!='native-db':_fail()
        if db['provider_id']!=('trasporto-quarantine-sqlite-v1' if db['database_type']=='quarantine-schema2' else 'official-openclaw-v1'):_fail()
        dbs[dbid]=db;dbkeys.add(key)
    if {e['database_id'] for e in source.values() if e['database_id'] is not None}!=set(dbs):_fail()
    seen={};seen_db=set();layerids=set();sequences=set();last=-1;generation=None
    authority={'native-sqlite':'packet-native-sqlite-generation','non-db-semantic':'archive-derived-non-db','git-base':'git-base','non-db-delta':'ordered-non-db-delta','external-links':'external-link'}
    for layer in layers:
        validate('Layer',layer)
        if layer['binding']!=inventory['binding'] or layer['entry_manifest_digest']!=digest(layer['entries']):_fail()
        if layer['layer_id'] in layerids or layer['sequence'] in sequences or layer['sequence']<=last:_fail()
        last=layer['sequence'];sequences.add(last);layerids.add(layer['layer_id'])
        if generation is None:generation=layer['native_generation_sha256']
        if layer['native_generation_sha256']!=generation:_fail()
        if layer['kind']=='non-db-semantic' and layer['official_archive_sha256'] is None:_fail()
        for e in layer['entries']:
            key=_key(e['key']);original=source.get(key)
            if original is None or e['authority']!=authority[layer['kind']] or e['policy_rule_id']!=original['policy_rule_id']:_fail()
            if (e['kind'],e['mode'])!=(original['kind'],original['mode']):_fail()
            dbid=e['database_id']
            sidecar=key[1].endswith(('-wal','-shm','-journal','.lock'))
            if dbid is not None:
                if dbid not in dbs or dbid in seen_db or key!=_key(dbs[dbid]['key']) or e['authority']!='packet-native-sqlite-generation':_fail()
                if e['kind']!='file' or e['sha256'] is None or e['base_entry_sha256'] is not None:_fail()
                seen_db.add(dbid)
            elif key in dbkeys or sidecar:_fail()
            if e['authority']=='ordered-non-db-delta':
                prior=seen.get(key)
                if prior is None or prior['kind']!='file' or prior['database_id'] is not None or prior['sha256']!=e['base_entry_sha256']:_fail()
            elif key in seen:
                prior=seen[key]
                if e['kind']!='directory' or any(prior[k]!=e[k] for k in ('kind','mode','bytes','sha256','policy_rule_id')):_fail()
            elif e['base_entry_sha256'] is not None:_fail()
            if dbid is None and e['authority']!='ordered-non-db-delta' and e['bytes']!=original['bytes']:_fail()
            if e['authority']=='archive-derived-non-db' and original['disposition']!='non-db-base':_fail()
            if e['authority']=='git-base' and original['disposition']!='git-base':_fail()
            seen[key]=e
    if seen_db!=set(dbs):_fail()
    deferred=[];accounted=[]
    for key,e in source.items():
        if key in seen:accounted.append(e['key']);continue
        disposition=e['disposition']
        if disposition in ('git-base','delta','external'):
            if not e['policy_rule_id']:_fail()
            deferred.append(e['key']);accounted.append(e['key'])
        elif disposition in ('rebuild','reauth','discard') and e['database_id'] is None:accounted.append(e['key'])
        else:_fail()
    blockers=['deferred-restore'] if deferred and policy['coverage_scope']=='restore-complete' else []
    result={'schema':'trasporto-coverage-report-v1','binding_digest':digest(inventory['binding']),'inventory_digest':digest(inventory),'layer_digests':[digest(l) for l in layers],'policy_digest':digest(policy),'scope':policy['coverage_scope'],'accounted_keys':sorted(accounted,key=_key),'deferred_keys':sorted(deferred,key=_key),'excluded_archive_databases':[dbs[k]['key'] for k in sorted(dbs)],'blockers':blockers,'source_coverage_complete':True,'restore_coverage_complete':not deferred,'activation_allowed':False,'writers_started':[]}
    validate('Coverage',result);return result
