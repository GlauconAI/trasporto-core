"""Fixture-only subprocess runner; imports this interpreter's selected installed package."""
import json
import os
from pathlib import Path
import sys
import time
from trasporto import authority_store as module

def main():
    payload=json.loads(Path(sys.argv[1]).read_text())
    labels=[];counter=0;last='';shortened=set();faulted=False;original_write=module.os.write
    def hook(label):
        nonlocal counter,last,faulted
        last=label;labels.append(label)
        if counter==payload.get('crash_at'):os._exit(91)
        counter+=1
        if not faulted and label==payload.get('fail_label'):
            faulted=True;raise OSError('generated fixture fault')
    def short_write(fd,data):
        if last not in shortened and len(data)>1:
            shortened.add(last);return original_write(fd,data[:len(data)//2])
        return original_write(fd,data)
    module._boundary=hook
    if payload.get('short_writes'):module.os.write=short_write
    barrier=payload.get('barrier')
    if barrier:
        Path(barrier['ready']).write_text('ready')
        deadline=time.monotonic()+10
        while not Path(barrier['start']).exists():
            if time.monotonic()>deadline:raise RuntimeError('fixture barrier timed out')
            time.sleep(.01)
    store=module.AuthorityStore(payload['root'],allowed_parent=payload['parent'],protected_roots=[payload['protected']])
    try:
        if payload['action']=='initialize':receipt=store.initialize(payload['proposal'],operation_token=payload['token'])
        else:receipt=store.commit(payload['proposal'],expected_head=payload['head'],operation_token=payload['token'])
        hook('after:caller-ACK')
        print(json.dumps({'labels':labels,'receipt':receipt}))
    except module.StoreError as error:
        print(json.dumps({'labels':labels,'error':error.code,'outcome':error.commit_outcome}))

if __name__=='__main__':main()
