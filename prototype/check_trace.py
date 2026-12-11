#!/usr/bin/env python3
"""Check lifecycle consistency of a complete authoritative bounded-mode trace.
Does not prove durability, point arithmetic, signatures, RNG, or absence of unlogged outputs.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


class TraceError(ValueError):
    pass


def require(cond, msg):
    if not cond:raise TraceError(msg)


def point(x):
    return isinstance(x,str) and re.fullmatch(r'0[23][0-9a-f]{64}',x) is not None


def scalar(x, nonzero=False):
    return isinstance(x,str) and re.fullmatch(r'[0-9a-f]{64}',x) is not None and int(nonzero)<=int(x,16)<Q


def bitbytes(x):
    return isinstance(x,str) and len(x)%2==0 and re.fullmatch(r'[0-9a-f]*',x) is not None


def check(events, allow_deferred=False):
    states={}; counts=Counter(); delivered=set(); last=-1
    for row in events:
        try:
            seq=row['seq']; event=row['event']; key=row['key_id']; R=row['R']
            require(type(seq) is int and seq>last,'sequence not strictly increasing');last=seq
            require(isinstance(key,str) and bool(key) and point(R),'invalid identity encoding')
            ident=(key,R); st=states.get(ident); counts[event]+=1
            if event=='REGISTER':
                require(st is None,'duplicate register would reset state')
                cap=row['cap'];require(type(cap) is int and cap>=1,'invalid cap')
                states[ident]={'cap':cap,'bindings':{},'tuples':set(),'retired':False,'completion':None,'consumed':False,'released':False,'delivered':False}
                continue
            if event=='REJECT':continue
            require(st is not None,'unknown entry')
            if event=='DUPLICATE':
                require('cap' not in row or row['cap']==st['cap'],'duplicate changes cap')
                continue
            if event=='RESERVE_BIND':
                require(not st['retired'],'reservation after retirement')
                bid=row['binding_id'];m=row['m'];sid=row['sid']
                require(isinstance(bid,str) and bool(bid) and scalar(m) and bitbytes(sid),'invalid tuple encoding')
                require(bid not in st['bindings'] and (m,sid) not in st['tuples'],'duplicate tuple reservation')
                require(len(st['bindings'])<st['cap'],'binding cap exceeded')
                st['tuples'].add((m,sid));st['bindings'][bid]={'value':None,'revealed':False,'deferred':False}
                continue
            if event=='RETIRE':
                require(not st['retired'],'second retirement/authorization')
                reason=row['reason'];require(reason in {'completion','clean_discard','quota_discard','ambiguous','crash','invalid','shutdown'},'unknown retirement reason')
                if reason=='completion':
                    bid=row['binding_id']; binding=st['bindings'].get(bid)
                    require(binding is not None and binding['value'] is not None,'completion not registered/committed')
                    require(binding['revealed'] or allow_deferred,'completion without prior reveal in early mode')
                    st['completion']=bid
                st['retired']=True
                continue
            bid=row['binding_id']; binding=st['bindings'].get(bid)
            require(binding is not None,'unregistered binding id')
            if event=='COMMIT_BIND':
                require(not st['retired'] and binding['value'] is None,'invalid/repeated binding commit')
                require(scalar(row['mu'],True) and point(row['Y']),'invalid modifier or point encoding')
                binding['value']=(row['mu'],row['Y'])
            elif event=='REVEAL_BIND':
                require(not st['retired'],'N reveal after retirement')
                require(binding['value'] is not None and binding['value']==(row['mu'],row['Y']),'uncommitted or changed binding reveal')
                binding['revealed']=True
            elif event=='COMPLETION_RECEIPT':
                require(allow_deferred and st['retired'] and st['completion']==bid and not st['released'],'invalid deferred receipt')
                require(not binding['revealed'] and not binding['deferred'],'deferred receipt already disclosed')
                require(binding['value'] is not None and binding['value']==(row['mu'],row['Y']),'changed deferred binding')
                binding['deferred']=True
            elif event=='CLEAN_ABORT':
                require(not st['retired'] and binding['revealed'],'clean abort not in disclosed, pre-retirement window')
            elif event=='SECRET_CONSUME':
                require(st['retired'] and st['completion']==bid and not st['consumed'],'secret consume missing authorization or repeated')
                st['consumed']=True
            elif event=='HONEST_SHARE_RELEASE':
                require(st['retired'] and st['completion']==bid and st['consumed'] and not st['released'],'share release before consume or repeated')
                require(binding['revealed'] or binding['deferred'],'share has no disclosed binding receipt')
                st['released']=True
            elif event=='DELIVERED':
                rid=row['request_id']
                require(isinstance(rid,str) and bool(rid),'invalid request id')
                require(st['completion']==bid and st['released'] and not st['delivered'] and row['verified'] is True and rid not in delivered,'duplicate or unverified delivery')
                delivered.add(rid);st['delivered']=True
            else:raise TraceError('unknown event '+str(event))
        except (KeyError,TypeError,TraceError) as e:
            raise TraceError(f"seq={row.get('seq','?')}, event={row.get('event','?')}: {e}") from e
    require(bool(states),'no registered entries; cannot validate a nontrivial run')
    require(len({k for k,_ in states})==1,'run not single fixed-key scope')
    return {'status':'PASS_TRACE_CONSISTENCY_ONLY','events':dict(sorted(counts.items())),'registered_entries':len(states),'live_at_end':sum(not s['retired'] for s in states.values()),'retired':sum(s['retired'] for s in states.values()),'honest_releases':sum(s['released'] for s in states.values()),'verified_deliveries':len(delivered),'outstanding_uncommitted_reservations':sum(b['value'] is None and not s['retired'] for s in states.values() for b in s['bindings'].values())}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('trace',type=Path)
    p.add_argument('--allow-deferred',action='store_true',help='permit first committed receipt disclosed with irrevocable completion')
    a=p.parse_args()
    try:
        with a.trace.open(encoding='utf-8') as f:
            print(json.dumps(check((json.loads(l) for l in f if l.strip()),a.allow_deferred),indent=2))
    except (TraceError,ValueError) as e:
        p.exit(1,'FAIL: '+str(e)+'\n')

if __name__=='__main__':main()
