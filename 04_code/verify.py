"""Independently reconstruct the principal rule; extension families never contribute votes."""
import csv,re,json,hashlib,sys
from collections import defaultdict,Counter
from pathlib import Path
root=Path(__file__).resolve().parents[1]
src=root/'02_evidence'
out=Path(sys.argv[1]) if len(sys.argv)>1 else root/'03_results'
def read(p):
    with p.open(encoding='utf8') as f:return list(csv.DictReader(f))
def write(name,rows):
    with (out/name).open('w',newline='',encoding='utf8') as f:
        w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
def panel(filename):
    data={}
    for r in read(src/filename):
        if r['status']!='ok':continue
        d=src/r['folder']
        mf,cf=d/r['manifest'],d/r['bom']
        sums=(d/'sha256sums').read_text().splitlines()
        for f in [mf,cf]:
            assert hashlib.sha256(f.read_bytes()).hexdigest()+' *'+f.name in sums
        m=[s.partition(' - ')[::2] for s in mf.read_text(encoding='utf8').splitlines() if s]
        c=[(a['name'],a.get('version')) for a in json.loads(cf.read_bytes())['components']]
        def single(v):
            counts=Counter(k for k,x in v)
            return {k:x for k,x in v if counts[k]==1 and k and x}
        data[r['track'],int(r['number']),r['target'],r['family']]=single(m),single(c)
    for (s,i,t,f),(m,c) in sorted(data.items()):
        prior=data.get((s,i-1,t,f))
        if not prior:continue
        pm,pc=prior
        for n in sorted(pm.keys() & pc.keys() & m.keys() & c.keys()):
            yield (f'{s}.{i-1} to {s}.{i}',n,t,f,pc[n],c[n],pm[n],m[n])
refs=defaultdict(list)
main=list(panel('index.csv'))
for step,p,t,f,b0,b1,m0,m1 in main:
    refs[step,p,b0,b1].append((f,m0!=m1))
def decisions(obs):
    step,p,t,f,b0,b1,m0,m1=obs
    v=[(a,x) for a,x in refs[step,p,b0,b1] if a!=f]
    nf=len({a for a,x in v})
    k=len(v);j=sum(x for a,x in v)
    local=int(b0!=b1)
    def abstain(n):
        if local:return 1
        return int(j>0) if nf>=n and j in (0,k) else -1
    return dict(transition=step,package=p,target=t,family=f,b0=b0,b1=b1,m0=m0,m1=m1,
        peer_n=k,peer_changes=j,peer_families=nf,changed=int(m0!=m1),local=local,
        majority=int(local or j>k/2),one=abstain(1),both=abstain(2))
original={(r['transition'],r['target'],r['package']):r for r in read(out/'observations.csv')}
assert len(main)==len(original)
for obs in main:
    r=decisions(obs); key=r['transition'],r['target'],r['package']
    assert all(str(v)==original[key][k] for k,v in r.items()),key
print('Independent reconstruction passed:',len(main))
ext=[decisions(obs) for obs in panel('extension.csv')]
assert not {r[2] for r in main}&{r['target'] for r in ext}
write('extension_rows.csv',ext)
result=[]
for g in ['all','x86','MIPS','ARM']:
    d=[r for r in ext if g=='all' or r['family']==g]
    for k in ['local','majority','one','both']:
        c=Counter((r['changed'],r[k]) for r in d)
        result.append(dict(group=g,method=k,n=len(d),changes=sum(r['changed'] for r in d),fn=c[1,0],fp=c[0,1],
           deferred_pos=c[1,-1],deferred_neg=c[0,-1],coverage=1-(c[1,-1]+c[0,-1])/len(d)))
write('extension_metrics.csv',result)
print('Extension:',len(ext))
