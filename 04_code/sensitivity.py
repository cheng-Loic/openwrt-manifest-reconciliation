"""Post-hoc sensitivity checks. Run after analyze.py. Standard library only."""
from pathlib import Path
from collections import Counter,defaultdict
from itertools import combinations
import csv,json,re,sys
ROOT=Path(__file__).resolve().parents[1]
src=ROOT/'02_evidence'
out=Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/'03_results'
def read(f):
    with f.open(encoding='utf8') as h:return list(csv.DictReader(h))
def save(name,rows):
    with (out/(name+'.csv')).open('w',encoding='utf8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
raw=read(out/'observations.csv')
by=defaultdict(list)
for r in raw:by[r['transition'],r['package'],r['b0'],r['b1']].append(r)
# One block of two entire target families supplies the reference. No test-family labels used for inference.
families=sorted({r['family'] for r in raw})
results=[]
for g in families:
    targets=sorted({r['target'] for r in raw if r['family']!=g})
    for n in range(5):
        for allowed in combinations(targets,n):
            totals=Counter()
            for r in raw:
                if r['family']!=g or r['split']!='test':continue
                peers=[int(q['changed']) for q in by[r['transition'],r['package'],r['b0'],r['b1']] if q['target'] in allowed]
                guess=int(r['local']=='1' or 2*sum(peers)>len(peers))
                y=int(r['changed'])
                totals['n']+=1;totals['changed']+=y
                totals['fn']+=int(y and not guess);totals['fp']+=int(not y and guess)
            results.append(dict(family=g,n_targets=n,reference_targets=';'.join(allowed),**totals))
save('peer_subsets',results)
spread=[]
for n in range(5):
    d=[r for r in results if r['n_targets']==n]
    ext=[[(r['fn']+r['fp']) for r in d if r['family']==g] for g in families]
    spread.append(dict(n_targets=n,minimum=sum(min(v) for v in ext),expected=sum(sum(v)/len(v) for v in ext),maximum=sum(max(v) for v in ext)))
save('peer_availability',spread)
# Relax package name equality only for unique, reciprocal suffix matches. No version values used for mapping.
ss={};audit=[];links=[]
for rec in read(src/'index.csv'):
    if rec['status']!='ok':continue
    d=src/rec['folder']
    ml=[l.split(' - ',1) for l in (d/rec['manifest']).read_text(encoding='utf8').splitlines() if l.strip()]
    bl=[(x.get('name'),x.get('version')) for x in json.loads((d/rec['bom']).read_bytes())['components']]
    def unique(items):
        c=Counter(n for n,v in items)
        return {n:v for n,v in items if n and v and c[n]==1}
    m,b=unique(ml),unique(bl)
    exact=m.keys()&b.keys()
    cand=[(m0,b0) for m0 in sorted(m.keys()-exact) for b0 in sorted(b.keys()-exact) if m0.startswith(b0) and re.fullmatch(r'[0-9]+',m0[len(b0):])]
    mc,bc=map(Counter,zip(*cand)) if cand else (Counter(),Counter())
    join={b0:m0 for m0,b0 in cand if mc[m0]==bc[b0]==1}
    for name,alias in join.items():links.append(dict(release=rec['release'],target=rec['target'],sbom_name=name,manifest_name=alias))
    audit.append(dict(release=rec['release'],target=rec['target'],exact=len(exact),additional=len(join),manifest_unresolved=len(ml)-len(exact)-len(join),sbom_unresolved=len(bl)-len(exact)-len(join)))
    join.update({n:n for n in exact})
    ss[rec['track'],int(rec['number']),rec['target']]={n:(m[a],b[n],a) for n,a in join.items()}
save('name_links',links);save('name_audit',audit)
extra=[]
for (s,i,t),end in sorted(ss.items()):
    if (s,i-1,t) not in ss:continue
    start=ss[s,i-1,t]
    for p in sorted(start.keys()&end.keys()):
        a,b,u=start[p];c,d,v=end[p]
        if p==u==v:continue
        extra.append(dict(track=s,step=i,target=t,package=p,name0=u,name1=v,m0=a,m1=c,b0=b,b1=d,changed=int(a!=c),local=int(b!=d)))
save('extra_rows',extra)
summary=[]
for subset,rr in [('exact',raw),('additional',extra),('combined',raw+extra)]:
    y=[int(r['changed']) for r in rr];z=[int(r['local']) for r in rr]
    summary.append(dict(names=subset,n=len(y),changes=sum(y),fn=sum(yy>zz for yy,zz in zip(y,z)),fp=sum(yy<zz for yy,zz in zip(y,z))))
save('name_sensitivity',summary)
# Dependence: row counts are distinct from unique package/update events.
step=[]
for key in sorted({r['transition'] for r in raw}):
    d=[r for r in raw if r['transition']==key]
    misses=[r for r in d if r['local']!=r['changed']]
    step.append(dict(transition=key,rows=len(d),changed=sum(int(r['changed']) for r in d),
        missed=len(misses),missed_events=len({r['package'] for r in misses}),
        vote_errors=sum(r['majority']!=r['changed'] for r in d),held=sum(r['both']=='-1' for r in d)))
save('transitions',step)
print(spread,summary,len(links))
print('Unresolved',sum(r['manifest_unresolved'] for r in audit),sum(r['sbom_unresolved'] for r in audit))
# Empirical ambiguity bound for a deterministic rule restricted to the stated key.
bounds=[]
for subset,rr in [('all',raw),('test',[r for r in raw if r['split']=='test'])]:
    for key in [('target','package','b0','b1'),('target','package','b0','b1','peer_n','peer_changes','peer_families')]:
        bins=defaultdict(Counter)
        for r in rr: bins[tuple(r[k] for k in key)][int(r['changed'])]+=1
        mixed=[c for c in bins.values() if c[0]*c[1]]
        bounds.append(dict(scope=subset,fields='|'.join(key),n=len(rr),keys=len(bins),mixed_keys=len(mixed),
             mixed_rows=sum(sum(c.values()) for c in mixed),min_binary_errors=sum(min(c.values()) for c in mixed)))
save('ambiguity',bounds)
