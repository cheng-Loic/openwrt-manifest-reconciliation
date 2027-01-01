"""Offline analysis. No binary or device input. Run with Python 3.12; standard library only."""
import csv, json, hashlib, re, sys, statistics as st
from collections import Counter, defaultdict
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
DATA=ROOT/'02_evidence'
OUT=Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/'03_results'
OUT.mkdir(parents=True,exist_ok=True)
def save(file,rows):
    with (OUT/(file+'.csv')).open('w',encoding='utf8',newline='') as f:
        wr=csv.DictWriter(f,fieldnames=rows[0])
        wr.writeheader()
        wr.writerows(rows)
def unique(pairs):
    counts=Counter(k for k,v in pairs)
    return {k:v for k,v in pairs if k and v and counts[k]==1}
def strip_revision(v,track):
    return re.sub(r'-[0-9]+$' if track=='23.05' else r'-r[0-9]+$','',v)
def project(name,v,track):
    v=strip_revision(v,track)
    if name=='kernel' or name.startswith('kmod-'):
        m=re.match(r'^(\d+\.\d+\.\d+)',v)
        if m:return m.group()
    return v
snapshots={}
audit=[]
index=list(csv.DictReader((DATA/'index.csv').open(encoding='utf8')))
for rec in index:
    d=DATA/rec['folder']
    sums={f.removeprefix('./'):h for h,f in re.findall(r'(?m)^([a-fA-F0-9]{64})\s+\*?([^\r\n]+)',(d/'sha256sums').read_text())}
    for field in ['manifest','bom']:
        if rec[field]:
            path=d/rec[field]
            if hashlib.sha256(path.read_bytes()).hexdigest()!=sums[path.name]:
                raise ValueError('Digest mismatch: '+str(path))
    if rec['status']!='ok': continue
    track,target=rec['track'],rec['target']
    ml=[line.strip().split(' - ',1) for line in (d/rec['manifest']).read_text(encoding='utf8').splitlines() if line.strip()]
    doc=json.loads((d/rec['bom']).read_bytes())
    bl=[(c.get('name'),c.get('version')) for c in doc['components']]
    m,b=unique(ml),unique(bl)
    names=m.keys() & b.keys()
    key=(track,int(rec['number']),target)
    assert key not in snapshots
    snapshots[key]=(m,b,names,rec['family'])
    audit.append(dict(release=rec['release'],target=target,family=rec['family'],spec=doc['specVersion'],
        manifest_rows=len(ml),bom_rows=len(bl),matched=len(names),exact=sum(m[n]==b[n] for n in names),
        projected=sum(project(n,m[n],track)==b[n] for n in names)))
save('snapshots',audit)
rows=[]
pairs=[]
groups=defaultdict(list)
for (s,i,t),(m1,b1,new,family) in sorted(snapshots.items()):
    if (s,i-1,t) not in snapshots: continue
    m0,b0,old,_=snapshots[s,i-1,t]
    trans=f'{s}.{i-1} to {s}.{i}'
    pairs.append(dict(transition=trans,target=t,stable_names=len(old&new),old_only=len(old-new),new_only=len(new-old)))
    for n in sorted(old&new):
        y=int(m1[n]!=m0[n])
        z=int(b1[n]!=b0[n])
        rev=int(y and strip_revision(m1[n],s)==strip_revision(m0[n],s))
        r=dict(track=s,transition=trans,target=t,family=family,package=n,
            m0=m0[n],m1=m1[n],b0=b0[n],b1=b1[n],changed=y,local=z,
            revision_only=rev,core=int(n in ('kernel','base-files') or n.startswith('kmod-')))
        rows.append(r)
        groups[trans,n,b0[n],b1[n]].append(r)
save('pairs',pairs)
# A peer must have the same package and CycloneDX version pair; never use a same-family label.
for r in rows:
    peers=[q for q in groups[r['transition'],r['package'],r['b0'],r['b1']] if q['family']!=r['family']]
    a=len({q['family'] for q in peers})
    k=len(peers)
    pos=sum(q['changed'] for q in peers)
    z=r['local']
    def decide(quorum):
        if z:return 1
        if a<quorum or 0<pos<k:return -1
        return int(pos==k)
    r.update(peer_n=k,peer_families=a,peer_changes=pos,majority=int(z or 2*pos>k),
             one=decide(1),both=decide(2),defer_stable=1 if z else -1,
             peer_only=int(2*pos>k),single=int(z or (peers and peers[0]['changed'] or 0)))
    r['reason']='local_change' if z else 'insufficient' if a<2 else 'conflict' if 0<pos<k else 'agreement'
# Smoothed empirical frequency table. Test rows do not update the training counts.
def cell(r): return (r['local'],r['peer_families'],r['peer_n'],r['peer_changes'])
fit=defaultdict(Counter)
for r in rows:
    if r['track']!='25.12': fit[cell(r)][r['changed']]+=1
save('frequency_model',[dict(local=a,families=b,peers=k,changes=v,neg=c[0],pos=c[1],
    probability=(c[1]+1)/(sum(c.values())+2)) for (a,b,k,v),c in sorted(fit.items())])
for r in rows:
    c=fit.get(cell(r))
    r['frequency']=int(c[1]>c[0]) if c and c[1]!=c[0] else r['local']
    r['split']='test' if r['track']=='25.12' else 'development'
save('observations',rows)
def div(a,b): return round(a/b,8) if b else ''
def stats(data,key):
    c=Counter((r['changed'],r[key]) for r in data)
    tp,fn,fp,tn,dp,dn=[c[x] for x in [(1,1),(1,0),(0,1),(0,0),(1,-1),(0,-1)]]
    n=len(data);dec=n-dp-dn
    return dict(method=key,n=n,changes=tp+fn+dp,tp=tp,fp=fp,tn=tn,fn=fn,deferred_pos=dp,deferred_neg=dn,
        coverage=div(dec,n),risk=div(fp+fn,dec),all_positive_recovery=div(tp,tp+fn+dp),
        review_rate=div(dp+dn,n),miss_revision_only=sum(r[key]==0 and r['changed'] and r['revision_only'] for r in data))
scopes={'all':rows,'noncore':[r for r in rows if not r['core']]}
for field in ['track','family','transition','split']:
    scopes.update({q:[r for r in rows if r[field]==q] for q in sorted({r[field] for r in rows})})
scopes['test_noncore']=[r for r in scopes['test'] if not r['core']]
for f in ['ARM','MIPS','x86']:
    scopes['test_'+f]=[r for r in scopes['test'] if r['family']==f]
metrics=[]
for scope,data in scopes.items():
    methods=['local','majority','one','both','defer_stable','single','peer_only']
    if all(r['split']=='test' for r in data):methods+=['frequency']
    metrics.extend([dict(scope=scope,**stats(data,m)) for m in methods])
save('metrics',metrics)
# Dependence sensitivity: give each transition/package cell equal weight, then each transition.
sens=[]
for subset in ['all','test','noncore','test_noncore']:
    cells=defaultdict(list)
    for r in scopes[subset]:cells[r['transition'],r['package']].append(r)
    for method in ['local','majority','one','both']:
        bystep=defaultdict(list)
        for (tr,p),g in cells.items():
            bystep[tr].append([sum(r[method]==-1 for r in g)/len(g),
              sum(r[method]>=0 and r[method]!=r['changed'] for r in g)/len(g)])
        rates=[(st.mean(x[0] for x in g),st.mean(x[1] for x in g)) for g in bystep.values()]
        sens.append(dict(scope=subset,method=method,events=len(cells),steps=len(rates),
            mean_deferred=st.mean(x[0] for x in rates),mean_error_per_row=st.mean(x[1] for x in rates)))
save('equal_weight',sens)
cost=[]
for scope in ('all','test','test_noncore'):
    for x in metrics:
        if x['scope']!=scope:continue
        for w in [0,0.01,0.05,0.1,0.25,0.5,1]:
            err=x['fp']+x['fn'];deferred=x['deferred_pos']+x['deferred_neg']
            cost.append(dict(scope=scope,method=x['method'],review_cost=w,errors=err,reviews=deferred,loss=(err+w*deferred)/x['n']))
save('cost',cost)
summary=dict(scheduled=len(index),paired=len(audit),releases=len(set(x['release'] for x in audit)),steps=len(set(x['transition'] for x in pairs)),
    target_steps=len(pairs),packages=len(set(x['package'] for x in rows)),observations=len(rows),
    **{k:sum(r[k] for r in audit) for k in ['manifest_rows','bom_rows','matched','exact','projected']},
    **{k:sum(r[k] for r in pairs) for k in ['old_only','new_only']})
(OUT/'counts.json').write_text(json.dumps(summary,indent=2)+'\n',encoding='utf8')
print(summary)
for m in metrics:
    if m['scope'] in ['all','test','noncore','test_noncore','23.05','24.10'] and m['method'] in ['local','majority','one','both','frequency','single']:
        print(' '.join(map(str,m.values())))
