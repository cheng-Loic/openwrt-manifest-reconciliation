"""Download only public release documents. Verify each pair against its published digest."""
import csv, hashlib, json, time, re, threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import requests

BASE = Path(__file__).resolve().parents[1] / '02_evidence'
TARGETS = {'x86/64':'x86','x86/generic':'x86','ath79/generic':'MIPS','ramips/mt7621':'MIPS',
           'mvebu/cortexa9':'ARM','ipq40xx/generic':'ARM'}
TRACKS = [('23.05',6),('24.10',8),('25.12',7)]
URL = 'https://downloads.openwrt.org/releases/'
tls = threading.local()
def fetch(url,file):
    if file.exists(): return file.read_bytes()
    if not hasattr(tls,'s'): tls.s=requests.Session()
    for j in range(4):
        try:
            time.sleep(.3)
            r=tls.s.get(url,timeout=(8,22))
            if r.status_code==404: return None
            r.raise_for_status()
            if r.content.startswith(b'<'): raise ValueError('HTML response')
            file.write_bytes(r.content)
            return r.content
        except (requests.RequestException, ValueError):
            if j==3: raise
            time.sleep(1+j)
def collect(spec):
    track,v,t=spec
    release=f'{track}.{v}'
    stem=f"openwrt-{release}-{t.replace('/','-')}"
    dest=BASE/'raw'/release/t.replace('/','_')
    dest.mkdir(parents=True,exist_ok=True)
    url=f'{URL}{release}/targets/{t}/'
    row=dict(track=track,release=release,number=v,target=t,family=TARGETS[t],url=url,folder=dest.relative_to(BASE).as_posix(),manifest='',bom='',status='')
    try:
        buf=fetch(url+'sha256sums',dest/'sha256sums')
        if buf is None:raise ValueError('no index')
        sums={f.removeprefix('./'):h for h,f in re.findall(r'(?m)^([a-fA-F0-9]{64})\s+\*?([^\r\n]+)',buf.decode())}
        for k,suffix in [('manifest','.manifest'),('bom','.bom.cdx.json')]:
            name=stem+suffix
            if name not in sums:raise ValueError('no '+k+' in index')
            b=fetch(url+name,dest/name)
            if not b or hashlib.sha256(b).hexdigest()!=sums[name]:raise ValueError('unverified '+k)
            row[k]=name
        row['status']='ok'
    except Exception as e: row['status']=str(e)[:150]
    print(release,t,row['status'],flush=True)
    return row
if __name__=='__main__':
    specs=[(s,i,t) for s,last in TRACKS for i in range(last+1) for t in TARGETS]
    with ThreadPoolExecutor(4) as pool: rows=list(pool.map(collect,specs))
    with (BASE/'index.csv').open('w',encoding='utf8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
