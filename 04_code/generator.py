"""Check which version suffix pattern is visible in the OpenWrt tagged generator.
Save the audit lines for offline inspection. This does not authenticate an actual build."""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import csv, hashlib, time, requests
root=Path(__file__).resolve().parents[1]
dest=root/'02_evidence'
def check(v):
    url='https://raw.githubusercontent.com/openwrt/openwrt/v'+v+'/scripts/package-metadata.pl'
    row=dict(release=v,url=url,sha256='',line='',revision_statement='',kernel_statement='',status='unavailable')
    for i in range(3):
        try:
            a=requests.get(url,timeout=15);a.raise_for_status()
            lines=a.content.decode('utf-8').splitlines()
            row['sha256']=hashlib.sha256(a.content).hexdigest()
            start=next(j for j,t in enumerate(lines) if t.startswith('sub gen_image_cyclonedxsbom'))
            for j in range(start,min(len(lines),start+100)):
                t=lines[j].strip()
                if t.startswith('$version =~ s/'):
                    row['line']=j+1
                    row['revision_statement']=t
                if 'kernel|kmod-' in t:
                    row['kernel_statement']=t
                    break
            row['status']='observed' if row['line'] else 'inspect'
            break
        except (requests.RequestException,StopIteration): time.sleep(1+i)
    return row
if __name__=='__main__':
    ids=sorted({r['release'] for r in csv.DictReader((dest/'index.csv').open()) if r['status']=='ok'})
    with ThreadPoolExecutor(3) as pool: rows=list(pool.map(check,ids))
    with (dest/'generator.csv').open('w',newline='',encoding='utf8') as f:
        w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
    print([(r['release'],r['status']) for r in rows])
