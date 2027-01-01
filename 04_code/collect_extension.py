import csv
from concurrent.futures import ThreadPoolExecutor
from collect import TARGETS,BASE,collect
if __name__=='__main__':
    extensions={'x86/legacy':'x86','ramips/mt7620':'MIPS','bcm27xx/bcm2711':'ARM'}
    TARGETS.update(extensions)
    with ThreadPoolExecutor(4) as pool:
        rows=list(pool.map(collect,[('25.12',i,t) for i in range(8) for t in extensions]))
    with (BASE/'extension.csv').open('w',encoding='utf8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
