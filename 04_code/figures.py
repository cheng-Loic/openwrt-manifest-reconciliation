"""Render the article figures from archived results, without network access."""
from pathlib import Path
import csv
import matplotlib as mpl
mpl.use('Agg')
import matplotlib.pyplot as plt
root=Path(__file__).resolve().parents[1]
out=root/'01_paper'
def read(name):
    with (root/'03_results'/name).open() as f:return list(csv.DictReader(f))
mpl.rcParams.update({'font.size':9,'font.family':'DejaVu Sans','axes.spines.right':False,
  'axes.spines.top':False,'axes.spines.left':False,'axes.edgecolor':'#bcc9ce','axes.labelcolor':'#213846',
  'xtick.color':'#334854','ytick.color':'#334854','pdf.fonttype':42,'axes.axisbelow':True})
def save(f,name):
    f.savefig(out/(name+'.pdf'),bbox_inches='tight',metadata={'CreationDate':None})
    f.savefig(out/(name+'.png'),dpi=260,bbox_inches='tight')
    plt.close(f)
rows=read('transitions.csv')
fig,ax=plt.subplots(figsize=(7.1,2.32))
colors=['#205577']*5+['#117b71']*8+['#ad501c']*7
y=[int(r['missed']) for r in rows]
ax.bar(range(20),y,color=colors,width=.71)
ax.set_xticks(range(20),[r['transition'].split('.')[-1] for r in rows])
ax.set(xlim=(-.65,19.65),ylim=(0,94),ylabel='Missed changes',xlabel='Destination point release within each series')
ax.set_yticks([0,20,40,60,80]);ax.grid(axis='y',color='#e3eaee')
for i,h in enumerate(y):ax.text(i,h+2,str(h),ha='center',fontsize=8,color=colors[i])
for x in [4.5,12.5]:ax.axvline(x,color='#bdc8d0',lw=.8)
for x,t in [(2,'23.05'),(8.5,'24.10'),(16,'25.12')]:ax.text(x,87,t,ha='center',weight='bold',color=colors[int(x)])
save(fig,'transitions')
rows=read('peer_availability.csv')
fig,(a,b)=plt.subplots(1,2,figsize=(7.1,2.5),gridspec_kw={'wspace':.36})
for ax in (a,b): ax.grid(axis='y',color='#e3eaee')
x=range(1,5)
lo,mid,hi=([float(r[k]) for r in rows[1:]] for k in ['minimum','expected','maximum'])
a.vlines(x,lo,hi,color='#a6c8c7',lw=6)
a.scatter(x,mid,color='#0b7069',zorder=3,s=35)
for i,v in zip(x,mid):a.text(i+.13,v+.5,f'{v:.1f}',fontsize=8,color='#12454c')
a.set(xlim=(.55,4.65),ylim=(0,32),ylabel='Wrong decisions',xlabel='Available reference targets',xticks=[1,2,3,4])
a.set_title('A    Reference availability',loc='left',fontweight='bold',fontsize=10)
data=[r for r in read('metrics.csv') if r['scope']=='test' and r['method'] in ['majority','one','both']]
z=[int(r['deferred_neg'])+int(r['deferred_pos']) for r in data]
b.bar([0,1,2],z,color=['#205577','#117b71','#ad501c'],width=.56)
for i,n in enumerate(z):b.text(i,n+10,str(n),ha='center',weight='bold',color='#20364a')
b.set(ylim=(0,455),ylabel='Referrals for manual review',xticks=[0,1,2],xticklabels=['Vote','One','Both'],xlabel='Policy with all four targets')
b.set_title('B    Same error count, different work',loc='left',fontweight='bold',fontsize=10)
save(fig,'decisions')
