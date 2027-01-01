from pathlib import Path
import csv
from openpyxl import Workbook,load_workbook
from openpyxl.styles import PatternFill,Font,Alignment
from openpyxl.utils import get_column_letter as col
from openpyxl.worksheet.table import Table,TableStyleInfo
from openpyxl.worksheet.properties import PageSetupProperties
from openpyxl.formatting.rule import DataBarRule
root=Path(__file__).resolve().parents[1]
def data(file):
    with (root/'03_results'/file).open(encoding='utf-8-sig') as f:return list(csv.DictReader(f))
book=Workbook(); book.remove(book.active)
def tab(title,caption,note,columns,rows,widths,ratios=(),bars=(),height=24):
    s=book.create_sheet(title);s.sheet_view.showGridLines=False;s.sheet_view.zoomScale=86
    s.sheet_properties.pageSetUpPr=PageSetupProperties(fitToPage=True)
    s.page_setup.orientation='landscape';s.page_setup.fitToWidth=1;s.page_setup.fitToHeight=0
    for i,w in enumerate(widths,1):s.column_dimensions[col(i)].width=w
    for i,value in [(1,caption),(2,note)]:
        s.merge_cells(start_row=i,start_column=1,end_row=i,end_column=len(columns))
        c=s.cell(i,1,value);c.font=Font(name='Microsoft YaHei',size=15 if i==1 else 10,bold=i==1,color='FFFFFF' if i==1 else '124C55')
        c.fill=PatternFill('solid',fgColor='14364B' if i==1 else 'E2F3F0')
        c.alignment=Alignment(vertical='center',indent=1,wrap_text=True);s.row_dimensions[i].height=35
    s.append(columns)
    for r in rows:s.append(r)
    for i,row in enumerate(s.iter_rows(min_row=3),3):
        s.row_dimensions[i].height=height if i!=3 else 32
        for j,c in enumerate(row,1):
            c.alignment=Alignment(vertical='center',horizontal='left' if isinstance(c.value,str) else 'center',wrap_text=True)
            c.font=Font(name='Microsoft YaHei',size=10,bold=i==3,color='FFFFFF' if i==3 else '16394A')
            c.fill=PatternFill('solid',fgColor='086C69' if i==3 else 'F0F5F8' if i%2==0 else 'FFFFFF')
            if i>3 and j in ratios:c.number_format='0.000%'
            if i>3 and str(c.value).startswith('https://'):c.hyperlink=c.value;c.font=Font(name='Calibri',color='136D91',underline='single')
    s.freeze_panes='C4';s.auto_filter.ref=f'A3:{col(len(columns))}{s.max_row}'
    s.print_title_rows='1:3'
    for c in bars:s.conditional_formatting.add(f'{col(c)}4:{col(c)}{s.max_row}',DataBarRule(start_type='num',start_value=0,end_type='max',color='8DD2C8'))
    return s
cols=['范围','观察行','发生变化','可见的变化','漏记','误报','漏记 / 变化']
scopes={'all':'六目标主样本','23.05':'23.05 系列','24.10':'24.10 系列','25.12':'25.12 留出系列','ARM':'ARM','MIPS':'MIPS','x86':'x86','noncore':'去除核心包','test_noncore':'留出系列去核心包'}
main=data('metrics.csv')
rr=[]
for k,name in scopes.items():
 r=next(r for r in main if r['scope']==k and r['method']=='local')
 rr.append([name]+[int(r[f]) for f in ('n','changes','tp','fn','fp')]+[int(r['fn'])/int(r['changes'])])
tab('主结果','01    版本字段能反映多少包修订变化？','参考为发行包清单的版本字符串。各行范围有重叠，不得相加。结果不能解释为安全补丁识别率。',cols,rr,[28,15,16,19,13,12,20],[7],[5])
method={'local':'本地版本','majority':'本地 + 跨架构多数票','one':'至少一个家族一致','both':'两个家族一致','frequency':'开发集频率表','defer_stable':'所有本地相同项转人工','single':'首个可比参照 + 本地','peer_only':'仅其他架构多数票'}
rr=[]
for r in main:
 if r['scope'] not in ['test','all','test_noncore']:continue
 rr.append([{'test':'25.12','all':'主样本','test_noncore':'25.12 去核心'}[r['scope']],method[r['method']]]+[int(r[x]) for x in ['n','fp','fn','deferred_pos','deferred_neg']]+[float(r[x]) for x in ['coverage','risk','all_positive_recovery']])
tab('策略对照','02    判错与转人工需要分别计算','已决错误率仅以自动决策为分母。变化找回率用全部真实变化作分母，转人工不算自动找回。',['范围','策略','观察行','误报','漏记','转人工有变化','转人工无变化','覆盖率','已决错误率','变化找回率'],rr,[19,30,12,10,10,18,18,15,16,17],[8,9,10])
rr=[[r['transition']]+[int(r[k]) for k in ['rows','changed','missed','missed_events','vote_errors','held']] for r in data('transitions.csv')]
tab('分版本对','03    逐次发行的变化与漏记','事件按相邻版本对和包名去重。单个事件可能涉及多个构建目标。',['相邻版本','观察行','变化','本地漏记','漏记事件','表决错误','双家族转人工'],rr,[32,13,12,16,16,16,18],bars=[4])
rr=[[r['group'],method[r['method']]]+[int(r[x]) for x in ('n','changes','fn','fp','deferred_pos','deferred_neg')]+[float(r['coverage'])] for r in data('extension_metrics.csv')]
tab('三个新增目标','04    固定原参照组后再检查','三个目标均来自 OpenWrt 25.12，互不提供标签。未覆盖独立厂商。',['家族','策略','观察行','变化','漏记','误报','转人工有变化','转人工无变化','覆盖率'],rr,[12,30,12,12,12,12,19,19,18],[9])
rr=[[int(r['n_targets']),int(r['minimum']),round(float(r['expected']),3),int(r['maximum'])]for r in data('peer_availability.csv')]
tab('参照数量','05    可用参照减少时的错误数','在 25.12 对各家族分别穷举 16 个可用目标子集。给出各家族统计量之和，不是概率置信区间。',['可用参照目标数','最少判错','均匀子集平均判错','最多判错'],rr,[26,22,29,22])
with (root/'05_literature/literature.csv').open(encoding='utf-8-sig') as f:ref=list(csv.reader(f))
tab('文献','06    选题与实证研究文献表','23 篇纳入文献。正式论文与预印本按所引版本区分。横向滚动可见链接。',ref[0],ref[1:],[25,14,23,40,32,24,45,43,46],height=65)
dest=root/'实验结果与文献.xlsx';book.save(dest)
b=load_workbook(dest,read_only=True);assert b.worksheets[0]['E4'].value==343 and b.worksheets[-1].max_row==26
print([(s.title,s.max_row) for s in b])
