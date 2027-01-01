# 发行清单规则决策支持回放器

运行命令：

```powershell
F:\ARIS-tools\runtime\venv\Scripts\python.exe `
  04_code\advisory_replay.py `
  --output 03_results\decision_support\decisions.csv
```

原型逐行读取已构建好的观测数据，输出本地清单版本比较、简单多数判断，以及要求一个或两个外部架构家族支持时的稳定、变化或转人工复核结果。每个决定带有简短规则原因。

这是一份可解释的规则回放器，不是已完成的专家系统产品，也未通过专家或终端用户评价。输入数据包含研究标签 `changed`，不可把带标签的分析 CSV 当作线上输入。部署接口应只接收独立的无标签证据表。

回放核对见 `../06_audit/history/decision_support_replay.json`。13,434 条记录的多数、单家族和双家族决策与原分析字段逐行一致。
