# vuln-radar

> Security operations vulnerability prioritization powered by multi-source advisory aggregation, with EPSS, KEV and CVSS scoring.

**安全运维漏洞处置优先级研判系统** —— 把分散在各厂商站点的安全公告按 CVE 对齐，量化每个漏洞的危险分，帮助安全运维人员排定先修哪一个。

同一个漏洞常被多家厂商分别发公告，分散在各站点的公告既难横向比较，也看不出它到底有多严重。本项目把 8 个安全公告站点的数据按 CVE 编号对齐，用"被几家同时通告"作为危险度信号之一，再结合 CISA KEV、FIRST EPSS、CVSS 三个公开数据源计算四维危险分，最终输出一份面向安全运维的**漏洞处置优先级研判报告**（按危险分排序、标注优先处置项）与可交互的"报纸版"页面。

## 它能做什么

- **采集**：自主实现的 Python 爬虫，覆盖 Debian、Ubuntu、Red Hat、Arch、Nginx、Apache、PostgreSQL、OpenSSL 八个站点，三种抓取模式（详情页 / 整页 / API），带重试与增量跳过
- **清洗**：每站点一套解析规则，归一为「公告表」和「公告-CVE 映射表」两张 CSV
- **富化与研判**：KEV 在野利用(30) + EPSS 百分位(25) + CVSS(25) + 多站提及(20)，四维线性相加得危险分
- **安全**：敏感字段用 Fernet 字段级加密，密钥与数据分离，报告优先读密文
- **可视化**：5 张纯 SVG 统计图 + 世界表月度趋势组合图 + CVE×通告方矩阵 + 可拖拽排版的报纸版页面
- **可选**：LLM 把英文漏洞描述改写成中文研判；世界表展示近 24 个月全球 CVE 披露与在野利用趋势

源码仓库：<https://github.com/ShiXz05/vuln-radar>

## 数据流

```
8 个公告站点
    │  01_crawl.py        抓取，原样存到 data/raw/
    ▼
02_parse.py              8 套规则清洗 → 两张 CSV
    │
    ▼
02b_enrich.py            EPSS + KEV + NVD/Red Hat CVSS → 四维危险分
    │  02c_narrative.py   （可选）LLM 中文研判
    │  02d_timeline.py    （可选）世界表趋势
    ▼
03_report.py / 03b_newspaper.py   渲染 HTML
    │  04_secure.py       敏感字段加密（可与渲染并行）
    ▼
report.html / newspaper.html
```

每个脚本可单独运行，某一步规则写错只需重跑那一步。

## 快速开始

```bash
# 1. 安装依赖（仅一个）
pip install -r requirements.txt

# 2. 依次运行（在项目根目录执行）
python scripts/01_crawl.py       # 采集
python scripts/02_parse.py       # 清洗
python scripts/02b_enrich.py     # 富化 + 危险分（无需任何 key 即可跑通）

# 3. 生成可视化
python scripts/03_report.py      # 安全运维主报告 report.html
python scripts/03b_newspaper.py  # 报纸版 newspaper.html
```

跑完用浏览器打开 `report.html` 或 `newspaper.html` 即可。所有输出目录会自动创建，无需手动建 `data/`。

> 首次采集需要联网访问各公告站点，耗时取决于网络。EPSS / KEV 结果按日缓存在 `data/raw/enrich/`，重复运行不会重复请求。

## 可选配置

以下两项配置均为可选，不配置也能跑通主流程。项目不包含任何真实密钥。

### 1. NVD API Key（补拉 CVSS / 描述 / CPE）

`02b_enrich.py` 和 `02d_timeline.py` 通过环境变量读取，不设时自动用 Red Hat 自带评分、世界表接口走匿名限流。

```bash
# macOS / Linux
export NVD_API_KEY=你的key
python scripts/02b_enrich.py

# Windows PowerShell
$env:NVD_API_KEY="你的key"
python scripts\02b_enrich.py
```

可用 `NVD_TOP_N=500` 控制补拉条数（默认 300）。免费 key 在 [NVD 官网](https://nvd.nist.gov/developers/request-an-api-key) 申请。

### 2. LLM Key（中文研判）

复制示例文件为 `key.txt`，按模板填一行三字段：

```
https://your-base-url.com/v1,model-name,your-api-key
```

然后运行：

```bash
python scripts/02c_narrative.py
```

`key.txt` 已被 `.gitignore` 排除，不会被提交；缺 key 时脚本会安全跳过，不影响其他功能。

## 危险分模型

| 维度 | 满分 | 数据源 |
| --- | --- | --- |
| KEV 在野利用 | 30 | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| EPSS 百分位 | 25 | [FIRST EPSS](https://www.first.org/epss/) |
| CVSS 严重度 | 25 | [NVD](https://nvd.nist.gov/) / Red Hat |
| 多家提及 | 20 | 本地 `advisory_cve.csv` |

## 目录结构

```
.
├── scripts/
│   ├── 01_crawl.py         采集：按站点模式抓页面 → data/raw/
│   ├── 02_parse.py         解析：8 套规则清洗 → 两张 CSV
│   ├── 02b_enrich.py       富化：EPSS/KEV/CVSS，算四维危险分
│   ├── 02c_narrative.py    （可选）LLM 中文研判，读 key.txt
│   ├── 02d_timeline.py     （可选）世界表：月度披露与在野利用趋势
│   ├── 04_secure.py        Fernet 字段级加密 → data/secure/
│   ├── 03_report.py        安全运维主报告 report.html（按危险分排处置优先级）
│   ├── 03b_newspaper.py    报纸版 newspaper.html
│   ├── common.py           共享工具：路径 / HTTP / 转义 / CSV
│   └── crypto_util.py      Fernet 封装 + 统一数据读取（密文优先）
├── key.example.txt         LLM 配置模板（复制为 key.txt 使用）
├── requirements.txt        依赖声明
└── data/                   运行时生成，全部被 .gitignore 排除
    ├── raw/                原始页面与接口响应（含缓存）
    ├── clean/              两张 CSV + 富化/研判/时间轴结果
    ├── secure/             加密后的数据
    └── figures/            报告配图
```

## 安全说明

- **密钥与数据分离**：Fernet 密钥存 `data/secret.key`（chmod 600），与密文目录 `data/secure/` 分离；两者都不提交
- **密文优先读取**：报告脚本先读密文，密文不存在或解密失败才降级读明文
- **交付前删明文即可**：删除 `data/clean/` 后，仅凭密文与密钥仍能生成报告
- **完整性校验**：Fernet 内含 HMAC，密文被篡改时解密报错，不会输出被污染内容
- **来源合规**：只采集公开公告页面，列表—详情型站点设置抓取间隔，避免对目标站点造成压力
- **不编造**：LLM 研判仅基于 NVD 英文原文改写，硬约束禁止编写复现步骤 / PoC

## 依赖

仅 `cryptography>=41.0`，其余均为 Python 标准库。

## 参考数据源

Debian Security Tracker · Ubuntu USN · Red Hat Security Data API · Arch Linux Security Tracker · Nginx · Apache HTTP Server · PostgreSQL · OpenSSL · CISA KEV · FIRST EPSS · NVD · MITRE CVE
