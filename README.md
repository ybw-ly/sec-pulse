# 开源安全脉冲 · OSS Security Pulse

> **2026-12-20 六站更新**　[本机入口](http://127.0.0.1:8779/) · [逐源审计](../deliverables/intel-suite-20261220/report.html) · [界面预览](../deliverables/intel-suite-20261220/preview.html)
>
>
> 默认使用浅色报刊版式，可在页首切换深色。选择「信源体检」查看本站最近采集状态，按异常、新增、变更或停用筛选。文末旧版实测数字仅对应各自的测试时间。[界面维护说明](../tools/intel-suite/README.md)

本地自托管的「开源软件安全情报聚合站」：聚合 40 个公开漏洞库 / 开源供应链 / 安全研究 / 中文社区来源，用规则 + **本地小模型（Ollama `qwen3:14b`）** 做中文摘要、标题中文化、分类/严重度研判与每日开源安全简报。数据只落本机 SQLite，正文不出本机，不调用任何云端 LLM API。

- 目录：`<WORKSPACE>\agentworkplace3\sec-pulse`
- 启动：双击 `run.bat`，或 `C:\py\pythonw.exe -X utf8 <WORKSPACE>\agentworkplace3\sec-pulse\server\app.py`
- 依赖：Python 3.12 标准库 + SQLite（零第三方依赖）；本地模型 Ollama `qwen3:14b`（回退 `gpt-oss:20b`）
- 浏览器：`http://127.0.0.1:8779/`

## 页面

| 页面 | 路径 | 内容 |
|---|---|---|
| 情报流 | `/` | 时间窗口（24h/3d/7d/30d）、类别/严重度/生态/来源分组筛选、搜索、最热/最新/最高危排序、CVE/KEV/恶意包徽章、详情弹窗（含相关情报）、手动刷新源 |
| 威胁雷达 | `/radar.html` | KEV 最新在野利用、高危漏洞榜、受影响开源生态分布、活跃开源项目/组件、恶意包与供应链动态 |
| 每日简报 | `/briefing.html` | 类别精选、本地小模型主线简报（lead + bullets + watch + focus）、最新 KEV、来源健康；24h/48h/7d |
| 来源健康 | `/sources.html` | 40 个来源状态、最近抓取时间、条目/新增、耗时、累计、错误信息；分组筛选；刷新 |

## 架构

```
config/sources.json (40 sources) ──► server/ingest.py ──► 规则标注 server/classify.py ──► SQLite data/secpulse.db
   RSS/Atom · CISA KEV JSON · GitHub Advisories API · NVD API 2.0 · Openwall oss-security
                                            │
                                            ▼
                    server/llm.py（Ollama qwen3:14b, think:false, format:json）
                     每批 40 条 · 并发 1 · 队列上限 260 · ~1.5–3.5s/条
                     输出：title_zh / summary_zh / category / severity / affected / ecosystem / tags
                                            │
        server/queries.py + server/briefing.py ──► HTTP API ──► web/* 静态前端（原生 JS）
```

- `server/common.py`：配置/时间/文本/HTTP（按来源分别走代理或直连，失败自动切换）
- `server/lexicon.py`：8 类别（在野利用/漏洞公告/供应链安全/恶意软件包/研究分析/工具与生态/政策合规/安全资讯）、5 严重度（critical/high/medium/low/info）、27 个开源生态关键词、项目名词典
- `server/db.py`：SQLite WAL，表 `articles` / `sources` / `ingest_log` / `kv` / `translations`
- 调度：主循环每 45s 找出到期来源（按每源 `refresh_minutes`）并发抓取；LLM worker 后台按 `is_kev DESC, weight DESC, published_at DESC` 富化；简报结果按 日期|窗口 缓存在 `kv`
- 本地模型护栏：`think:false`、`num_predict=300`、摘要截断 320 字、失败重试 1 次后标 `failed`、LLM 猜测的 ecosystem 必须能在标题/摘要文本中找到证据

## API 一览

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/health` | 服务/版本/uptime/文章数/启用源数/刷新状态 |
| GET | `/api/stats?window=24h` | 脉冲统计（总量、环比、严重/高危、KEV、恶意包、LLM 进度、类别/等级/生态分布、7 天趋势、来源健康） |
| GET | `/api/articles?window=&category=&severity=&ecosystem=&group=&source=&kev=1&cve=1&malicious=1&q=&sort=hot&limit=30&offset=0` | 情报列表 |
| GET | `/api/article?id=N` 或 `/api/articles/N` | 详情 + 共享 CVE 的相关情报 |
| GET | `/api/radar` | 威胁雷达数据 |
| GET | `/api/briefing?window=24h` | 简报结构数据 |
| GET / POST | `/api/briefing/ai?window=24h&force=0|1` | 本地小模型简报（GET 用缓存/按需生成，POST 可强刷） |
| GET | `/api/sources` | 来源健康清单 + 最近刷新摘要 |
| POST | `/api/refresh` | 异步刷新全部启用源（或 `{"sources":["id",...]}`） |
| GET | `/api/refresh/status` | 刷新进度 / 上一次结果 |
| GET | `/api/llm/status` | Ollama 在线/模型可用/队列（pending/done/failed/skipped） |
| POST | `/api/translate` | 本地模型按需翻译（带 SQLite 缓存） |

## 配置

`config/settings.json`：端口、代理、调度间隔、抓取超时、`llm`（model/think/num_predict/batch_per_cycle/interval_sec/queue_cap）、`briefing`。
`config/sources.json`：40 个来源（`kind`: `rss` / `cisa_kev` / `github_advisories` / `nvd_api` / `openwall`；`prefer`: `direct|proxy`；`refresh_minutes`；`max_items`）。

当前启用的 40 个来源分为五组。
- 漏洞公告（11）包括CISA KEV 在野利用目录、GitHub Security Advisories、NVD 最新 CVE、Ubuntu Security Notices、RustSec Advisory DB、oss-security 邮件列表、Exploit-DB、Alpine Linux · Announcements、Debian Security Advisories、Red Hat · Security、Debian LTS Security Advisories。
- 供应链与生态（10）包括OpenSSF 博客、Snyk Blog、Sonatype Blog、Endor Labs Blog、JFrog Blog、ReversingLabs Blog、GitHub Blog · Security、Inside Rust Security & Releases、Chainguard · Supply Chain、Docker · Security。
- 安全媒体（9）包括The Hacker News、Krebs on Security、SANS ISC、The Record、SecurityWeek、Help Net Security、LWN.net Headlines、Dark Reading、UK NCSC · News。
- 中文社区（2）包括Seebug Paper、先知社区。

## 验证（2026-12-20）

- 来源探测：`python scripts/probe_config_sources.py` → **31/31 OK**（`docs/probe_final.json`）
- 首轮抓取：12:33:48→12:34:06，**18s**，写入 **2529** 条；其中 CISA KEV 1861、NVD 100、oss-security 60、GitHub Advisories 50、Exploit-DB 47 新、先知 40、The Hacker News 40 等；来源健康 31/31 ok、0 error
- 本地模型：Ollama 0.40.24，`qwen3:14b`（Q4_K_M，9.3GB）；单条富化 ~1.3–3.5s（warm，`think:false`）；每日简报 5.6s；S4 抽样 116 条 **JSON schema 有效率 100%**、中文摘要率 100%、类别相对规则改动 4.3%、严重度改动 5.2%；3 个负对照全部判 `安全资讯/info` 且未编造 CVE
- 浏览器 E2E：`python scripts/browser_test.py`（Playwright + 系统 Chrome）→ **45/45 PASS**（桌面 1600×1100 + 移动 390×844，含筛选、搜索、排序、加载更多、详情弹窗、刷新源、雷达、简报、来源页、移动端无横向溢出、无 JS 报错）；`docs/browser_test_results.json`
- 截图：`docs/shots/final-{index,radar,briefing,sources,mobile}.png`
- 生产证据：`scripts/collect_production_evidence.py` → `docs/PRODUCTION-EVIDENCE.json`
- 调研轮次（循环协议 v3.3）：`<WORKSPACE>\brain\surveys\20261220-opensource-security-pulse\`

## 已知边界

- 部分候选源不可用（明确未启用）：CISA Advisories RSS 403、BleepingComputer 403、FreeBuf WAF HTML、安全客/安全内参 404、Socket 404、Phylum SSL 域名不匹配、MSRC blog 返回 HTML。见调研轮次 `CANDIDATES.md` / `SURVEY-MISSED.md`。
- OSV.dev、FIRST EPSS、GitLab/Debian/Alpine/RedHat 安全公告、OpenSSF Malicious Packages 明细尚未接入（回扫优先项）。
- 严重度以源数据（CVSS/KEV/规则）为主、本地模型为辅，不把模型当 CVE 事实来源；无人工金标准确率评测（F1 未测）。
- LLM 队列仅优先富化最近高权重 260 条（首批 240 + 后续新增），历史 KEV（1861 条中的旧条目）保留原文、不重复消耗模型推理。
- 仅本机 127.0.0.1；未挂公网、未加登录鉴权（如需公网访问须另做鉴权与限流）。

## 回退

- 项目目录整体停用：停止监听 8779 的 pythonw 进程即可，不影响其它服务。
- 数据回退：`data/secpulse.db` 可删除重建（下次启动自动建表并调度抓取）。配置改前备份 `config/*.bak-<tag>`。
