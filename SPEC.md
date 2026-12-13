# Logveer 规格（v3，2026-12-12）

## 定位

Logveer 是给大模型用的命令行 + MCP 工具，用来对比故障运行的日志和正常运行的日志，目标是让大模型排查大日志（几十 MB 到几 GB）**更便宜、更快**。

- 真实大模型 A/B（`bench/README.md`）表明：会写脚本的大模型助手自己就能找到大部分故障，加 Logveer 不显著提高找到率。Logveer 的实测价值在于大日志：300 MB–2 GB 的 10 对上，每找到一个故障的费用约减半，耗时约减少 70%。
- 主指标：大模型每找到一个故障的**花费与耗时**，同时要求找到率不下降（`bench/run_llm_ab.py`、`bench/make_large_pairs.py`）。
- 完全开源、不收费，许可证 Apache-2.0（`LICENSE`、`NOTICE`）。
- 发布后用 4–6 周看真实使用（安装量、主动反馈），达不到就停止投入，留作开源作品。
- 桌面版（Tauri）已于 2026-12-12 冻结，并移出本仓库。

## 原则

- 纯本地运行，不上传日志；返回给大模型的内容默认脱敏（IP、邮箱、密钥、设备号、用户名路径）。
- 每次回复都很小，带原文件行号，并有字节上限，避免占满大模型的上下文。
- 大文件先建索引再回答：
  - MCP 服务把索引留在内存里，第一次调用后每次约 1 秒内返回；第一次调用时向客户端报告进度。
  - 命令行在 macOS、Linux 上通过后台进程共享索引。
- 大日志与小日志：只要有一份文件超过 20 万行或 50 MB，就算大日志，大模型只通过工具查，不读原文；其余为小日志，大模型直接读原文，Logveer 用来指位置。`overview` 的 `size:` 行会说明属于哪一种。

## 架构

```text
logveer/
├── Cargo.toml                 # Workspace：crates/logveer-core、crates/logveer-cli
├── crates/logveer-core/src/   # 纯 Rust 核心，可单测
│   ├── indexer.rs / line_index.rs / bundle.rs   # 流式索引、分阶段打开、.gz/.zip/.tar.*、bugreport
│   ├── timestamp.rs / drain.rs                  # 时间戳与 PID/TID/tag；Drain 模板聚类
│   ├── diff_engine.rs / domain.rs               # 语义差异、数值漂移、首个分叉点、耗时回归、降噪
│   ├── segment_matcher.rs                       # 跨文件片段定位、t=0 对齐
│   ├── clues.rs / hint.rs / incidents.rs        # 给大模型的线索包、问题描述解析、事故清单
│   ├── bugreport.rs / modem.rs / decoder.rs     # Android bugreport 结构、3GPP、外部解码器
│   ├── analysis.rs (+ analysis/compare.rs)      # 编排、可比性判断、目录配对
│   ├── redactor.rs                              # 本地可逆脱敏
│   └── synth.rs / scenarios.rs                  # 带故障真值的合成日志与示例
├── crates/logveer-cli/src/    # 命令行与 MCP（stdio）
├── skills/logveer/SKILL.md    # 给大模型的用法说明
└── bench/                     # 评测脚本与结果（见 bench/README.md）
```

## 命令行与 MCP

| 命令行 | MCP 工具 | 作用 |
| :--- | :--- | :--- |
| `logveer overview` | `overview` | 各文件行数、时间跨度、日志种类、可比性、建议的 App 与领域、规模、第一页差异 |
| `logveer clues` | `get_clues` | 最多 5 个区域的线索包，带前后文与正常日志里的对应片段 |
| `logveer page` / `logveer diff` | `diff` / `diff_logs` | 差异分页（分页文本）/ 全部差异（JSON） |
| `logveer count` | `count` | 在模板上 grep，好坏两边每份文件的次数与行号 |
| `logveer view` / `logveer lines` | `get_lines` | 按行范围读原文 |
| `logveer segments` | `find_similar_segments` | 在另一份日志里找最相似的片段 |
| `logveer redact` / `logveer export` / `logveer sample` | | 本地脱敏、导出报告、生成示例日志 |
| `logveer call <tool> <json>` | | 从命令行直接调用某个 MCP 工具 |

通用参数：`--app NAME|auto` / `--pid` / `--tag`（MCP 用 `filter`）只看某个 App、进程或 tag，筛选后的行号仍是原文件的行号。`--app` 按每次 `Start proc` 到进程结束的时间窗取 pid，长日志里被别的进程复用的同号 pid 不算。

## 下一步

- 大日志难题集（跨机、干扰、半数不写包名）两轮 7/12、6/12；短板是跨机型的静默故障，筛选后 `get_clues` 也只在 2/12 对上直接盖住故障。
- 分发：
  - 打 `v*` 标签正式发布（试跑已通过）；macOS 二进制签名与公证；
  - 验证 Linux 包与 Homebrew；
  - 仓库公开后提交 MCP 目录。
