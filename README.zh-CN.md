# Logveer

给大模型助手用的大日志对比工具（命令行 + MCP）：对比"失败那次"和"正常几次"的日志，把差异压缩成少量带行号的线索，让 Claude Code / Cursor 等排查几百 MB 到 GB 级日志时更便宜、更快。

实测（`bench/README.md`“真实大模型 A/B”）：大模型助手配上 Logveer，找到故障的比例与不配时相当（不显著），在 300 MB–2 GB 半合成大日志上费用少约 40%、耗时约减半（MCP 版第 4 轮达到 10/10，每找到一个约 0.17 美元）；在 12 对 64–155 MB 的真实 Kubernetes CI 日志上与不用 Logveer 没有可测出的差别（同为 9/12，每找到一个约 0.26 对 0.27 美元，中位耗时 43 对 40 s）。它不是用来找到大模型找不到的问题。

开源，[Apache-2.0](LICENSE)，没有文件大小、数量或功能限制。English: [README.md](README.md)；安装与接入 Claude Code / Cursor / Codex 见 [docs/QUICKSTART.md](docs/QUICKSTART.md)，贡献说明见 [CONTRIBUTING.md](CONTRIBUTING.md)。产品规格见 [SPEC.md](SPEC.md)，开发约定见 [AGENTS.md](AGENTS.md)。

## 安装

```bash
brew install pilafbigking/tap/logveer                                                            # macOS / Linux (Homebrew)
curl -fsSL https://raw.githubusercontent.com/pilafbigking/logveer/main/scripts/install.sh | sh   # macOS / Linux，校验 SHA-256
cargo install --path crates/logveer-cli                                                          # 从源码
```

预编译包：`scripts/dist.sh`（macOS 通用）、`scripts/dist_linux.sh`（Linux x86_64 / aarch64 静态 musl）、`scripts/dist.ps1`（Windows）；打 `v*` 标签时 `.github/workflows/release.yml` 自动构建并挂到草稿 Release（附 `SHA256SUMS`）。Homebrew 配方模板在 `packaging/homebrew/`，MCP 目录登记草稿是 `server.json`。

## 构建

```bash
export PATH="/opt/homebrew/opt/rustup/bin:$PATH"   # Homebrew rustup
cargo build --release -p logveer-cli               # 产物：target/release/logveer
```

## 用法

```bash
# 生成一组带已知故障的示例日志
logveer sample --out /tmp/lf --size-mb 10

# 坏日志对比 1 份或多份正常日志（支持 .gz / .zip）
logveer diff --good /tmp/lf/good0.log --good /tmp/lf/good1.log --bad /tmp/lf/bad.log
logveer diff ... --json            # 机器可读；加 --all-lines 列出每条差异在坏日志里的全部行号
logveer diff ... --mute 7,12       # 屏蔽噪音模板

# 选中坏日志的一段，到正常日志里找最相似的区间
logveer segments --good ... --bad ... --source bad --lines 1200:1240

# 整机日志（完整 adb logcat）：只对比目标 App 的进程，或只看某些 tag
logveer diff --good g0.log --good g1.log --bad bad.log --app com.example.app
logveer diff ... --app auto    # 自动选"每次运行都启动并显示到前台"的 App；不筛选时结果里也会提示它
logveer diff ... --tag OkHttp,NetworkMonitor   # 也可用 --pid 1234；多个条件取并集

# 读某个文件的若干条（多行堆栈算一条）
logveer lines --good ... --bad ... --file bad --from 1200 --limit 20

# 导出单文件 HTML 报告（默认脱敏，可直接发给同事；--no-redact 关闭）
logveer export --html report.html --good ... --bad ... --app auto

# 直接看原始行，不做分析（1 GB 约 0.3 s）
logveer view big.log --from 7000000 --limit 20

# 大文件：stderr 打出"行已可读"和分析进度
logveer diff ... --progress

# 本地脱敏（IP、邮箱、密钥、IMEI/IMSI、MAC、用户名路径）
logveer redact app.log --map
```

## 给 Claude Code / Cursor 用（MCP）

```bash
claude mcp add logveer -- /绝对路径/target/release/logveer mcp
```

Claude Desktop：在 Release 页面下载 `logveer-mcp-<版本>.mcpb` 后打开即可。这一个文件同时支持 macOS、Linux 和 Windows。

工具：

- `overview`：从这里开始。返回各文件概况、可比性、建议筛选的 App、第一页差异，并按大小提示用哪种方式查。
- `get_clues`：线索包。
- `diff`：差异分页。
- `count`：在模板上 grep，好坏两边对照。
- `get_lines`：按行号读原文。
- `find_similar_segments`：在另一份日志里找相似的片段。
- `diff_logs`：旧版 JSON 接口。

给大模型的用法说明在 [`skills/logveer/SKILL.md`](skills/logveer/SKILL.md)。

**大日志与小日志：** 只要有一份文件超过 20 万行或 50 MB，就是大日志。大日志上，大模型应通过 Logveer 的工具查，不要自己读原文。其余都是小日志，大模型直接读、grep 原文，Logveer 只用来指位置和对照。

- 返回内容默认先脱敏，传 `redact: false` 可关闭。
- 都可传 `filter: {"apps": [...], "pids": [...], "tags": [...]}`，只对比部分进程或 tag。
- 同一组文件和筛选条件不变时，复用上次的索引。第一次调用要建索引（内置 SSD 上每 GB 约 10–20 s），客户端要求时会报进度。
- 命令行的 `overview` / `page` / `count` / `clues` / `call` 在 macOS 和 Linux 上共用一份索引：第一次调用会启动一个后台 `logveer` 进程，空闲 15 分钟后自动退出。设 `LOGVEER_NO_DAEMON=1` 可关闭。

**为什么要筛选：** 整机日志里其他 App 的后台活动每次都不一样，不筛选时正常对正常也会报上百条（见 [bench/README.md](bench/README.md)）。

**`--app` 的原理：** 在每份文件里找 Android 的 `Start proc <pid>:<包名>` 行，得到这次运行的进程号，所以录日志要从 App 启动前开始（先强制停止）。找不到会报错，这时改用 `--pid` 或 `--tag`。系统关于这个 App 的报告也会保留，比如 DNS 解析失败、ANR、进程崩溃或被杀。具体条件是：其他进程的行里出现了完整包名，并且 tag 是 `ActivityManager` / `InputDispatcher` / `NetdEventListenerService` / `DropBoxManagerService` / `lowmemorykiller` / `lmkd` 之一，或级别是 E/F。

**行号：** 筛选后结果里的行号仍是原文件的行号。

## 现状

- 测试：`cargo test --workspace`；性能与规格尺寸测试带 `#[ignore]`，用 `--release -- --ignored --nocapture` 跑。
- 评测：见 [bench/README.md](bench/README.md)。
- 桌面版已于 2026-12-12 冻结并移出本仓库。
