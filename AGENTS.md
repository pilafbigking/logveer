# Logveer 开发约定（给 AI 会话与协作者）

产品与技术规格以 `SPEC.md` 为准。当前是 **v3**：给大模型用的命令行 + MCP 工具，目标是让大模型排查大日志更便宜、更快。项目以 Apache-2.0 开源。桌面版已于 2026-12-12 冻结，并移出本仓库。

## 环境

- Rust 由 Homebrew 的 rustup 提供，shell 里可能不在 PATH：先执行 `export PATH="/opt/homebrew/opt/rustup/bin:$PATH"`。
- 提交前必须通过：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`。性能测试用 `--release`。
- 回归门禁：
  - `python3 bench/run_synth.py`：5 组全中、零误报；
  - CiDiff 100 对（`bench/run_cidiff.py --skip-scale`，数据在仓库外）：F1 0.542，第 1/5/10 名 91/97/97%。

## 现状（2026-12-12）

- 核心与命令行、MCP 都已完成，共 261 个 Rust 测试（模块见 `SPEC.md`“架构”）。
- 大日志性能：
  - 2 GB + 2 GB 在内置 SSD 上 diff 18.6 s，峰值 1.49 GB；
  - 按 App 筛选时峰值 1.04 GB；
  - `.gz` / bugreport `.zip` 直接打开。
- 大模型 A/B：

  | 日志 | MCP 版（第 4–5 版） | 命令行版 | 不用 Logveer |
  | :--- | :--- | :--- | :--- |
  | 大日志 10 对（300 MB–2 GB） | 10/10，每找到一个 0.17 美元 | 8/10，0.27 美元（旧版） | 8/10，0.43 美元 |
  | 中日志 6 对（20–100 MB） | 6/6，0.20 美元 | — | 4/6，0.33 美元 |
  | 大日志难题集 12 对（跨机、干扰、半数不写包名） | 7/12、6/12（两轮），0.31–0.34 美元 | — | 0/4（只测了 300 MB 的 4 对） |
  | 小日志 11 例 | 第 5 版 2 轮 10、10，0.18 美元 | 10/11，0.14 美元 | 6/11 |

  真实 CI 大日志（Kubernetes prow 12 对，每份 64–155 MB）：用与不用 Logveer 都是 9/12，每找到一个 0.26 对 0.27 美元，没有可测出的差别（`get_clues` 只盖住 3/12，并发测试带来大量真实差异）。
  详见 `bench/README.md`。
- 大日志与小日志：只要有一份文件超过 20 万行或 50 MB，就是大日志，大模型只通过工具查；其余为小日志，大模型自己读原文，Logveer 用来指位置（`tools.rs` 的 `SMALL_LINES` / `SMALL_BYTES`）。
- 命令行通过后台进程共享索引（`daemon.rs`，Unix socket，空闲 15 分钟退出）。MCP 首次调用时报告进度。
- 分发：
  - 已有：发布流程 `.github/workflows/release.yml`（含 MCPB 包 `scripts/build_mcpb.sh`）、`scripts/install.sh`、Homebrew 配方模板、`server.json`（mcpb 包）、`docs/QUICKSTART.md`、`README.en.md`；
  - 2026-12-12 手动试跑发布流程（不发布）通过：四个平台的包和 MCPB 包都能构建，Linux x86_64 冒烟测试通过。
  - 2026-12-14 打了 `v0.1.0` 标签，生成草稿 Release，未公开。macOS 二进制已用 Developer ID 签名并公证（`scripts/sign_macos.sh`）；签名后的 macOS 包、MCPB 包和 SHA256SUMS 已替换进草稿。命令行二进制无法装订公证票据，Gatekeeper 联网核验。`server.json` 已填入真实的 SHA-256。未跑 `brew audit`。
  - 2026-12-14 用 `scripts/smoke_test.sh`（GitHub 工作流 `smoke.yml`）在真机上验证了草稿 Release 的发布文件：Linux x86_64、Linux aarch64、Windows x64、macOS（Apple 芯片；Intel 经 Rosetta 在本机验证）都通过。验证内容包括命令行各功能、多次调用共用后台索引（Windows 上没有后台进程）、MCP 对话（含进度通知），以及按 MCPB 包里写的方式启动服务端。尚未在 Claude Desktop 里实际安装 MCPB 包。
- 仓库目前私有，**公开前要由产品负责人确认**。

## 下一步

- 难题集（跨机型静默故障）：让 skill 默认采用建议的 App 筛选后，结果没有变化（6/12）。即使筛选了，`get_clues` 也只在 2/12 对上直接盖住故障，短板在引擎的跨机型降噪。要不要做，取决于真实用户是否常拿两台不同的手机来比。
- App 筛选已按进程寿命划分 pid（`pid_windows`）。如果遇到 `Start proc` 远早于 App 日志的真实日志，再放宽窗口。
- 分发：由产品负责人确认后公开仓库并发布草稿 Release，再提交 MCP 目录（`mcp-publisher`）、Homebrew 等。
- 发布后用 4–6 周看真实使用。

## 规矩

- `lib.rs`、`models.rs`、`error.rs`、`testutil.rs`、`Cargo.toml`、`Cargo.lock` 是共享契约。确需改动时（加依赖、改公开签名、加字段），改动尽量小，并在汇报里逐条写明改了什么、为什么。
- 依赖只用 workspace 已声明的。必须新增时写明理由和许可证，许可证限 MIT / Apache-2.0 / BSD / ISC / Zlib / Unicode。
- 测试数据用 `testutil::mock_file`、`testutil::ExactAssigner`、`synth.rs` 或 `scenarios.rs` 生成。
- 子会话在自己的分支上提交，**不推送、不开 PR、不合入 main**，由主会话审核后合并并推送。
- 提交信息用英文，结尾加 `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`。
- 以下内容不放进仓库：
  - 密钥、个人信息、真实用户日志；
  - 商业信息（定价、收费平台 ID、经营计划）；
  - 第三方或研究许可数据，以及据此逐例得出的标注与结果。这些评测只在仓库外进行。
