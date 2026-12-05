# Logveer 开发约定（给 AI 会话与协作者）

产品与技术规格以 `SPEC.md` 为准。当前是 **v3**：给大模型用的命令行 + MCP 工具，目标是让大模型排查大日志更便宜、更快。项目以 Apache-2.0 开源。桌面版已于 2026-12-12 冻结，并移出本仓库。

## 环境

- Rust 由 Homebrew 的 rustup 提供，shell 里可能不在 PATH：先执行 `export PATH="/opt/homebrew/opt/rustup/bin:$PATH"`。
- 提交前必须通过：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`。性能测试用 `--release`。
- 回归门禁：
  - `python3 bench/run_synth.py`：5 组全中、零误报；
  - CiDiff 100 对（`bench/run_cidiff.py --skip-scale`，数据在仓库外）：F1 0.542，第 1/5/10 名 91/97/97%。

## 现状（2026-12-12）

- 核心与命令行、MCP 都已完成，共 258 个 Rust 测试（模块见 `SPEC.md`“架构”）。
- 大日志性能：
  - 2 GB + 2 GB 在内置 SSD 上 diff 18.6 s，峰值 1.49 GB；
  - 按 App 筛选时峰值 1.04 GB；
  - `.gz` / bugreport `.zip` 直接打开。
- 大模型 A/B：

  | 日志 | MCP 版 | 命令行版 | 不用 Logveer |
  | :--- | :--- | :--- | :--- |
  | 大日志 10 对 | 9/10，每找到一个 0.20–0.23 美元 | 8/10，0.27 美元 | 8/10，0.43 美元 |
  | 小日志 11 例 | 7–8/11 | 9–10/11 | — |

  小日志上 MCP 版仍偏低，尚未判断清楚。详见 `bench/README.md`。
- 分发：
  - 已有：发布流程 `.github/workflows/release.yml`、`scripts/install.sh`、Homebrew 配方模板、`server.json`、`docs/QUICKSTART.md`、`README.en.md`；
  - 尚未实际跑过发布、未验证 Linux 包与 `brew audit`。
- 仓库目前私有，**公开前要由产品负责人确认**。

## 下一步

- 小日志：每例重复 3 次以上，分清 MCP 版与命令行版的差距，再决定是否修改 skill。
- 让命令行也共享索引（常驻进程或磁盘缓存）。
- 分发：打 `v*` 标签实际跑一次发布流程；仓库公开后提交 MCP 目录。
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
