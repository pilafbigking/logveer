# 评测

## 合成数据（已可跑）

```bash
cargo build --release -p logveer-cli
python3 -I bench/run_synth.py --seeds 5 --size-mb 10 --out bench/results/synth-<日期>.json
```

`logveer sample` 生成 2 份正常日志 + 1 份坏日志，并在 `truth.json` 里记下注入故障的位置：TLS 失败和堆栈、重试风暴、RSSI 漂移、DNS 卡顿 4 秒。脚本检查 `logveer diff` 能否找到这些故障，再用"正常对正常"测误报。

**注意：** 合成数据和算法出自同一人之手，分数必然偏乐观。它只用作回归门禁（改算法后不能退步），不能当作产品效果的证据。

| 日期 | 结果文件 | 错误排第一 | 分叉点精确 | 漂移 | 卡顿 | 正常对正常误报 | 耗时中位数（10+10+15 MB，M1） |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 2026-12-05 | `results/synth-2026-12-05.json` | 5/5 | 5/5 | 5/5 | 5/5 | 0 条 | 260 ms |

## 不在公开仓库的评测

研究许可数据集（Loghub 的 BGL、Hadoop、HDFS 等）、第三方 GitHub Issue 与 CI 日志语料、公开 bugreport 上的评测（人工标注、区域覆盖率、Δ_compare、可比性等）只在内部做，标注与逐例结果不放在公开仓库；下文大模型 A/B 表格里的 Issue 成对、bugreport 两行也只给汇总数字，结果文件只保留双机样本的行。

## 成对真实日志：Android 手机断网（2026-12-05）

```bash
# 在接手机的电脑上录制（PowerShell，需 adb）
powershell -File bench/android/lf_run.ps1 -Name good0            # 联网，录 3 次：good0..2
powershell -File bench/android/lf_run.ps1 -Name bad0 -Mode bad   # 断 Wi-Fi 和移动数据，录 2 次，结束后自动恢复
# 把 *.log 放到仓库外的 ../logveer-data/android/，再跑
python3 -I bench/run_android.py --data ../logveer-data/android --logjuicer <路径> --out bench/results/android-<日期>.json
```

- **场景**：强制停止 Chrome，清空 logcat，用 Chrome 打开一个维基百科网址，等 15 秒，导出 `logcat -v threadtime`。成功的 3 次正常联网；失败的 2 次在清空 logcat 前 5 秒关掉 Wi-Fi 和移动数据。手机为三星 Android 16。每份约 3500–4600 行，带 UTF-8 BOM 和 CRLF。
- **隐私**：整机 logcat 里有其他 App 的信息，所以日志不入库，结果文件只存分数、不存日志原文。
- **真值**：用正则标出断网症状行，比如 `ERR_INTERNET_DISCONNECTED`、`Failed to read DnsConfig`、`connectionState=1`、`Error posting from syncer`，以及其他 App 的连接失败。每条正则都确认过在 3 次成功里一次都没出现，每份失败日志标出 16 行。完整列表见 `run_android.py`。
- **两种取法**：
  - "整机"：完整 logcat；
  - "只看 Chrome"：只保留 Chrome 各进程的行，相当于 `adb logcat --pid`，每份约 520 行。LogJuicer 读预先筛好的副本；Logveer 用自带的 `--app com.android.chrome` 直接读原文件，行号按原文件计分，两种做法得分完全相同。

| | 整机：Logveer | 整机：LogJuicer | 只看 Chrome：Logveer | 只看 Chrome：LogJuicer |
| :--- | :--- | :--- | :--- | :--- |
| 第一个标出的行是第一条故障 | 0/2 | 0/2 | **2/2** | **2/2** |
| 第一条故障的排名 | 3、30 | 41、52 | 1、1 | 1、1 |
| 前 10 名中故障行占比 | 40%、0% | 0%、0% | 30%、40% | **75%、67%** |
| 标出数量 | 219、183 个模板 | 136、113 行 | 13、16 个模板 | 4、6 行 |
| 正常对正常（3 组轮换） | 415 / 55 / 151 | 572 / 18 / 153 | 4 / 2 / 1 | 5 / 0 / 0 |
| 耗时（含进程启动） | 约 42 ms | 约 200 ms | 11 ms（读筛好的副本）；约 45 ms（自带 `--app`，先读全文件） | 32 ms |

**怎么读：**

- **整机日志两个工具都不可用。** 15 秒里系统和其他 App 的后台活动每次都不一样，正常对正常也会报上百条。产品必须引导用户只录目标 App，或者先按进程/模块筛选再对比。这是本轮最重要的结论。命令行和 MCP 已支持 `--app` / `--pid` / `--tag`。
- **只看 Chrome 时，两个工具第一名都命中。** LogJuicer 更干净：报得少，自动打分的精度更高。
- **自动精度低估了 Logveer。** 真值正则只认"失败时新出现的行"。Logveer 额外报出"失败时消失的行"，这是 LogJuicer 做不到的。比如正常时有、断网时没有的 `Transports: CELLULAR`、证书检查和连通性检测，以及 `onConnectionTypeChanged 6`（6 表示无网络）。人工逐条看 bad0 报出的 15 条，约 11 条与断网有关；LogJuicer 的 4 行中有 3 行有关。这是一个人的判断，样本也只有 2 份。
- **Logveer 剩下的噪音**：正常运行里偶发的一次性事件（`Write failure`、`Davey!` 掉帧），以及 `A resource failed to call close` 这类与故障无关的新行。这些是真实存在的差异，靠规则很难去掉，可以用 `--mute` 屏蔽。
- **样本很小**：只有一个场景、3 次成功、2 次失败，只能说明方向，不能当作统计结论。

**本轮修的问题（聚类）：** 有些词里夹着数字，比如 `readlink(/proc/self/fd/107)`、`[VRI[ChromeTabbedActivity]@8a1c5b8#0]`。以前整个词要么全算变量、要么全算文字，导致每次运行都生成新模板，或者在两种判断之间来回跳。现在只要一个词里有至少 3 个字母的普通单词，就把它拆成小段，逐段判断是不是变量。

| 指标 | 修之前 | 修之后 |
| :--- | :--- | :--- |
| 只看 Chrome：第一个分叉点 | 故障前 7 行 | 恰好是第一条故障 |
| 只看 Chrome：标出数量 | 25、34 | 15、18 |
| 只看 Chrome：正常对正常 | 20 / 6 / 7 | 8 / 4 / 2 |
| 合成门禁 | 全过 | 全过 |
| 聚类吞吐 | 约 281 万条/秒 | 约 228 万条/秒（慢约 18%） |


**降噪（数值漂移，同日）：** 剩下的误报大多是"数值漂移"。本轮改了三处：

1. 带标签的计数或标识值不再做数值统计，比如 `hash: 123`、`frameNr = 3`、`seq`、`id`。
2. 正常运行里的值少（≤ 5 个）又互不相同时，要求坏运行的均值变化至少 100%，并且离正常范围至少一个范围宽；如果这几个值的分布比它们自己的均值还宽，就当成对象哈希，不算漂移。正常运行里始终相同的值（`connectionState=4` 变成 1）照常报。
3. `a2f3fc` 这类 6 位以上、含至少 2 个数字的纯十六进制词当作变量。

| 指标 | 降噪前 | 降噪后 |
| :--- | :--- | :--- |
| 只看 Chrome：标出数量 | 15、18 | 13、16 |
| 只看 Chrome：正常对正常 | 8 / 4 / 2 | 4 / 2 / 1 |
| 只看 Chrome：第一条故障排名 | 1、1 | 1、1 |
| 断网症状（连接状态、网络类型等） | 都在 | 都在 |
| 合成门禁 | 全过 | 全过 |


## 成对真实日志：更多场景（2026-12-06）

同一台手机、同一个 Chrome 操作，固定打开 `https://en.wikipedia.org/wiki/Logging`。成功录 4 次（`good0..3`），每种故障录 3 次：

```bash
powershell -File bench/android/lf_run.ps1 -Name good0 -Set pair2 -Url https://en.wikipedia.org/wiki/Logging
powershell -File bench/android/lf_run.ps1 -Name bad0 -Set dns -Url https://en.wikipedia.invalid/wiki/Logging
powershell -File bench/android/lf_run.ps1 -Name bad0 -Set crash -Url https://en.wikipedia.org/wiki/Logging -Crash 6
python3 -I bench/run_android.py --scenario dns --data ../logveer-data/android-goods2 --bad-data ../logveer-data/android-dns --logjuicer <路径>
```

- **DNS 失败**：打开一个 `.invalid` 域名，这种域名永远解析不了。Chrome 自己的进程里**一行相关日志都没有**，只有系统服务（`system_server` 的 `NetdEventListenerService`）记下了 `(com.android.chrome), 7(NODATA)`。
- **崩溃**：打开网页 6 秒后执行 `am crash --user 0 com.android.chrome`。三星手机上要带 `--user 0`，否则会打到另一个用户。这一下打中的是 Chrome 的 GPU 进程（`privileged_process0`），浏览器随后重启了它。症状有：`AndroidRuntime` 的 `FATAL EXCEPTION` 和堆栈、Chrome 的 `java_exception_reporter`、`GPU process exited unexpectedly`、minidump，以及系统侧的 `crash :`、`has died`。

**`--app` 的改动：** 原来只保留 App 自己进程的行，这样 DNS 失败完全看不到。现在还保留系统关于这个 App 的报告，条件是：其他进程的行里以完整单词出现了包名，并且 tag 是 `ActivityManager`、`InputDispatcher`（2026-12-06 为 ANR 加入）、`NetdEventListenerService`、`DropBoxManagerService`、`lowmemorykiller`、`lmkd` 之一，或级别是 E/F。

第一版不限 tag，凡是提到包名的行都收，结果窗口、图层状态的日志也被收进来，噪音翻倍，崩溃排名也从第 1 掉到第 4–5，所以改成了上面的白名单。LogJuicer 读的副本按同一规则预先筛好。

**只看 App（`--app com.android.chrome`）的结果：**

| 场景 | 第一条故障排名（Logveer） | 第一条故障排名（LogJuicer） | 标出数量 Logveer / LogJuicer | 前 10 名精确率 Logveer / LogJuicer |
| :--- | :--- | :--- | :--- | :--- |
| 断网（2 次） | 1、1 | 1、1 | 15、19 / 5、8 | 0.3、0.4 / 0.6、0.5 |
| DNS 失败（3 次） | 1、1、1 | 1、1、1 | 15、27、12 / 5、16、3 | 0.1 / 0.1–0.33 |
| 崩溃（3 次） | 1、1、1 | 1、1、1 | 30、30、30 / 26、26、26 | 1.0 / 0.9 |

| 正常对正常（留一法） | Logveer | LogJuicer |
| :--- | :--- | :--- |
| 断网那组（3 次成功） | 4 / 2 / 1 | 5 / 0 / 0 |
| 新一组（4 次成功） | 25 / 0 / 3 / 0 | 4 / 0 / 2 / 0 |

- 改之前 DNS 失败三次全部漏掉，两个工具都是；断网和崩溃的排名不变。
- DNS 的精确率低，是因为 9 行 NODATA 合成了一个模板，只占前 10 名里的一个位置。
- 新一组里 `good0` 的 25 条，多是 Chrome 冷启动才有的行（`base.art`、预加载），其余 3 次成功之间几乎没有差异。LogJuicer 在这一点上更干净。
- **整机**：两个工具都还是被后台噪音淹没。DNS 那组 Logveer 3 次里 1 次排第一，LogJuicer 2 次；崩溃那组第一条故障排在第 12–22 名，LogJuicer 排在第 21–39 名。
- 结果文件：`bench/results/android-2026-12-06-{offline,dns,crash}.json`（只存分数）。

## 成对真实日志：测试 App 场景（2026-12-06）

权限被拒、存储满、ANR 用 Chrome 不好稳定触发，所以用仓库里的小测试 App（`bench/android/probe`，约 12 KB）。它在接手机的电脑上用 Android SDK 直接构建，不用 Gradle、不联网，录完就卸载。每种场景成功、失败各录 3 次：

```bash
powershell -File bench/android/probe/build.ps1
adb install -r bench/android/probe/out/probe.apk
powershell -File bench/android/lf_probe.ps1 -Set perm -Name good0             # 成功：bad0 加 -Mode bad
adb uninstall dev.logveer.probe
python3 -I bench/run_android.py --scenario perm --data ../logveer-data/android-perm --logjuicer <路径>
```

| 场景 | 失败怎么造 | 症状 |
| :--- | :--- | :--- |
| 权限被拒 | `pm revoke` 收回测试 App 的定位权限（只动测试 App） | App 读位置时 `SecurityException ... does not have ACCESS_FINE_LOCATION` |
| 存储满 | App 向系统申请比"可分配空间"多 1 GB 的空间，由系统拒绝。没有真的把手机写满 | `IOException: Failed to allocate ... because only ... allocatable` |
| ANR | App 主线程卡 15 秒，期间点一下屏幕。只在确认前台是测试 App 时才点 | 这台手机等 10 秒后由系统报 `ANR in dev.logveer.probe`，并抓取各进程堆栈 |

App 的日志里不写位置坐标等个人信息。真值同样是正则，每条都确认过在成功的 3 次里没出现。ANR 的真值还包括系统为 ANR 报告抓取堆栈时的行，比如 `Signal Catcher`、`Wrote stack traces`、`tombstone`。

**只看 App（`--app dev.logveer.probe`）：**

| 场景 | 第一条故障排名 Logveer / LogJuicer | 标出数量 Logveer / LogJuicer | 前 10 名精确率 Logveer / LogJuicer | 正常对正常 Logveer / LogJuicer |
| :--- | :--- | :--- | :--- | :--- |
| 权限被拒 | 1、1、1 / 1、1、1 | 9–13 / 3 | 0.4 / 1.0 | 1/0/1 / 0/0/0 |
| 存储满 | 1、1、1 / 1、1、1 | 4–8 / 3 | 0.4–0.75 / 1.0 | 0/1/6 / 0/0/1 |
| ANR | 3、3、4 / 1、1、1 | 23–26 / 26–27 | 0.6 / 0.8 | 0/0/0 / 0/0/0 |

**整机：**

| 场景 | 第一条故障排名 Logveer / LogJuicer |
| :--- | :--- |
| 权限被拒 | 1、1、2 / 1、1、2 |
| 存储满 | 6、1、9 / 4、1、28 |
| ANR | 2、4、2 / 38、432、20 |

- **ANR，只看 App**：Logveer 的第一个分叉点就是系统的 `anr :` 行。但在差异列表里，App 主线程恢复后 `FastPrintWriter` 的 `EPIPE` 写失败排得更靠前。这几行在成功运行里也出现过（是其他进程的），所以没算进真值。
- **ANR 只有 Logveer 能直接指出卡在哪**："变慢的步骤"里给出 `loading feed on main thread → feed loaded` 从 51 ms 变成 15001 ms。LogJuicer 没有耗时对比。
- **ANR，整机**：Logveer 明显更好，排第 2–4 名；LogJuicer 排第 20–432 名。
- **权限、存储**：两个工具第一名都命中。LogJuicer 只报 3 行、全对；Logveer 多报几条模板，比如 App 自己正常日志的数值变化。
- **`InputDispatcher` 加入系统 tag 白名单**：这样 ANR 最早的 `is not responding` 行也会保留。前 10 名精确率从 0.5 升到 0.6，另外三个 Chrome 场景不受影响，只是 DNS 那组的一份成功日志多了 1 条误报。
- 结果文件：`bench/results/android-2026-12-06-{perm,store,anr}.json`。

**再加两个场景（同日）：服务端 5xx、内存不足**

| 场景 | 失败怎么造 | 症状 |
| :--- | :--- | :--- |
| 服务端 5xx | App 向电脑上的本地服务器（`bench/android/lf_server.py`，经 `adb reverse` 转到 `127.0.0.1:18080`）取 5 页数据；失败时服务器每页都回 503 | `GET /v1/feed ... status=503`、`HTTP 503 {"error": "upstream timeout"}`、"只显示缓存" |
| 内存不足 | App 往内存缓存里不停塞 8 MB 的块，直到自己的 Java 堆（这台手机 512 MB）用完，`OutOfMemoryError` 崩溃 | `Waiting for a blocking GC`、`Throwing OutOfMemoryError`、`FATAL EXCEPTION`、系统 `crash :`、`has died` |

- **内存不足没做成"被系统杀"**：要让系统的低内存回收（lmkd）杀掉测试 App，就得把整台手机的内存压满。lmkd 会先杀你后台的其他 App，所以没这么做。现在测的是更常见的 App 自己堆内存不足。
- 服务器只监听本机、只发假数据；录完撤掉端口转发，测试 App 已卸载。

| 场景 | 第一条故障排名 Logveer / LogJuicer（只看 App） | 标出数量 | 前 10 名精确率 | 正常对正常 | 整机排名 Logveer / LogJuicer |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 服务端 5xx | 1、1、1 / 1、1、1 | 5–7 / 2 | 0.4–0.6 / 1.0 | 1/0/0 / 0/0/0 | 2、1、1 / 1、1、1 |
| 内存不足 | 1、1、1 / 1、1、1 | 20–31 / 19–27 | 0.4–0.8 / 0.6 | 0/0/0 / 0/0/0 | 2、4、11 / 10、2、6 |

- 5xx：两个工具都直接命中，LogJuicer 只报 2 行、全对，更干净。
- 内存不足：Logveer 的第一个分叉点是 GC 开始阻塞分配（`Waiting for a blocking GC Alloc`），比崩溃早；前 10 名精确率在 3 次里有 2 次高于 LogJuicer。
- 结果文件：`bench/results/android-2026-12-06-{http,mem}.json`。

## 大文件（2026-12-06）

用 `logveer sample --size-mb 140` 生成的合成坏日志：一份约 220 MB（约 290 万行），另取 5 份拼成约 1.1 GB。命令是 `logveer lines --good tiny.log --bad <大文件> --file bad --from 1 --limit 1`，测的是建索引加聚类的完整打开耗时。每格只测 1 次，机器负载会影响结果。

| 机器 | 文件 | 打开耗时：之前 | 打开耗时：提速后 | 峰值内存：最初 | 相同 tag 共用后 | 紧凑存储后 | 提速后 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Mac（Apple 芯片） | 220 MB | 1.8 s | **0.45 s** | 163 MB | 126 MB | 61 MB | 69 MB |
| Mac（Apple 芯片） | 1.1 GB | 7.6 s | **2.3–2.5 s** | 721 MB | 582 MB | 279 MB | 286–290 MB |
| Windows（Ryzen 7 5800H） | 220 MB | 2.1 s | **1.0 s** | 272 MB | 197 MB | 121 MB | 130 MB |
| Windows（Ryzen 7 5800H） | 1.1 GB | 10.4 s | **3.5 s** | 1,335 MB | 955 MB | 565 MB | 573 MB |

提速（2026-12-06）分两步，结果与之前逐字节相同：

- **单线程的小改动**（7.6 → 6.0 s）：
  - 合法 UTF-8 的行走快速路径，不再一律用"有损解码"；
  - 每条日志都要查的几张哈希表改用快速哈希；
  - 模板到行的索引在建索引时用连续数组；
  - Drain 每条消息的临时数组复用，不再每行分配、释放。
- **多线程**（6.0 → 2.3 s）：读文件、拆行、合并多行条目放在一个线程；每条消息的分词、变量识别、数字解析交给几个工作线程（CPU 核数减 2，最多 6 个）；只有"匹配并合并模板"这一步按文件顺序在主线程做。所以模板和结果都和单线程完全一样。
- **核对**：用改前、改后两个版本对 8 组输入（60 MB 合成日志、6 个手机场景，包括 `--app` 筛选）跑 `diff --json`，去掉耗时字段后输出逐字节相同。合成门禁全过。
- **代价**：在途的批次多占约 8 MB 内存。

- 第一次改：每行的 tag 原来各存一份字符串，改成相同的 tag 共用一份。
- 第二次改（紧凑存储），每条从约 68 字节降到约 40 字节，再去掉数组扩容留下的空余：
  - 行号、模板到行的索引从 8 字节整数改为 4 字节；
  - 时间戳去掉 `Option` 的额外 8 字节，用一个特殊值表示"没有时间戳"；
  - tag 改成 4 字节编号，查表得到名字；
  - 建完索引后收紧各数组。
- 改前改后，合成门禁和 6 个手机场景的得分完全一样。
- Windows 的"峰值内存"是工作集，每 50 ms 采样一次。
- 大部分时间花在模板聚类上。第二阶段做界面时，可以先建好行索引就显示，聚类放到后台。
- **klogg 对比（Mac，klogg 22.06 官方签名版，用户手动跑）**：用同一个 1.1 GB 文件，`/usr/bin/time -l klogg f1g.log`，建完索引后关掉窗口。

  | 指标 | klogg | Logveer |
  | :--- | ---: | ---: |
  | 峰值内存（最大常驻集） | 292 MB | 582 MB → 279 MB（紧凑存储后）→ 286–290 MB（提速后） |
  | 内存占用峰值（peak memory footprint） | 248 MB | — |
  | CPU 时间（用户态 + 内核态） | 21.2 s | 7.8 s |
  | 打开耗时 | 0.82–0.95 s（klogg 自己记录的建索引耗时，3 次） | 7.6 s → 2.3–2.5 s（提速后，含聚类） |

  - klogg 的墙钟时间是 1204 s。那是窗口一直开着的时间，不是打开耗时，所以没有可比的打开耗时。
  - klogg 的 CPU 时间包括窗口开着期间界面占用的部分，只能当作上限看。它的 Mac 版只有 x86，在 Apple 芯片上经 Rosetta 转译，也会多花 CPU。
  - 两者做的事不同：klogg 只建行索引；Logveer 还要把每一行聚成模板，供对比用。
- 打开耗时（2026-12-06 实测，`bench/klogg_load.sh`）：klogg 日志里的 "Indexing done, took" 3 次分别为 818、954、868 ms；从启动程序到建完索引 2.0–3.9 s（含 App 启动，第一次最慢）。Logveer 提速后 2.3–2.5 s，约为 klogg 的 2.7 倍，因为它同时在聚类。再往下可以先建行索引就显示，聚类放到后台做。
  - 这次没拿到 klogg 的内存：脚本结束 klogg 时把外层的 `/usr/bin/time` 也一起结束了，已改为只结束 klogg 进程。
- **紧凑存储之后（同日）**：Logveer 峰值内存从 582 MB 降到 279 MB，已经略低于 klogg 的 292 MB。

### 分阶段打开：先能看行，后台再分析（2026-12-06）

先测了一下时间花在哪里（1.1 GB、1,457 万行，Mac）：

- 只找换行符：0.11–0.32 s；
- 切分成条目（每行去颜色码、解析时间戳和 tag、合并多行堆栈）：2.09 s，单线程；
- 完整打开：2.3–2.5 s。

所以慢的主要不是聚类，而是逐行解析。做法：

- 新模块 `line_index.rs`：只扫一遍换行符，每 256 行记一个字节位置。读任意一页时，从最近的位置往后数行，最多读 255 行。
- `Analysis::start`：先解压（如有），再立刻在后台线程跑原来的 `Analysis::open`；同时每个文件各用一个线程建行索引，建好就返回。调用方马上能翻看任意行，并能读进度（已切分的字节数 / 总字节数），需要对比时再 `wait()`。
- 后台分析就是原来的 `open`，结果不变；测试逐项比对了索引的每个数组和对比结果。
- 命令行：`logveer view <文件>` 直接用行索引显示原始行；`diff` / `export` / `segments` / `lines` 加 `--progress`，会在 stderr 打出"行已可读"和百分比。

| 1.1 GB 文件 | 耗时 | 峰值内存 |
| :--- | ---: | ---: |
| klogg 22.06 建索引 | 0.82–0.95 s | 292 MB |
| **Logveer 行索引（`logveer view`）** | **0.26–0.36 s** | **7 MB** |
| Logveer 完整打开（含聚类） | 2.3–2.5 s | 286–290 MB |

`diff --good f200.log --bad f1g.log`（0.22 GB + 1.1 GB）：

| | 行可读 | 分析完成 | 总耗时（含对比） | 峰值内存 |
| :--- | ---: | ---: | ---: | ---: |
| 原来 | — | — | 4.06–4.09 s | 495–496 MB |
| `--progress`（分阶段） | 0.30 s | 2.69–2.70 s | 4.01–4.03 s | 511–529 MB |

- 分阶段不会拖慢完整分析；多出的 15–30 MB 内存是行索引，以及两边同时读文件时的缓冲。
- 第二阶段做界面时，打开文件 0.3 s 内就能显示并翻看，对比结果在后台算好后再出现。
- 再往下要缩短"分析完成"的时间，可以把逐行解析分给多个线程：每行的解析与上下文无关，只有"是否并入上一条"需要按顺序判断。

## 公开成对真实日志：CiDiff CI 数据集（2026-12-06）

数据：CiDiff 论文（Hubner 等，ISSTA 2025）公开的数据集，[Zenodo 15527909](https://zenodo.org/records/15527909)，数据许可 CC-BY-4.0。

- 17,906 个 GitHub Actions 作业，来自 7,955 个开源仓库；每个作业先成功一次，下一次在工作流文件不变的情况下失败，各取一份日志（`success.log` / `failure.log`）。
- 其中 100 对（失败日志不超过 1,000 行）由论文作者人工标出"能解释失败的行"，作为真值。
- 数据放在仓库外的 `../logveer-data/cidiff/`。

```bash
python3 -I bench/run_cidiff.py --dataset ../logveer-data/cidiff/dataset \
    --csv ../logveer-data/cidiff/csv --logjuicer /path/to/logjuicer \
    --sample 2000 --out bench/results/cidiff-2026-12-06.json
```

**怎么比：**

- 两个工具拿到的日志都去掉 ANSI 颜色码和空行，时间戳保留。这样处理后，行号和标注一一对应：关键词基线标出的 780 行全部对得上。
- 一份成功日志对一份失败日志（只有 1 份正常日志，比手机场景少）。
- CiDiff、LCS-diff、bigram、关键词搜索四个基线，用论文仓库 `csv/annotations.csv` 里它们在同样 100 对上的输出来算，没有在本地跑（这台机器没有 Java）。
- 按论文的口径复算，CiDiff、bigram、关键词的准确率和召回率与论文一致；LCS-diff 的准确率算出来是 0.21，论文是 0.14。
- Logveer 的输出行：每条差异的模板在失败日志里的所有行（新增选项 `logveer diff --json --all-lines`），多行条目（堆栈）算全部行。

**指标：**

- 准确率 / 召回率 / F1：论文的指标。比较工具输出的行和人工标注的行，每对算一次再取平均；没有输出的记 0。
- 前 1 / 5 / 10 命中：排在前 k 个结果里有没有标注行。Logveer 按严重度排序，取每条差异在失败日志里的第一行；其他工具没有排序，按行号顺序读。
- 第一个命中的名次：读到第几个结果才碰到标注行。

### 准确度：100 对人工标注

Logveer 输出全部差异（`--top 100000`）。

| 工具 | 准确率 | 召回率 | F1 | 第 1 名命中 | 前 5 命中 | 前 10 命中 | 第一个命中名次（中位数） | 输出行数（中位数） |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Logveer** | 0.48 | 0.89 | 0.54 | **51%** | **90%** | **93%** | **1** | 33 |
| LogJuicer 0.17 | 0.55 | 0.60 | 0.49 | 29% | 50% | 52% | 4 | 14 |
| CiDiff（论文） | 0.47 | 0.91 | **0.55** | 6% | 32% | 44% | 12 | 32 |
| LCS-diff | 0.21 | 0.93 | 0.29 | 0% | 4% | 10% | 68 | 111 |
| bigram | 0.12 | **0.97** | 0.19 | 1% | 1% | 1% | 132 | 184 |
| 关键词搜索 | **0.68** | 0.41 | 0.45 | 38% | 76% | 91% | 2 | 6 |

配对 bootstrap（1 万次）95% 区间，差值为 Logveer 减对手：

| 对手 | F1 | 准确率 | 召回率 | 第 1 名命中 | 前 5 命中 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| CiDiff | −0.008 [−0.056, +0.038] | +0.013 [−0.039, +0.063] | −0.023 [−0.055, +0.005] | +0.45 [+0.35, +0.55] | +0.58 [+0.48, +0.68] |
| LogJuicer | +0.050 [−0.011, +0.112] | −0.070 [−0.129, −0.010] | +0.292 [+0.238, +0.345] | +0.22 [+0.13, +0.31] | +0.40 [+0.30, +0.50] |

- 按论文的口径（准确率、召回率、F1），Logveer 和 CiDiff 三项都打平，差异都不显著。
- 和 LogJuicer 比：Logveer 召回率显著更高，准确率显著更低，F1 差异不显著。
- 看"排在前面的是不是故障"，Logveer 明显最好：一半的作业第 1 条就是故障行，九成在前 5 条里。这一项对不排序的 CiDiff、LCS-diff、bigram 不利，它们只能按行号顺序读。
- 关键词搜索在 CI 日志上是强基线（CI 失败几乎都会打印 `error` / `failed`）。它前 10 命中 91%，和 Logveer 的 93% 接近，但召回率只有 0.41，会漏掉不含关键词的原因行。
- 只看前 20 条差异时（命令行默认的显示条数），Logveer 的准确率 0.54、召回率 0.77、F1 0.56，排序指标不变。
- 更正：本节第一版的 Logveer 数字（准确率 0.54、召回率 0.77）其实是"只看前 20 条"的结果：`--all-lines` 当时没登记为无值选项，把后面的 `--top 100000` 吞掉了。已修复并全部重跑，上面是重跑结果。

### 速度与内存：随机抽 2,000 对（种子 1）

样本中成功加失败两份日志合计大小的中位数为 180 KB，最大 95 MB。两个工具依次单独运行，每对都跑。

| 工具 | 耗时中位数 | P90 | P99 | 最长 | 峰值内存中位数 | 峰值内存最大 | 输出行数中位数 / P90 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Logveer** | **14 ms** | **31 ms** | **197 ms** | **3.1 s** | **9.1 MB** | 226 MB | 53 / 786 |
| LogJuicer 0.17 | 38 ms | 160 ms | 2.0 s | 15.5 s | 17 MB | **89 MB** | **19 / 83** |

- 2,000 对里有 1,987 对 Logveer 更快；没有报错，也没有超时。
- 大文件上 Logveer 的内存比 LogJuicer 高：95 MB 的那一对 Logveer 用了 152 MB，LogJuicer 用了 39 MB；但 LogJuicer 耗时 11.2 s，Logveer 0.57 s。
- Logveer 的输出行多（P90 786 行对 83 行），因为它把同一模板在失败日志里的所有行都算作输出。实际阅读时按差异条目看（每个模板一条，按严重度排序），不会一行一行读。
- 这次输出全部差异（含 JSON 序列化），所以耗时比只取前 20 条略长。
- 论文的 CiDiff 也在全集上测过耗时，但用的是另一台机器，没有放进对比。

### 多线程逐行解析（2026-12-07）

- **做法**（`crates/logveer-core/src/indexer.rs`）：超过 512 KiB 的纯文本与内存输入按 512 KiB 行对齐分块分发给工作线程（CPU 核数减 2，最多 6 个），在工作线程并行完成 ANSI 清洗、UTF-8 解码、时间戳/PID/模块解析、块内多行堆栈合并与 `PreparedBatch` 分词准备；主线程按块序缝合跨块边界行并在 `Drain::commit` 合并模板。结果与单线程逐字节一致。
- **Mac（Apple M1）release 实测**（`logveer lines --good tiny.log --bad <文件> --file bad --from 1 --limit 1`，各跑 3 次）：
  - **1.1 GB（`f1g.log`）**：打开耗时 **2.3–2.5 s → 1.39–1.44 s**（提速约 41%），峰值内存（`/usr/bin/time -l` 最大常驻集）**286–290 MB → 384–385 MB**（因并行在途分块与已准备批次增加约 95 MB）。
  - **220 MB（`bad.log`）**：打开耗时 **0.45 s → 0.31–0.39 s**（首次冷读 0.61 s），峰值内存 **161–165 MB**。
  - **合成门禁 `bench/run_synth.py`**（10+10+15 MB，5 组种子）：5/5 命中、0 误报，中位耗时 **119 ms → 109 ms**。

## 双机静默故障黄金集（2026-12-11）

目的：现有评测集几乎都是关键词能找到的崩溃，这里自己录一批“同一动作、两个芯片平台、只差一个注入开关”的成对日志，专门测关键词找不到的静默故障。

**录制**（`bench/android/lf_dual.ps1`，测试 App `bench/android/probe` 新增 `flow` 模式，见 `Flow.java`）：

- 手机：三星 SM-F9460（高通 kalama，Android 16）、小米 25060RK16C（联发科 mt6991，Android 17），都接在 win3060 上并行录。
- 同一段脚本约 62 s：初始化（ConfigStore → AuthClient）、经 `adb reverse` 走 USB 请求本机 `lf_server.py`（config、profile、5 页 feed）、同步提交回调、token 刷新、缓存预热、12 次帧率与 6 次上传吞吐统计、心跳。异常侧只改一步，都是 Info / Warn 级：
  - 静默缺失 `missing`：同步提交回调不触发（有 A、B，没有 C）；
  - 顺序反转 `order`：AuthClient 先于 ConfigStore 初始化；
  - 耗时漂移 `slow`：缓存预热慢 3 s；
  - 重试风暴 `retry`：`/v1/profile` 返回 503，Warn 级重试 40 次；
  - 假报错干扰 `noise`：两边都每 2.5 s 刷一条相同的 ERROR，异常侧少一行 `token refreshed`；
  - 数值退化 `degrade`：帧率 57–60 → 22–27，吞吐 11.5–13.5 → 2.6–3.6 MB/s；
  - 崩溃 `crash`（对照组）：同步步骤抛 `IllegalStateException`；
  - 好对好 `same`：两边都不注入（测误报）。
- 每个场景每台手机正常 3 次、异常 3 次，每次 `logcat -b all -c` 后录 75 s；每场景每机一份 bugreport。共 96 份 logcat、16 份 bugreport（约 1 GB，在仓库外 `logfork-data/android/dualphone/`，Windows 上 `%USERPROFILE%\lfdual\` 另有一份）。
- 流量与恢复：两台手机录前移动数据本来就是关；脚本录前记下 Wi-Fi / 蓝牙 / 飞行模式 / 移动数据 / 充电常亮，每次运行前 `svc data disable` 并核对 `mobile_data*` 为 0、`mDataConnectionState` 不为 2；App 只经 USB 访问电脑上的本地服务，没有用 Wi-Fi 或移动数据。录完 `-Restore` 卸载测试 App、恢复设置，删掉手机上本次生成的 bugreport 副本；核对两台手机 `mobile_data*`、Wi-Fi、蓝牙、飞行模式、常亮与录前一致，`dev.logveer.probe` 已不在，`adb reverse` 已清空。

**标注与成对**（`bench/label_dualphone.py` → `bench/results/dualphone-labels-2026-12-11.json`，只存相对路径、行号、首行 SHA-1 前缀与机型）：

- 真值是异常日志里 App 自己 pid 下的注入行（`missing` / `noise` 删掉了行，真值取缺口前一行，两边都有）。`crash` 真值是 App 的 `AndroidRuntime` 块加系统对这次崩溃的报告（`am_crash`、`has died`、`am_proc_died`、`Force finishing activity`）。
- 每场景 12 对：同机 6 对（每机 good_i 对 bad_i）、跨机 6 对（高通好 → 联发科坏 3 对，反向 3 对）。共 96 对：静默 72、崩溃 12、好对好 12。
- 两种输入：整机 logcat（`dualphone`）；只留 App（`dualphone_app`：App 的 pid 加上提到包名的行，近似 `--app`，因为 `clues --app` 只指定目标 App、不过滤）。两种都先去掉录制脚本自己的 `adbd ... am start ... --ez fault true/false` 行（录制产物，直接写着注入开关，真实日志里不会有；去掉前后结果几乎不变）。真值按行哈希跟随新行号，丢失 0 处。

**结果**（K=5 区域、4 KB，故障行在区域内或 ±5 行；`run_region_eval.py --datasets dualphone`，`run_skill_proxy.py --datasets dualphone`；结果 `bench/results/region-eval-dualphone-{clues,diff}-2026-12-11.json`、`skill-proxy-dualphone-2026-12-11.json`）：

| 场景 | 同机 / 跨机 | 关键词代理（整机 / 只留 App） | Logveer 线索包，整机 | Logveer 线索包，只留 App | `diff` 前 5 名，只留 App |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 缺失 | 同机 | 0 / 0 | 0/6 | **5/6** | 1/6 |
| | 跨机 | 0 / 0 | 0/6 | 0/6 | 0/6 |
| 顺序反转 | 同机 | 0 / 0 | 0/6 | 2/6 | 1/6 |
| | 跨机 | 0 / 0 | 0/6 | 1/6 | 0/6 |
| 耗时漂移 | 同机 | 0 / 0 | 0/6 | **5/6** | 1/6 |
| | 跨机 | 0 / 0 | 0/6 | **6/6** | 0/6 |
| 重试风暴 | 同机 | 0 / 0 | 2/6 | **6/6** | 6/6 |
| | 跨机 | 0 / 0 | 5/6 | **6/6** | 5/6 |
| 假报错干扰 | 同机 | 0 / 0 | 0/6 | **5/6** | 0/6 |
| | 跨机 | 0 / 0 | 0/6 | 0/6 | 0/6 |
| 数值退化 | 同机 | 1 / 0 | 0/6 | **6/6** | 5/6 |
| | 跨机 | 1 / 0 | 0/6 | 3/6 | 3/6 |
| **静默合计** | 同机 | 1/36 / 0/36 | 2/36 | **29/36（81%）** | 14/36 |
| | 跨机 | 1/36 / 0/36 | 5/36 | **16/36（44%）** | 8/36 |
| | 全部 | **2/72（3%）/ 0/72** | 7/72（10%） | **45/72（62.5%）** | 22/72（31%） |
| 崩溃（对照） | 同机 + 跨机 | 0/12 / **12/12** | 12/12 | 12/12 | 12/12 |

- 关键词代理在静默类上 0–3%，符合“按设计 ≤ 20%”。代理整机连崩溃也是 0/12：它先看最靠后的事故行，整机日志里其他进程后面还有一堆 `error:` / `Exception:` 行，4 KB 用完也排不到这次崩溃；只留 App 时 12/12。若真值只取 `AndroidRuntime` 块（不含系统的死亡报告），只留 App 时代理也是 0/12（它先展示 `has died`、`Force finishing` 等后续报告，4 KB 内到不了 4 行前的 `FATAL EXCEPTION`），Logveer 仍是 12/12。
- Logveer 静默类：只留 App 时 45/72 = **62.5%**（目标 ≥ 60%），但同机 81%、跨机只有 44%；整机 logcat 只有 10%。线索包（`clues`）比 `diff` 前 5 名高一倍，主要多在耗时（1/12 → 11/12）和缺失/假报错（线索包会把“正常日志里有、这里没有”的行挂在缺口所在区域）。
- 缺失行有没有说出来（区域条目或 `missing` 列表里有 `sync committed` / `token refreshed`）：只留 App、同机 8/12，跨机 0/12，整机 0/24。

**误报：好对好时 5 个区域里 score ≥ 1.0 的个数**（`run_region_eval.py` 的 `dualphone_pack`，“高分”阈值 1.0 是这次定的口径；线索包总是填满 5 个区域）：

| 输入 | 同机（6 对） | 跨机（6 对） |
| :--- | :--- | :--- |
| 整机 | 平均 1.67，最多 4；≤2 的 5/6 | 平均 2.17，最多 3；≤2 的 5/6 |
| 只留 App | 平均 1.0，最多 2；≤2 的 6/6 | 平均 2.17，最多 3；≤2 的 5/6 |

- 跨机好对好每对高分区域数目标 ≤ 2：两种输入都是 5/6 对达标，各有 1 对是 3 个。
- 更要紧的是分数分不开真假：只留 App 时，跨机好对好第 1 区域的 score 中位数 2.50，比同机真故障（静默类第 1 区域中位数 1.26）还高；差异条数中位数跨机好对好 347、同机真故障 8.5。也就是说，跨机对比时线索包没有“这对其实没问题”的信号。

**漏掉的原因（只留 App，未改引擎）**：

- 跨机的缺失 / 假报错（0/12）：App 进程里本身就有大量厂商专属行（联发科 `[perfctl] FPSGO`、HyperOS `recents_flutter` / `hyper_launcher`、小米 Zygote `SetMemoryProtected`、`Access denied finding property`，三星对应的另一套），单边出现、得分 2–2.5，占满前几个区域；缺口处的“少一行”只有约 0.4 分。跨平台降权（`platform_split`）按“整体主导厂商”判断，这些行在 App 进程里，没被降下去。
- 顺序反转（3/12）：两行初始化相隔不到 1 ms、各只出现一次，线索包的 `order` 字段在这些对里都是空的，命中的几对是“首个分叉点”区域碰巧盖到。
- 数值退化跨机（3/6）：帧率、吞吐的变化被上面的厂商行挤出前 5。
- 耗时漂移同机漏的 1 对（`slow/qcom0-qcom0`）：前 4 个区域是启动阶段窗口 / Surface 行的差异；耗时异常（“2,778× slower”）被归到预热之后约 40 行的下一条 App 行上，离故障行超出 ±5 行。
- 整机 logcat（静默 7/72）：其他进程每对产生 250–1,300 条差异，只有重试风暴（40 行突发）和崩溃能排上来。实际用法应当先 `--app`（`diff`）或只给 App 的行。

**单文件对照：对比本身有没有用**（同样 96 对、同样参数跑 `clues`，只把正常日志换成空文件；`--datasets dualphone,dualphone_single`，结果在 `region-eval-dualphone-clues-2026-12-11.json` 的 `pair_vs_single`）。单文件时同一份异常日志在同机、跨机两组里结果相同，所以两组的“单文件”列相同。

| 场景 | 同机 / 跨机 | 只留 App：成对 | 只留 App：单文件 | 只有成对盖住 | 整机：成对 | 整机：单文件 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 缺失 | 同机 | 5/6 | 0/6 | 5 | 0/6 | 0/6 |
| | 跨机 | 0/6 | 0/6 | 0 | 0/6 | 0/6 |
| 顺序反转 | 同机 | 2/6 | 0/6 | 2 | 0/6 | 0/6 |
| | 跨机 | 1/6 | 0/6 | 1 | 0/6 | 0/6 |
| 耗时漂移 | 同机 | 5/6 | 0/6 | 5 | 0/6 | 0/6 |
| | 跨机 | 6/6 | 0/6 | 6 | 0/6 | 0/6 |
| 重试风暴 | 同机 | 6/6 | 6/6 | 0 | 2/6 | 3/6 |
| | 跨机 | 6/6 | 6/6 | 0 | 5/6 | 3/6 |
| 假报错干扰 | 同机 | 5/6 | 3/6 | 3 | 0/6 | 0/6 |
| | 跨机 | 0/6 | 3/6 | 0 | 0/6 | 0/6 |
| 数值退化 | 同机 | 6/6 | 3/6 | 3 | 0/6 | 0/6 |
| | 跨机 | 3/6 | 3/6 | 0 | 0/6 | 0/6 |
| **静默合计** | 同机 | 29/36 | 12/36 | **18** | 2/36 | 3/36 |
| | 跨机 | 16/36 | 12/36 | **7** | 5/36 | 3/36 |
| | 全部 | **45/72** | **24/72** | **25** | 7/72 | 6/72 |
| 崩溃 | 同机 + 跨机 | 12/12 | 12/12 | 0 | 12/12 | 12/12 |

- 只留 App 时，静默 72 对里 **25 对只有成对才盖住**（同机 18、跨机 7），反过来只有单文件盖住的 4 对（同机 1、跨机 3）。成对的价值集中在缺失、顺序、耗时三类（单文件 0/36，成对 24/36）；重试风暴单文件就能找到（40 行 Warn 突发，靠频次），崩溃同理。
- 单文件在“假报错干扰”上的 6 次命中（都是联发科那 3 份异常日志，同机、跨机各算一次）是巧合：单文件把两边共有的诱饵 ERROR `upload batch failed` 排进前 5，这行恰好在真值行（`token refresh requested`）±5 行内；它并没有指出少了 `token refreshed`。
- 整机 logcat 上成对与单文件差不多（7 对 6，只有成对盖住 3 对），对比的价值被其他进程的差异淹没。

**结论**：在“同一台手机、只看 App”这个最贴近“同版本回归对比”的场景里，Logveer 能把关键词完全找不到的静默故障放进 5 个区域里的 81%，其中一半（18/36）离开正常日志就找不到；换到另一家芯片的手机上对比，跨平台噪音进了 App 进程本身，覆盖掉到 44%，且好对好也给出同样高的分数。下一步的引擎问题（另议，不在这次改）：跨平台降权要能作用到目标 App 进程内的厂商行；单次出现的相邻行顺序变化目前不检测；需要一个“这对差异都像平台噪音”的整体置信度。

复现：

```bash
python3 -I bench/label_dualphone.py ../logfork-data/android/dualphone --out bench/results/dualphone-labels-2026-12-11.json
python3 -I bench/run_region_eval.py --datasets dualphone,dualphone_single --source clues --out bench/results/region-eval-dualphone-clues-2026-12-11.json
python3 -I bench/run_region_eval.py --datasets dualphone --source diff --out bench/results/region-eval-dualphone-diff-2026-12-11.json
python3 -I bench/run_skill_proxy.py --datasets dualphone --logveer bench/results/region-eval-dualphone-clues-2026-12-11.json --out bench/results/skill-proxy-dualphone-2026-12-11.json
```

## 真实大模型 A/B：Logveer 能给会写脚本的大模型助手带来多少（2026-12-11）

`bench/run_llm_ab.py`：同一模型（Claude Sonnet 5.5，`claude -p`，每次独立目录、不读用户设置、无 MCP）、同一问题描述（用户口吻，不含日志原词），三组：

- **agent**：大模型助手 + 排障 skill（可跑 shell / grep / 现写 Python，skill 要求先理解正常日志再找缺失、新增、顺序、频次、数值、耗时差异）；
- **agent_lv**：同上，再给 `logveer` 命令行（`clues` / `diff` / `view`）；
- **pack**：一次调用、无工具，只给 `logveer clues` 线索包。

答案为坏日志最多 5 个行范围（每个 ≤ 40 行），故障行在范围 ±5 行内算命中。样本 63 个：双机整机 logcat 26（静默 6 类 × 同机 / 跨机 × 2，崩溃 2；约 5,600 行，告知包名）、可比性人工标注的 Issue 成对 22、整机 bugreport 15（每份不同的异常 bugreport 一对，`.zip` 结构，数十万行）。每例每组只跑一次。总花费 15.40 美元（含两轮试点 1.32）。结果 `bench/results/llm-ab-2026-12-11.jsonl`（只有 key、命中、行范围、token 与费用，不含日志与模型原文；前 135 行由运行日志恢复，只有 ±5 命中与费用）。

| 样本 | n | agent | agent + Logveer | 只给线索包 |
| :--- | :--- | :--- | :--- | :--- |
| 双机静默，同机 | 12 | 10 | 12 | 3 |
| 双机静默，跨机 | 12 | 12 | 11 | 2 |
| 双机崩溃 | 2 | 2 | 2 | 2 |
| Issue 成对 | 22 | 16 | 17 | 16 |
| 整机 bugreport | 15 | 10 | **13** | 10 |
| **合计** | 63 | **50（79%）** | **55（87%）** | 33（52%） |
| 每次平均费用 | | 0.111 美元 | 0.093 美元 | 0.019 美元 |
| 耗时中位数 | | 14.3 s | 12.3 s | 约 7 s |

- 不一致的样本：只有 agent + Logveer 命中 7，只有 agent 命中 2，两者都漏 6；双侧符号检验 p ≈ 0.18，**差异不显著**。
- 双机静默故障（原以为是 Logveer 的护城河）：大模型助手自己就 22/24，加 Logveer 23/24。几千行的日志上，会写脚本的模型能自己做对比。
- Logveer 的增益集中在**大日志**：整机 bugreport 10 → 13/15。另外每次便宜约 16%、略快。
- 线索包单独喂给模型只有 52%，比让模型自己翻日志差得多：线索包不应作为独立卖点，Logveer 的价值在“被大模型调用的工具”。
- 局限：每例只跑一次（同一模型多跑有波动）；只测了 Sonnet；双机日志短（约 5,600 行），GB 级日志与更弱的本地模型（离线场景）未测，那里 Logveer 的优势可能更大。

### 补测：300 MB – 2 GB 大日志（2026-12-12）

`bench/make_large_pairs.py` 造 10 对大日志（300 MB ×3、600 MB ×3、1 GB ×2、2 GB ×2，220 万–1,680 万行），`run_llm_ab.py --sets large`。半合成：每一行都是两台测试手机的真实 logcat，但体量是拼出来的——背景取自同一台手机的其他录制与 bugreport 系统日志，按 2,000 行一段重排、重复、重定时间戳；中间（30–90% 处）原样埋入一段含静默故障的双机整机录制。好/坏两边背景独立抽取。标注 `bench/results/large-ab-labels-2026-12-11.json`（只有路径、大小、故障行号），数据在仓库外 `/Volumes/Expansion/log/ab-large`。

| 10 对大日志 | 大模型助手 | 助手 + Logveer | 只给线索包 |
| :--- | :--- | :--- | :--- |
| 命中（±5 行） | 8/10 | 8/10 | 2/10 |
| 总费用 | 3.46 美元 | **2.12 美元（−39%）** | 0.31 美元 |
| 耗时中位数 | 557 s | **275 s（约一半）** | 4 s |

- 2 GB 的两次运行（各一组）第一次 `claude -p` 无输出退出，重跑一次后命中；表中为重跑结果。助手自己在 2 GB 上最长一次 39 轮、24 分钟、0.77 美元。
- 两组漏掉的样本不同（各漏 2 例），命中数一样：**大日志上 Logveer 不提高找到率，只省钱、省时间**。
- 线索包单独用仍然很差（2/10）。
- 局限：背景重复，比真实 GB 日志单调（对 `sort | uniq -c` 类脚本更友好）；每例一次；只测 Sonnet。花费 5.89 美元（预算 15）。

## 大文件稳健性：300 MB – 2 GB、`.gz`、bugreport `.zip`（2026-12-12）

脚本 `bench/run_large_robust.py`：对每一对跑 `logveer diff --json --all-lines` 与 `logveer clues --json`，用 `/usr/bin/time -l` 记墙钟与峰值内存（peak memory footprint），同时检查故障行（±5 行）在差异里的名次、线索包是否盖住，并对去掉耗时字段的输出取哈希，核对改动前后逐字节一致。数据：上一节的半合成大日志对（标注 `large-ab-labels-2026-12-11.json`）、其中 1 GB 与 2 GB 各一对用 `gzip -c` 压成 `.gz`（放外接盘 `ab-large-gz/`，不入库）、19 对 bugreport `.zip`（双机集每次录制对同机健康录制 14 对；公开 bugreport 5 份两两相邻配对）。`app` 一行是 `diff --app dev.logveer.probe`（按 App 筛选，MCP 的 `filter` 同一条路径）。

M1（16 GB）、release、数据拷到内置 SSD，3 次取中位数（内存取最大）。结果 `results/large-robust-{before,after}-2026-12-12.json`（只有文件名、大小、耗时、名次与哈希）。

| 输入（好 + 坏） | 命令 | 改前 耗时 / 峰值 | 改后 耗时 / 峰值 |
| :--- | :--- | :--- | :--- |
| 300 MB + 300 MB | diff | 2.8 s / 259 MB | 2.7 s / 259 MB |
| | clues | 2.8 s / 292 MB | 2.8 s / 275 MB |
| | diff `--app` | 2.3 s / **781 MB** | 2.3 s / **242 MB** |
| 1 GB + 1 GB | diff | 9.5 s / 680 MB | 9.1 s / 671 MB |
| | clues | 9.7 s / 721 MB | 9.8 s / 701 MB |
| | diff `--app` | 8.2 s / **2,807 MB** | 8.0 s / **708 MB** |
| 1 GB + 1 GB `.gz`（各约 120 MB） | diff | 13.7 s / 721 MB | 12.6 s / 711 MB |
| | clues | 13.6 s / 744 MB | 13.4 s / 737 MB |
| 2 GB + 2 GB（2.20 + 2.10 GB，3,230 万行） | diff | 20.5 s / 1,478 MB | **18.6 s** / 1,489 MB |
| | clues | 19.3 s / 1,177 MB | 19.2 s / 1,194 MB |
| | diff `--app` | 18.3 s / **6,033 MB** | **14.9 s / 1,038 MB** |
| 2 GB + 2 GB `.gz`（各约 180 MB） | diff | 27.5 s / 1,109 MB | **24.0 s** / 1,096 MB |
| | clues | 25.3 s / 1,054 MB | 24.5 s / 1,046 MB |
| 双机 bugreport `.zip`（35–75 MB，解压约 235 MB）14 对 | diff / clues | 4.2–7.2 s / 467–621 MB | 4.2–6.8 s / 467–608 MB |
| 公开 bugreport `.zip`（0.4–19 MB）5 对 | diff / clues | 0.1–2.4 s / 30–236 MB | 0.1–1.9 s / 30–238 MB |

- **27 行输出全部与改前逐字节一致**（哈希相同），故障名次与线索覆盖不变（2 GB 两对故障分别排第 11、第 7 名，`.gz` 那对线索包盖住；300 MB–1 GB 的静默故障整机成对仍排不进差异，同上一节“只给线索包 2/10”）。合成门禁 5/5、零误报；CiDiff 100 对 F1 0.542，第 1/5/10 名 91/97/97%，均不变。
- 修了什么：
  1. **按 App 筛选内存爆掉**：`analysis.rs` 的 `index_filtered` 原来一次把整份文件每条记录都读成字符串（2 GB 文件约 5 GB 内存），2 GB 一对峰值 6.0 GB。改为每 65,536 条一块流式扫两遍（先找进程号，再只读回保留的条目），峰值 6.0 → 1.04 GB，并快了 3.4 s。`--profile 3gpp` 的两条同类路径（`index_3gpp_canonical`、无 3GPP 事件时的回退）也改成分块读，少存一份全文字符串（回退时仍会在内存里重建一份全文，3GPP 场景未做大文件实测）。
  2. **零散读条目**：`guess_app`（不筛选时给出“建议只看的 App”，`diff` 与 MCP 都会调用）对每条 `Activity*` 记录单独打开文件、读一次；2 GB 坏日志有约 5.7 万条，SSD 上约 6 s。新增 `indexer::EntryReader`：一个文件句柄、每次读 4 MiB 窗口供后面的条目复用（零散条目也近似顺序读），SSD 上降到约 0.5 s。按行翻页（`lines_page`）也改用它。
  3. **压缩包先后解压**：`Analysis::start` 原来逐个准备输入，现在各输入同时解压/落盘：2 GB `.gz` 一对“可以翻看行”7.8 → 3.7 s，总耗时约 −3 s；bugreport `.zip` 一对 1.5 → 0.8 s。
  4. **截断或损坏的压缩包报错看不懂**：原来是 `io error: incomplete deflate stream`、`zip: invalid Zip archive: Could not find EOCD`，不说哪个文件。现在为 `<文件>: the gzip file is truncated or corrupt (...); check it with `gzip -t`, or copy it again`（zip / xz / bz2 / zstd 同理）；找不到文件等错误也带上文件名。
- 已经是好的、没改：`.gz` / `.xz` / `.bz2` / `.zst` / `.zip` / `.tar.*` 解压本来就边解边写临时文件（超过 16 MiB 落盘），内存不随压缩包大小涨；内存约为输入的 0.25–0.35 倍，主要是每条记录的索引数组（`entry_offsets` 每条 16 字节），要再降需改共享结构 `models.rs`（桌面版也在用），这次没动。2 GB 一对的时间大头是建索引（6 个解析线程跑满，模板合并单线程约 4.5 s）和差异扫描（单线程约 3 s）。
- **慢盘**：外接 USB 盘（约 40 MB/s、寻道慢）上 2 GB 一对改前 diff 要 477–1,946 s（同一对 `.gz` 解压落到内置盘只要 36 s）：采样显示读线程 98% 时间卡在 `read()`，之后上面第 2 条的 5.7 万次零散读每次都是一次寻道。改后同一对（`missing/qcom2-mtk2@2000MB`）在 USB 盘上 diff **469 s → 74 s**（窗口 256 KiB 时仍是 469 s：每个窗口一次寻道；4 MiB 后近似顺序读），输出与 SSD 上改前一致；行可读 20 s、完整分析 32 s，主要是盘本身的读速。表中“改后”是 4 MiB 窗口的数字（2 GB 三行复测与 256 KiB 时相同，哈希一致）。
- 回归测试 `crates/logveer-core/tests/large_inputs.rs`：`EntryReader` 与逐条读一致（顺序、倒序、跳读、超过窗口的 300 KiB 条目、磁盘与内存两种来源）；按 App 筛选跨多个块（20 万行、`Start proc` 在最后）时保留条目数与原文件行号正确；截断/损坏的 `.gz`、`.zip` 报错带文件名与检查命令。性能测试（`#[ignore]`）：`LOGVEER_LARGE_PAIR=<含 good.log(.gz)、bad.log(.gz) 的目录> cargo test --release -p logveer-core --test large_inputs -- --ignored --nocapture`，2 GB 一对实测：行可读 1.5 s、完整分析 12.4 s、差异 +6.3 s、建议 App +0.5 s、线索包 +1.7 s。
- 未做：解压阶段没有进度（`--progress` 只在建索引时报，2 GB `.gz` 有约 4 s 无输出，需命令行配合）；单个 2 GB 文件的内存再降一半需改 `entry_offsets` 等共享结构。

### 给大模型的 MCP 工具与 skill（2026-12-12）

改动（提交 `7a49b8c`）：MCP 工具改为“少而准”，每次回复是带行号的短文本，有字节上限（`max_bytes`，默认 4,000）和翻页提示（`more: offset=N` / `more: start_line=N`）：`overview`（各文件行数、时间跨度、日志种类、可比性、建议的 App 与领域、两边 tag 计数）、`diff`（差异分页）、`count`（在模板上“grep”，给出好/坏两边每份文件的次数和行号，不扫原文件）、`get_lines`（按行范围取原文）；`get_clues`、`find_similar_segments`、`diff_logs`（旧 JSON）保留。服务进程缓存最近 2 份分析及其 diff，第一次调用建索引，之后每次约 1 秒内返回。命令行有对应的 `overview` / `page` / `count` / `call`。给大模型的说明在 `skills/logveer/SKILL.md`。

`run_llm_ab.py` 的 `agent_lv` 改为“MCP 服务 + `SKILL.md` 用法部分”，旧的命令行组改名 `agent_lv_cli`。基线是 2026-12-11 / 12-12 两次的旧 `agent_lv`（命令行）和 `agent`（无 Logveer），同一批样本，每例只跑一次。skill 改过一次（第 2 轮：小日志可以直接读原文；问题针对某个 App 时用 App 筛选再看 diff；回答前对照正常日志核对），两轮都列出。结果 `bench/results/llm-ab-{large,small}-mcp-2026-12-12.jsonl`（只有 key、命中、行范围、token、费用与耗时）。

**10 对 300 MB – 2 GB 大日志**（±5 行）：

| | 命中 | 总费用 | 每找到一个的费用 | 耗时中位数 | 总耗时 | 轮数中位数 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 大模型助手（12-12） | 8/10 | 3.46 美元 | 0.432 | 557 s | 5,440 s | 14 |
| 助手 + 命令行（12-12） | 8/10 | 2.12 美元 | 0.266 | 275 s | 3,428 s | 14 |
| 助手 + MCP，第 1 轮 | **9/10** | 2.03 美元 | 0.226 | 178 s | 2,104 s | 10 |
| 助手 + MCP，第 2 轮 | **9/10** | **1.80 美元** | **0.200** | **168 s** | **2,080 s** | 10 |

- 与命令行组比：每找到一个故障的费用 −15% / −25%，耗时中位数 −35% / −39%，总耗时 −39%；与无 Logveer 比费用约减半、耗时约 −70%。两轮各漏 1 例，漏的样本不同（第 1 轮 `degrade` 300 MB 跨机，第 2 轮 `noise` 1 GB），两轮合计 18/20 对基线 8/10。
- 省时间的主要原因：命令行每次调用都要重新读、重新分析整对 GB 文件（2 GB 一对在外接硬盘上约 1–2 分钟），MCP 服务只做一次。
- 顺带修复：`Analysis::suggest_app`（diff 报告里的“建议 App”）以前把每条 `Activity*` 记录逐条从磁盘随机读出来，2 GB 整机日志上 `logveer diff` 超过 10 分钟没跑完；改为只读模板可能含 `Start proc` / `START` / `Displayed` 的记录，结果不变。

**小日志子集 11 例**（双机整机 logcat 6 例，约 5,600 行；整机 bugreport 5 例）：

| | 命中 | 总费用 | 每找到一个的费用 | 耗时中位数 |
| :--- | :--- | :--- | :--- | :--- |
| 大模型助手（12-11） | 6/11 | 1.52 美元 | 0.254 | 14 s |
| 助手 + 命令行（12-11） | 10/11 | 1.70 美元 | 0.170 | 30 s |
| 助手 + 命令行，今天重跑 | 9/11 | 1.31 美元 | 0.145 | 14 s |
| 助手 + MCP，第 1 轮 | 7/11 | 1.43 美元 | 0.205 | 21 s |
| 助手 + MCP，第 2 轮 | 7/11 | 1.33 美元 | 0.190 | 17 s |
| 助手 + MCP，第 3 轮（skill 按规模分两套） | 8/11 | 1.88 美元 | 0.235 | 15 s |

- **小日志上找到率下降**：MCP 两轮 14/22，命令行两次 19/22（仍高于无 Logveer 的 6/11）。两轮都漏的：`order/qcom0-mtk0`（跨机顺序反转，Logveer 的各个视图里都没有这一处，命令行组是自己读原文找到的）和一例 bugreport Java 崩溃（命令行组也只中 1/2）。第 2 轮改了 skill 后找到率没变，漏的样本有一半换了，说明单次运行波动大。
- 推测：给了一整套 MCP 工具后，大模型更依赖工具输出、少读原文；几千行的日志上读原文本身就不贵。待做：小日志时 skill 直接让大模型读原文、只把 Logveer 当对照，或按 `overview` 的规模分两套用法，再复测。
- 局限：每例每组只跑一次（小样本上同一组两次可差 1–3 例）；只测 Sonnet；大日志耗时受外接硬盘与其他会话同时读盘影响。本次花费 7.90 美元（预算 10）。
- 第 3 轮（合入 main 后）：`SKILL.md` 改为先 `overview` 再按规模分两套用法，小日志只调一次 `get_clues`，然后自己读、grep 原文，Logveer 只作对照；大日志的用法不变。结果 8/11（第 1、2 轮 7/11，命令行组 10/11、9/11）：`order/qcom0-mtk0` 和一直没找到的 `Levyra-deepsound#794` 这次找到了，但 `degrade/qcom1-qcom1`、`slow/qcom2-qcom2`、`Auxio#1261` 没找到；多数运行仍然只有 5 轮左右，大模型拿到线索后很少再读原文。和命令行组的差距缩小到 1–2 例，在单次运行的波动范围内，**还不能说已经修好**。这次改的只是 skill 里小日志那部分，大日志没有重测。花费 1.88 美元（预算 2）。命令：`run_llm_ab.py --arms agent_lv --sets dualphone,bugreport --keys <11 个 key> --round mcp-skill3`（新增 `--keys`、`--round` 参数）。

### 第 4 版：overview 带第一页差异、按规模分用法、命令行共享索引、首次调用报进度（2026-12-12）

改动：

- `overview` 一次返回概况和第一页差异（5 条），并加一行 `size:`，按规模给出用法。
- `SKILL.md` 按这一行分为两套用法：小日志自己读、grep 原文，Logveer 用来指位置；大日志只用工具，不读原文。
- 命令行通过后台进程共享索引。
- MCP 首次调用时报告进度。

**大日志与小日志：** 只要有一份文件超过 20 万行或 50 MB，就算大日志；其余为小日志。这一阈值和下面的结果吻合：

- 小日志在千行级，直接读原文很便宜；
- 20–100 MB 时，没有 Logveer 的大模型已经开始漏；
- 300 MB 以上直接读原文不可行。

每例跑一次，只有小日志重复了 3 轮。按 N5 计（命中真实故障行 ±5 行内）：

| 日志 | 组 | 找到 | 每找到一个 | 中位耗时 |
| :--- | :--- | :--- | :--- | :--- |
| 小日志 11 例（3 轮） | MCP + skill | 27/33（3 轮分别为 10、9、8） | 0.22 美元 | 20 s |
| 小日志 11 例 | 命令行 + skill | 10/11 | 0.14 美元 | 14 s |
| 中日志 6 对（20–100 MB） | MCP + skill | 6/6 | 0.20 美元 | 29 s |
| 中日志 6 对 | 不用 Logveer | 4/6 | 0.33 美元 | 39 s |
| 大日志 10 对（300 MB–2 GB） | MCP + skill | 10/10 | 0.17 美元 | 130 s |

上一版对照：小日志 MCP 版 7、7、8 /11；大日志 9/10，每找到一个 0.20–0.23 美元。

结论：

- **小日志**：MCP 版从平均 7.3 提到 9.0 /11，和命令行版（10/11、9/11、10/11）的差距缩小到约 1 例。命令行版每找到一个更便宜（0.14 对 0.22 美元）。按单例看，波动仍然很大：三轮都中的有 7 例，至少漏过一次的有 4 例：
  - 双机样本 `slow/qcom2-qcom2`；
  - 3 例 bugreport。
- **中日志**：不用 Logveer 的两例漏报都在 20 MB 的跨机对上。
- **大日志**：10/10，每找到一个 0.17 美元，是目前最好的一次。耗时主要花在第一次建索引上：数据放在外接 USB 硬盘，2 GB 的一对要 6–9 分钟。

花费：

- 小日志 8.8 美元；
- 中日志 2.8 美元（其中有 0.4 美元的运行因账户临时报错作废，已重跑）；
- 大日志 1.7 美元；
- 合计约 13.6 美元（预算 15）。

结果文件是 `bench/results/llm-ab-v4-2026-12-12.jsonl`，只含双机、中日志、大日志三组的行；bugreport 组只给汇总。中日志由 `make_large_pairs.py --sizes 20,20,50,50,100,100 --seed 11` 生成，标注在 `bench/results/mid-ab-labels-2026-12-12.json`。
