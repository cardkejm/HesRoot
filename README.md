# HesRoot — HONOR WIN Pad (HES-W00) 一键临时 root

HesRoot 是一款面向 **HONOR WIN Pad（HES-W00，Android 16 / 11.0.0.130，内核 6.12.81 `g890797cbdad4`）** 的一键临时 root 应用。

应用通过内置 shell 通道（或 Shizuku）在 `uid 2000` 下运行内核提权链；提权成功后自动完成管理器 handoff（`ko_patch` → 部署 `ksud`/驱动 → `finit_module` → 恢复 SELinux Enforcing），KernelSU / SukiSU Nova 管理器即可正常接管，`su` 立即可用。所有链均为内核内存利用，**不改分区、不写盘、不解 BL**，重启即恢复。

- 版本与更新记录：见 [CHANGELOG.md](CHANGELOG.md)
- CVE-2026-53361 移植报告与 exploit 源码：见 [docs/cve53361/](docs/cve53361/)
- 源码：https://github.com/cardkejm/HesRoot

## 功能

### shell 通道

- **内置 shell 服务** `com.hesroot.winpad.shell.ShellDaemon`：`app_process` 以 uid 2000 运行，文件 IPC，不需要装 Stellar / Shizuku
- **Shizuku**：安装并授权后自动优先走 Shizuku
- 状态卡实时显示：授权通道（Shizuku 已授权 / adb 内置 shell / 无授权）、提权状态、SELinux、开机时长

### 提权链（10 条，均适配 HES-W00 / g890797cbdad4）

9 条走统一的 `chain.sh <chain> <backend> <mgr_pkg>`，另 1 条 `hoc` 走 HOneClick 独立流程：

| chain | 说明 |
| --- | --- |
| **53362**（默认） | CVE-2026-53362：IPv6 fraggap 15B 越界写 → sock_rmem_free 5 写；物理写 selinux_state → ko_patch → finit_module → 恢复 Enforcing；干净 boot 实测 7/7、0 panic |
| **99491** | rootd 通道 + ko_patch + ksud late-load；可能短暂掉蓝牙 |
| **53361** | CVE-2026-53361：AF_UNIX GC 失步 → pipe_buffers order-2 UAF → 任意物理读写 → tracefs 捕获 cred 并直接 patch；物理写 selinux_state 1→0 → ko_patch → finit_module → 恢复 Enforcing=1；步骤较多、偶发需重试 |
| 143466 | CVE-2026-143466：IPV6_ADDRFORM 遗留 pinet6 UAF；未命中可安全重试；成功后勿杀 `x143466` |
| 99233 | HyperBreak：tracefs fake-ring 写 cred + UMH finit_module（HWP240yes 默认链） |
| 99235 | HyperBreak：tracefs hist 写 cred（借 99233 的 UHID slide） |
| 99490 | HyperBreak：Wacom fake-parse 写（wprobe 取 slide） |
| 143204 | 两阶段（P1 Permissive+slide → P2 cap_effective）；**单次，未命中须重启** |
| 97935 | tracefs hist UAF；全程 Enforcing=1；**单次，未命中须重启** |
| **hoc**（实验） | HOneClick 99491-125：Wacom touch UAF + UHID 写 cred；**仅 KernelSU**；实验性 |

- **CVE-2026-53361** 的移植细节、exploit 源码、运行脚本、实测日志与截图：见 [docs/cve53361/](docs/cve53361/)（[REPORT.md](docs/cve53361/REPORT.md)）。
- 选 143204 / 97935 / 53361 点「一键提权」会先弹确认框，说明失败/重启注意事项。
- 链报告 `REBOOT_REQUIRED=1` 时，日志会提示重启设备（`FLOW_RESULT=REBOOT_REQUIRED`），应用不会自动重启。

### 管理器适配

- 支持 **KernelSU 官方 3.3.2**（`me.weishu.kernelsu`）与 **SukiSU Nova 3.0.0**（`com.sukisu.nova`）
- 按所选管理器自动部署对应后端资产（`ko_patch` / `ksu-template.ko` / `ksud` / `syms.txt`），并执行管理器 handoff：`ko_patch` → 部署 `/data/adb/ksud` 与模块（`/data/adb/ksu/lib/android16-6.12_kernelsu.ko`）与 `su`/`ksud` 符号链接 → `finit_module(allow_shell=1)` → 恢复 Enforcing
- **管理器识别修复**：提权成功后若 dmesg 无 `Crowning manager` → `setenforce 0` → `pm install -r` 管理器 → `setenforce 1` → 复查 dmesg

### 界面与交互

- 深色卡片 UI（渐变背景 / 圆角卡片 / chip 状态 / 彩色主按钮）+ **横屏双栏**（左控制、右日志）
- 提权链磁贴按实测成功率排序，常用 3 条外收进「更多方案」
- 链说明与「⚠ 缺点」独立提示面板、确认弹窗、实时日志（500ms 状态刷新）
- **日志区**：不自动清空；每次提权自动保存最近 **5 次记录**（重启后仍在，「历史」可查看/载入）；自动跟随底部（向上翻看历史时不会被打断）；支持长按选择、**复制日志**、**保存日志**（保存到 App 外部目录并给出 `adb pull` 命令）；修复横屏滚动
- **提权中/清理中**：主按钮与状态卡实时显示已用时长；自动锁定通道 / 管理器 / 提权链与次要按钮，防误操作
- 状态卡三格（授权通道 / SELinux / 开机时长）常显；「来源 / 关于」可折叠（默认收起）
- 不支持 Shizuku 时提供下载入口；无 shell 通道时提示并复制 adb 启动命令

## 兼容性

- 设备：**HONOR WIN Pad HES-W00**（11.0.0.130 / SP6C00E126R102P2）
- 内核：`6.12.81-android16-6-g890797cbdad4-abogki586174351-4k`（`chain.sh` 校验完整内核串，其他内核拒绝执行）
- 管理器：KernelSU 3.3.2 / SukiSU Nova 3.0.0
- 默认提权链：**CVE-2026-53362**（干净 boot 实测 7/7、0 panic）；常用前 3 条为 53362 / 99491 / 143466
- 已在本机干净 boot 实测成功：`99491`、`99233`、`99235`、`143466`、`97935`、`99490`、`hoc`、`53362`、`53361`
- `143204` 未命中时会导致设备重启，不推荐
- `53361`：干净 boot 下 CLI 与 App UI 均实测全链成功（`uid 2000 → root → su uid=0 / u:r:ksu:s0`，管理器识别成功）；Step9 轮转命中为概率性，未命中会安全失败并要求重启
- 已知问题：`hoc` 使用的 LKM 与官方管理器版本不完全匹配（显示「需要更新内核」）

## 用法

1. 安装 `HesRoot-v1.6.0.apk`，打开「WIN Pad 提权」。
2. 启动 shell 通道（二选一，每次开机一次）：
   - **adb**：`adb shell sh /sdcard/Android/data/com.hesroot.winpad/files/start.sh`（App 内可点「复制 adb 启动命令」）
   - **Shizuku**：安装 Shizuku 并启动服务 → App 内点「获取 Shizuku 权限」授权
3. 选管理器 → 选链（默认 53362；其它链在「更多方案」）→ 点「一键提权」→ 按提示确认 → 等日志完成。
4. 成功判据：`KernelSU 内核模块已加载`、`su 验证通过（uid=0）`、管理器识别成功；打开所选管理器应显示「工作中」。
5. 日志不会自动清空：每次提权记录会保留最近 5 次（重启后仍在），点「历史」可查看/载入；也可用「复制 / 保存」导出。

## 安全提示与限制

- 所有链都是内核内存利用，**不改分区、不写盘、不解 BL**；重启即恢复（临时 Root 仅本次开机有效）。
- **53361**：成功后保留 2 个 root keepalive 进程（`exp53361`），重启即清理，**不要强杀**；若释放管道后的 Step9 轮转失败，本次开机不能再试，必须重启（脚本写 `REBOOT_REQUIRED=1`）。该链有概率性，偶发失败可能导致设备自动重启（自动恢复，不写分区）。
- **53361 / 53362** 会短暂将 `selinux_state.enforcing` 物理写为 0，在 `finit_module` 加载管理器驱动后恢复为 1；`ksud install` 后 `su` 可用（`u:r:ksu:s0`）。
- 143204 / 97935：**一次机会**，失败后本次开机不能再试，请重启；不要强杀 `cve143204` / `cve97935`。
- 143204 还需开机 ≥120 秒、CPU 空闲时运行。
- 99491 可能短暂掉蓝牙，重启恢复。
- 成功后不要 `ksud unload`，不要杀提权进程。
- `53361` / `53362` 的管理器 handoff 路径与后端无关；**KernelSU 3.3.2 已真机全链实测，SukiSU Nova 3.0.0 后端未单独真机验证**（资产静态核对通过，使用 SukiSU 时请自行确认）。
- 请仅在自有或获授权的设备上使用；实验性质，风险自担。

## 构建

```powershell
$env:JAVA_HOME='D:\android-tools\jdk\jdk-17.0.20.1+1'
$env:ANDROID_HOME='D:\android-tools\sdk'
D:\android-tools\gradle-8.7\bin\gradle.bat -p E:\解锁\src\HesRoot :app:assembleDebug --no-daemon
# → app\build\outputs\apk\debug\app-debug.apk
```

`powershell -File E:\解锁\src\HesRoot\build.ps1` 亦可（自动拷到 `E:\解锁\dist\HesRoot-v1.6.0.apk`）。

- AGP 8.5.2 + Kotlin 2.2.0 + compileSdk 34；依赖 `dev.rikka.shizuku:api/provider:13.1.5`
- 中文路径需 `android.overridePathCheck=true`（已在 `gradle.properties`）
- Shizuku 13.1.5 的 `Shizuku.newProcess` 为 private → 通过反射调用（`shizukuNewProcess`）

## 源码结构

```
app/src/main/java/com/hesroot/winpad/MainActivity.kt        界面 + 状态 + 提权流程 + 链列表
app/src/main/java/com/hesroot/winpad/ShellChannel.kt        App 侧文件 IPC（写 req / 等 resp）
app/src/main/java/com/hesroot/winpad/shell/ShellDaemon.java 内置 shell 服务（uid 2000）
app/src/main/assets/kit/chain.sh                            统一链入口（53361 / 53362 / 99233 / ...）
app/src/main/assets/kit/chains/                             各提权链资产（含 cve53361 / cve53362）
app/src/main/assets/kit/ksu/                                管理器后端资产（KernelSU / SukiSU）
app/src/main/assets/kit/chain/、kit/hoc/                    99491 rootd 与 HOneClick 资产
app/src/main/assets/manager/                                KernelSU_3.3.2.apk / SukiSU_Nova_3.0.0.apk
docs/                                                       移植报告、研究记录、截图
```

## 文档与许可

- [CHANGELOG.md](CHANGELOG.md) — 各版本更新记录
- [docs/cve53361/REPORT.md](docs/cve53361/REPORT.md) — CVE-2026-53361 移植报告（机制、handoff、修复历程、实测记录、限制、复现）
- [docs/cve53361/exp53361_hes.cc](docs/cve53361/exp53361_hes.cc) — CVE-2026-53361 exploit 源码（含 `--handoff`）
- [docs/cve53361/cve53361-run.sh](docs/cve53361/cve53361-run.sh)、[docs/cve53361/build.sh](docs/cve53361/build.sh)
- [docs/chains-research.md](docs/chains-research.md)、[docs/detection-results.md](docs/detection-results.md) — 方案调研与检测记录
- 许可证：[LICENSE](LICENSE)（MIT，本项目代码）；第三方组件见 [NOTICE.md](NOTICE.md)