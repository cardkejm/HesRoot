# HesRoot v1.6.0 — WIN Pad (HES-W00) 一键临时 root

> 源码：https://github.com/cardkejm/HesRoot · Release: https://github.com/cardkejm/HesRoot/releases/tag/v1.6.0
> 产物：`E:\解锁\dist\HesRoot-v1.6.0.apk`（debug 签名）；v1.6.0 新增：**CVE-2026-53361**（AF_UNIX GC 失步 → pipe_buffers UAF → cred 直改，已适配 KernelSU / SukiSU Nova 管理器 handoff）与 **CVE-2026-53362**（IPv6 fraggap → sock_rmem_free 5 写）两条提权链；两条链均在本机 HES-W00 干净 boot 上实测成功（uid 2000 → root + su）。
> 上一版：v1.5.0 加了开机时长显示、143204 倒计时、应用图标、来源/关于卡片；v1.2.x 加了 Shizuku 通道 / 新 UI / 横屏；v1.1.0 把 shell 服务内置。

## 现在有什么（v1.6.0）

- **shell 通道**：
  - **内置 shell 服务** `com.hesroot.winpad.shell.ShellDaemon`（app_process / uid 2000，文件 IPC，不用装 Stellar/Shizuku）
  - **Shizuku**（装了 + 授权后自动优先走 Shizuku）
  - 状态卡实时显示：授权通道（Shizuku 已授权 / adb 内置 shell · pid / 无授权）、提权状态（已提权 → 哪个管理器）、SELinux
- **10 条提权链**（9 条走 `chain.sh <chain> <backend> <mgr_pkg>`，另 1 条 `hoc` 走 HOneClick 独立流程；全部 HES-W00 / g890797cbdad4）：
  | chain | 说明 |
  | --- | --- |
  | **99491**（默认） | rootd 通道 + ko_patch + ksud late-load。**本机实测成功**（12-29 7 秒）；可能短暂掉蓝牙 |
  | **53362** | CVE-2026-53362：IPv6 fraggap 15B 越界写 → sock_rmem_free 5 写；物理写 selinux_state → ko_patch → finit_module → 恢复 enforcing。**干净 boot 实测 7/7，0 panic** |
  | **53361** | CVE-2026-53361：AF_UNIX GC 失步 → pipe_buffers order-2 UAF → 任意物理读写 → tracefs 捕获 cred 并直接 patch；物理写 selinux_state 1→0 → ko_patch → finit_module → 恢复 enforcing=1。**已适配 KernelSU / SukiSU Nova**；干净 boot 实测通过（可能需 1~3 次尝试；释放管道后 Step9 轮转失败须重启） |

> **CVE-2026-53361 移植报告与 exploit 源码**：`docs/cve53361/`（`REPORT.md`、`exp53361_hes.cc`、`cve53361-run.sh`、`build.sh`）。
  | 143466 | IPV6_ADDRFORM pinet6 UAF；未命中可安全重试；成功后勿杀 x143466 |
  | 99233 | HyperBreak：tracefs fake-ring 写 cred + UMH finit_module（HWP240yes 默认链） |
  | 99235 | HyperBreak：tracefs hist 写 cred（借 99233 的 UHID slide） |
  | 99490 | HyperBreak：Wacom fake-parse 写（wprobe 取 slide） |
  | 143204 | 两阶段（P1 Permissive+slide → P2 cap_effective）；**单次，未命中须重启** |
  | 97935 | tracefs hist UAF；全程 Enforcing=1；**单次，未命中须重启** |
  | **hoc**（实验） | HOneClick 99491-125：Wacom touch UAF + UHID 写 cred；**仅 KernelSU**；未本机验证 |
- 选 143204 / 97935 / 53361 点「一键提权」会先弹确认框；输出含 `REBOOT_REQUIRED` 时日志会提示重启。
- **全新的深色卡片 UI**（渐变背景 / 圆角卡片 / chip 状态 / 彩色主按钮）+ **横屏双栏**（左控制、右日志）。
- 管理器：KernelSU 官方 3.3.2（me.weishu.kernelsu）/ SukiSU Nova 3.0.0（com.sukisu.nova）。
- 「管理器识别修复」：提权成功后若 dmesg 无 `Crowning manager` → setenforce 0 → pm install -r 管理器 → setenforce 1 → dmesg。

## 用法

1. 装 `HesRoot-v1.6.0.apk`，打开「WIN Pad 提权」。
2. 起 shell 通道（二选一）：
   - **adb**：电脑上执行一次（每次开机一次）
     `adb shell sh /sdcard/Android/data/com.hesroot.winpad/files/start.sh`
     （App 里点「复制 adb 启动命令」）
   - **Shizuku**：装 Shizuku + 启动服务 → App 里点「获取 Shizuku 权限」授权
   - 状态卡显示「授权通道」后即可
3. 选管理器 → 选链（默认 99491）→ 点 **一键提权** → 等日志。
4. 成功：`KernelSU 内核模块已加载` → 管理器识别 → 打开管理器显示「工作中」。

## 安全提示

- 所有链都是内核内存利用，**不改分区、不写盘、不解 BL**；重启即恢复。
- **53361**：成功后保留 2 个 root keepalive 进程（`exp53361`），重启即清理；若释放管道后的 Step9 轮转失败，本次开机不能再试，必须重启（脚本会写 `REBOOT_REQUIRED=1`，请不要强杀 `exp53361`）。
- **53361 / 53362** 会短暂把 `selinux_state.enforcing` 物理写为 0，在 `finit_module` 加载管理器驱动后恢复为 1；`ksud install` 后 `su` 可用（`u:r:ksu:s0`）。
- 143204 / 97935：**一次机会**，失败后本次开机不能再试，请重启（别强杀进程）。
- 143204 还要等开机 ≥120 秒、CPU 空闲时再跑（HWP240yes 的 readiness 检查）。
- 99491 可能短暂掉蓝牙，重启恢复。
- 成功后不要 `ksud unload`，不要杀提权进程（x143466 / cve97935 等）。

## 构建

```powershell
$env:JAVA_HOME='D:\android-tools\jdk\jdk-17.0.20.1+1'
$env:ANDROID_HOME='D:\android-tools\sdk'
D:\android-tools\gradle-8.7\bin\gradle.bat -p E:\解锁\src\HesRoot :app:assembleDebug --no-daemon
# → app\build\outputs\apk\debug\app-debug.apk
```
`powershell -File E:\解锁\src\HesRoot\build.ps1` 也行（自动拷成 `E:\解锁\dist\HesRoot-v1.6.0.apk`）。

- AGP 8.5.2 + Kotlin 2.2.0 + compileSdk 34；依赖 `dev.rikka.shizuku:api/provider:13.1.5`
- 中文路径需 `android.overridePathCheck=true`（已在 gradle.properties）
- Shizuku 13.1.5 的 `Shizuku.newProcess` 是 private → 走反射调（`shizukuNewProcess`）

## 源码结构

```
app/src/main/java/com/hesroot/winpad/MainActivity.kt   界面 + 状态 + 提权流程 + 10 链
app/src/main/java/com/hesroot/winpad/ShellChannel.kt   App 侧文件 IPC（写 req / 等 resp）
app/src/main/java/com/hesroot/winpad/shell/ShellDaemon.java  内置 shell 服务（uid 2000）
app/src/main/assets/kit/                               全部提权链资产（见 新提权方案调研-2026-12-29.md）
app/src/main/assets/manager/                           KernelSU_3.3.2.apk / SukiSU_Nova_3.0.0.apk
```

## 实测结果（2026-12-29 晚，v1.4.1，HES-W00 11.0.0.130）

- ✅ 成功：**99491**（多次）、**99233**、**99235**、**143466**、**97935**、**99490**、**hoc**（HOneClick 99491-125）
- ✅ **53362**（2026-12-30）：干净 boot 7/7 exploit-only、handoff 全链成功（kernelsu live + `su -c id` uid=0 + Enforcing）
- ✅ **53361**（2026-12-31）：干净 boot 实测成功：uid2000 → cred 直改 uid=0 → 物理写 selinux_state → ko_patch → finit_module → 恢复 Enforcing → `su -c id` 返回 uid=0（`u:r:ksu:s0`）；成功后保留 2 个 root keepalive 进程
- ⚠ **53361** 的 Step9 轮转依赖 kmalloc-192 槽位回收：未命中会自动重试无 undercount 的尝试，但一旦释放管道后的轮转失败会写 `REBOOT_REQUIRED=1`（重启再试）
- ❌ **143204**：跑约 1 分钟后**设备自己重启**（未命中），重启后状态正常 → 不推荐
- reboot 后：Enforcing、kernelsu 0、`su` 不存在、管理器仍在 → **重启恢复正常**（全部链都不写分区）
- hoc 用 HOneClick 的 LKM（32680-5）→ KernelSU 管理器显示「工作中 [越狱模式]」但有红条「需要更新内核」；
  日常用 **99491**（和 3.3.2 管理器匹配）
- 已知小问题：横屏时日志区文字超屏**滚不动**（待修）
- 详细实测记录见 `E:\解锁\research\新提权方案调研-2026-12-29.md` §7





