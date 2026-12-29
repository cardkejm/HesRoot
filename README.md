# HesRoot

**HONOR WIN Pad（HES-W00）临时 Root 工具（Android App）** · 个人研究用

- 8 条内核提权链（全部内存利用，**不写分区、不解 BL、重启即恢复**）
- 内置 shell 服务（`app_process`，uid 2000）—— **不用装 Stellar / Shizuku**；装了 Shizuku 也可以走 Shizuku 通道
- 支持 KernelSU 官方 3.3.2 / SukiSU Nova 3.0.0 管理器
- 深色卡片 UI + 横屏双栏
- 实时状态：授权通道 / 提权状态 / SELinux / **开机时长**；143204 的「开机 ≥120 秒」门限带倒计时 / 已满足
- 自动「管理器识别修复」（Crowning manager）

> ⚠️ 仅供自有或已获授权的设备做安全研究。临时 root **仅本次开机有效**，重启失效。
> 部分链未命中可能导致设备卡死或重启（重启后恢复）；**请勿在重要数据未备份时使用**。
> 仅适配 HES-W00 + 内核 `6.12.81-android16-6-g890797cbdad4-abogki586174351-4k`（exact match / 白名单）。

![main](docs/screenshot-main.png)

## 支持的环境

| 项 | 值 |
| --- | --- |
| 机型 | HONOR WIN Pad **HES-W00**（HNHES-Q） |
| 系统 | MagicOS 11.0.0.130 (Android 17, SDK 37) —— 11.0.0.125 同内核也可（白名单按内核串） |
| 内核 | `6.12.81-android16-6-g890797cbdad4-abogki586174351-4k` |
| 管理器 | KernelSU 官方 3.3.2（`me.weishu.kernelsu`）· SukiSU Nova 3.0.0（`com.sukisu.nova`） |
| shell 通道 | 内置 shell 服务（adb 启动 `start.sh`）/ Shizuku（已装并授权时自动优先） |

## 提权链（实测 2026-12-29，HES-W00 11.0.0.130，KernelSU 3.3.2）

| 链 | 机制 | 结果 |
| --- | --- | --- |
| **99491**（默认） | rootd 通道 + ko_patch + ksud late-load | ✅ 多次成功（约 7 秒）；可能短暂掉蓝牙 |
| **143466** | IPV6_ADDRFORM 遗留 pinet6 UAF（tracefs 取 slide） | ✅ 约 17 秒；未命中可安全重试，成功后勿杀 `x143466` |
| **99233** | HyperBreak：tracefs fake-ring 写 cred + UMH finit_module | ✅ 约 5 秒（HWP240yes 默认链） |
| **99235** | HyperBreak：tracefs hist 写 cred（借 99233 的 UHID slide） | ✅ |
| **99490** | HyperBreak：Wacom fake-parse 写 selinux_state/cred | ✅ |
| **97935** | tracefs hist UAF，**全程 SELinux Enforcing=1** | ✅（`FINAL enforce=1`，不翻 permissive） |
| **143204** | 两阶段：P1 Permissive+slide → P2 cap_effective | ❌ 本机跑约 1 分钟后设备重启（未命中）；重启后正常。需要开机 ≥120 秒 / CPU 空闲 |
| **hoc** | HOneClick 99491-125：Wacom touch_input UAF + UHID 写 cred | ✅ 实验链（仅 KernelSU）；LKM 32680-5 与官方 3.3.2 管理器版本不匹配，会显示「需要更新内核」 |

说明：

- 每轮测试都是**先重启再测**；测完最后一次重启 → Enforcing、kernelsu 0、`su` 不存在 → **重启恢复正常**。
- 143204 / 97935 是「一次机会」链（未命中须重启，且请勿强杀相关进程）；选它们会弹确认框。
- 详细调研记录见 [docs/chains-research.md](docs/chains-research.md)。

## 用法

1. 安装 APK（release 里下载，或自己 build）。
2. 打开 App → 「① 连接通道」：
   - **adb（推荐）**：电脑上执行一次（每次开机执行一次）：
     ```bash
     adb shell sh /sdcard/Android/data/com.hesroot.winpad/files/start.sh
     ```
     （App 里有「复制 adb 启动命令」按钮）
   - 或者装 **Shizuku** 并启动服务，然后点「获取 Shizuku 权限」授权。
3. 选管理器 → 选提权链（默认 99491）→ 点 **一键提权** → 看日志。
4. 成功后管理器中显示「工作中」；「提权状态」会显示 `已提权 → KernelSU 官方 3.3.2`。

> 为什么还要 adb 一次：没有 root 的 App 拿不到 uid 2000 的 shell，必须由 adb 把内置 shell 服务拉起来（Shizuku 也是这个原理）。

## 构建

需要 JDK 17、Android SDK（platform 34，build-tools 34）、Gradle 8.7。

```bash
# local.properties 里写 sdk.dir=...
gradle -p . :app:assembleDebug
# → app/build/outputs/apk/debug/app-debug.apk
```

- AGP 8.5.2 · Kotlin 2.2.0 · compileSdk 34 · minSdk 29
- 依赖：`dev.rikka.shizuku:api:13.1.5`、`dev.rikka.shizuku:provider:13.1.5`
- 无联网权限；所有资产（提权链 / 管理器 APK）内置在 `app/src/main/assets/`
- 中文路径下构建需要 `android.overridePathCheck=true`（gradle.properties 已写）

## 源码结构

```
app/src/main/java/com/hesroot/winpad/MainActivity.kt   主界面 / 状态 / 提权流程 / 8 链
app/src/main/java/com/hesroot/winpad/ShellChannel.kt   App 侧文件 IPC（写 req / 等 resp）
app/src/main/java/com/hesroot/winpad/shell/ShellDaemon.java  内置 shell 服务（app_process, uid 2000）
app/src/main/assets/kit/                               提权链资产（chain.sh、各 CVE 二进制、ksu 模板）
app/src/main/assets/manager/                           KernelSU_3.3.2.apk / SukiSU_Nova_3.0.0.apk
app/src/main/assets/kit/hoc/                           HOneClick 99491-125 实验链资产
```

## 来源与致谢

详见 [NOTICE.md](NOTICE.md)。主要来源：

- **HWP240yes**（[mingyu0401](https://github.com/mingyu0401/HWP240yes)）— HES-W00 六链入口、143466/143204 适配、各链资产
- **hnubl / 99491 链**（@hawyn）— rootd 通道、ko_patch、su、reclaim-calib
- **HyperBreak**（@青木信史）— 99233 / 99235 / 99490
- **CVE-2026-97935** — fvhfn-ai（+ CVE-2026-99163）
- **HOneClick**（[superboyyy](https://github.com/superboyyy/HOneClick)）— 99491-125 / exp125（hoc 实验链）
- **CVE-2026-143204 / 143466** 漏洞披露 — v4bel / UAR；RebirthRoot 参考
- [KernelSU](https://github.com/tiann/KernelSU) · SukiSU Nova · [Shizuku](https://github.com/RikkaApps/Shizuku) · [Stellar](https://github.com/roro2239/Stellar)（shell 通道思路）
- HonorTempRoot（LJ6776）— 143204 就绪判定思路

## 许可

本仓库自有代码用 MIT（见 [LICENSE](LICENSE)）；随附的第三方二进制 / 模板（KernelSU、SukiSU Nova、各 CVE 链资产等）版权归各自作者，遵循其原许可（见 [NOTICE.md](NOTICE.md)）。
