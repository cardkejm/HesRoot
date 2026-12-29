# HesRoot

**HONOR WIN Pad（HES-W00）临时 Root 工具（Android App）** · 个人研究用 · [![License: MIT](https://img.shields.io/badge/License-MIT-2fd7ae.svg)](LICENSE)

- 8 条内核提权链（全部内存利用，**不写分区、不解 BL、重启即恢复**）
- 内置 shell 服务（`app_process`，uid 2000）—— **不用装 Stellar / Shizuku**；装了 Shizuku 也可走 Shizuku 通道
- 支持 KernelSU 官方 3.3.2 / SukiSU Nova 3.0.0 管理器，自动「管理器识别修复」（Crowning manager）
- 深色卡片 UI + 横屏双栏 + 应用图标
- 实时状态：**状态大卡（未提权/已提权）+ 授权通道 / SELinux / 开机时长**，500ms 轮询、约 1s 后台合并探测
- 143204 的「开机 ≥120 秒」门限带 **倒计时 / 已满足 ✓**
- **🧹 清理提权痕迹**：清 `/data/local/tmp` 临时文件、`/data/adb` KernelSU 用户态残留（有 root 时）、App stage 缓存
- 开源（MIT）：源码链接 + 方案来源在 App 的「来源 / 关于」卡里

> ⚠️ 仅供自有或已获授权的设备做安全研究。临时 root **仅本次开机有效**，重启失效。
> 部分链未命中可能导致设备卡死或重启（重启后恢复）；**请勿在重要数据未备份时使用**。
> 仅适配 HES-W00 + 内核 `6.12.81-android16-6-g890797cbdad4-abogki586174351-4k`（exact match / 白名单）。

![main](docs/screenshot-main.png)

## v1.2.1 更新

- **连接通道改成两个按钮**：`ADB 启动`（点一下复制 adb 命令 + 弹窗显示）/ `Shizuku 授权`（请求 Shizuku 权限）；去掉「复制 / 刷新状态」按钮（自动刷新）
- **提权链按实测成功率排序**：99491（最稳，默认）→ 143466（快）→ 99233 → 99235 → 99490 → 97935 → hoc → 143204
- **「更多方案」折叠**：默认只展示前 3 条（99491 / 143466 / 99233），点「更多方案（5 条）▾」展开其余
- 每条链磁贴带**简短描述**（如 `rootd 通道 · 最稳` / `tracefs fake-ring` / `两阶段 · 需开机≥120s`）
- **只有拿到授权（可用 shell 通道）才显示 SELinux 和 开机时长**；无授权时只显示「授权通道」一格
- 新增「免责声明 / 使用限制」段落
- 每条链选中后多一行 **⚠ 缺点**（例如 99491：可能短暂掉蓝牙；143204：实测 0/1 会重启）
- **Shizuku 未安装** → 弹窗给官方 GitHub 下载地址：https://github.com/RikkaApps/Shizuku/releases
- **版本号统一改成 1.2.1**（versionCode 20）

## v1.7.1 更新

- **UI 重做**：状态大卡（`● 未提权` / `● 已提权 → KernelSU 官方 3.3.2`）+ 3 个数据格（授权通道 / SELinux / 开机时长）
- **提权链 2 列磁贴**（8 条链一屏看完）+ 选中链说明；143204 磁贴实时显示「还需 N 秒 / 已满足 ✓」
- **状态刷新提速**：主轮询 2s → **500ms**；SELinux/模块/su 探测 6s → **~1s**（合并为一次 shell 调用）
- **日志可滚动**（横屏用 ScrollView 包住）并自动滚到底部；忙碌时按钮变「⏳ 提权中…」
- **🧹 清理痕迹** 按钮（确认弹窗后执行；参照 HWP240yes 的「清理提权文件」并补 `/data/adb` 残留）
- 许可证：**MIT**（LICENSE 纯 MIT 文本；源文件加 SPDX 头；App 关于卡也显示许可 / NOTICE）

## 支持的环境

| 项 | 值 |
| --- | --- |
| 机型 | HONOR WIN Pad **HES-W00**（HNHES-Q） |
| 系统 | MagicOS 11.0.0.130 (Android 17, SDK 37)；11.0.0.125 同内核也可 |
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

- 每轮测试**先重启再测**；测完重启 → Enforcing、kernelsu 0、`su` 不存在 → **重启恢复正常**。
- 143204 / 97935 是「一次机会」链（未命中须重启，且请勿强杀相关进程）；选它们会弹确认框。
- 详细调研记录见 [docs/chains-research.md](docs/chains-research.md)。

## 环境检测实测（春秋 4.7.1 / Maple 3.9.5）

**有 root（99491）+ `pm hide me.weishu.kernelsu`**：

- 春秋 Native Check 4.7.1：**异常只剩 1 项 =「USB 调试已开启」**（按要求保留）→ 其余全过
- Maple 检测 3.9.5：310 项 / 307 完美 / **3 可疑** / 0 危险

**未 root 基线**（重启后）：Maple 366 项 / 361 完美 / **4 可疑 + 1 信息** / 0 危险 —— 比 root 时还多一项。

过不了 / 可疑的 4 项**都是原厂特征与误报，不是 root 痕迹**：

| 项 | 原因 |
| --- | --- |
| 分区指纹一致性检测 | 原厂 vendor 指纹就是高通 `qti/canoe:16`，125 全量包的 `vendor.img` 里原样就有；ODM 是 HONOR 的 17 → release 17/16 对不上是 OEM 设计 |
| 属性区上下文检测（`honor_build_hide_prop`） | HONOR 自己的 property type（`ro.build.hide*` 属性，`/vendor/etc/selinux/plat_pub_versioned.cil` 里定义）→ 名字带 hide 被误判 |
| Widevine 设备ID读取 / Widevine 与 TEE 交叉验证 | 设备 Widevine 为 **L3**（软件内容保护级别）固有；Maple 文档也说「L3 本身不算异常」 |

→ 详见 [docs/detection-results.md](docs/detection-results.md)（含 125 全量包证据、`getprop -Z` 输出与截图）。
「风险应用 me.weishu.kernelsu」= 用 `pm hide me.weishu.kernelsu` 过（持久；要恢复：root 后 `pm unhide me.weishu.kernelsu`）。

## 用法

1. 安装 APK（[Releases](https://github.com/cardkejm/HesRoot/releases) 下载，或自己 build）。
2. 打开 App → 「① 连接通道」，点两个按钮之一定连接方式：
   - **ADB 启动**：点一下 → 复制 adb 命令并弹窗显示；在电脑上执行一次（每次开机一次）：
     ```bash
     adb shell sh /sdcard/Android/data/com.hesroot.winpad/files/start.sh
     ```
   - **Shizuku 授权**：装好并启动 Shizuku 服务后点它 → 请求授权。
3. 选管理器 → 选提权链（默认 **99491 · 最稳**；其他在「更多方案」里）→ 点 **一键提权** → 看日志。
4. 成功后管理器显示「工作中」；状态大卡变为 `已提权`。

> 为什么还要 adb 一次：没有 root 的 App 拿不到 uid 2000 的 shell，必须由 adb 把内置 shell 服务拉起来（Shizuku 也是这个原理）。

### 🧹 清理提权痕迹

点「🧹 清理痕迹」→ 确认后：

- 删 `/data/local/tmp` 下的提权临时文件（`winpad-ksu`、`winpad-hb`、`winpad-97935`、`hnubl-99491`、`hesroot*`、`cve*` 日志、`x143466*`、`ksu*` 等）
- 有 root 时删 `/data/adb` 下的 KernelSU 用户态残留（`ksud`、`ksu/`、`modules/`、`service.d/` 等）
- 删 App 的 `stage` 缓存

不会删除：已安装的管理器 App；已加载的内核模块（**不要 `ksud unload`**，重启后自动消失）。
清理后 root 的 su 会失效（`/data/adb/ksud` 被删）；要继续用 root 请重启后再提权。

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
app/src/main/java/com/hesroot/winpad/MainActivity.kt   主界面 / 状态 / 提权流程 / 8 链 / 清理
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

本仓库自有代码用 **MIT**（见 [LICENSE](LICENSE)，源文件带 `SPDX-License-Identifier: MIT`）。
随附的第三方二进制 / 模板（KernelSU、SukiSU Nova、各 CVE 链资产等）版权归各自作者，遵循其原许可（见 [NOTICE.md](NOTICE.md)）。

## 免责声明 / 使用限制

- 本项目仅供 **设备所有者对自有设备**、或**已获明确授权**的设备做安全研究与学习使用；请遵守所在地法律法规。
- 不得用于非法侵入他人设备、规避 DRM / 付费内容或任何违法用途。
- 使用本工具可能导致设备重启、数据丢失或保修失效，风险自负；发布者不对任何损害负责。
- 本项目按「现状」提供，不附带任何明示或暗示担保（见 MIT LICENSE）。
- 若你是厂商 / 权利人并认为内容不当，请联系删除。
