# 更新记录（CHANGELOG）

本文件按版本记录改动；项目主页（README）只介绍功能。版本号以本文件与 Git tag 为准。

## v1.6.0 — 2026-12-31

### 新增提权链

- **CVE-2026-53361**（新链 `53361`）
  - 机制：AF_UNIX GC `gc_in_progress` 失步 + `MSG_PEEK`/`scm_fp_list` 竞态 → 管道/文件 UAF → `pipe_buffers` order-2 UAF → unix socket fragment ↔ `pipe_buffer` 任意物理读写 → tracefs 捕获当前 cred（`prepare_creds+0x2c`）并直接 patch cred（8 个 id + 全部 caps）。
  - 适配 HES-W00 `6.12.81-android16-6-g890797cbdad4`：新增 `--handoff` 管理器 handoff（物理写 `selinux_state.enforcing` 1→0（固定物理地址 `0xca12ebd0`）→ `ko_patch` → 部署 `/data/adb/ksud`、`/data/adb/ksu/lib/android16-6.12_kernelsu.ko` 与 `su`/`ksud` 符号链接 → `finit_module(allow_shell=1)` → 恢复 enforcing=1 并校验）；新增 `--stage=1/2/3` 诊断模式。
  - 稳定性修复：tracefs `enable_event` soft-trigger 用 `rss_stat` 主动触发；Step9 轮转上限 128；Step9 失败不再 `_exit(1)`；释放管道后的失败停车并写 `REBOOT_REQUIRED=1`；关键日志 `fsync` 持久化。
  - 资产：`app/src/main/assets/kit/chains/cve53361/{exp53361,cve53361-run.sh}`；`chain.sh` 新增 `53361` 分支；`MainActivity` 新增 `ID_CHAIN_53361 = 2010`、链说明、确认弹窗、致谢。
- **CVE-2026-53362**（新链 `53362`）
  - 机制：IPv6 fraggap 15B 越界写 → `sock_rmem_free` 5 写（caps + `selinux_state`）→ `ko_patch` → `finit_module` → 恢复 enforcing。
  - 资产：`app/src/main/assets/kit/chains/cve53362/{exp53362,cve53362-run.sh}`；`chain.sh` 新增 `53362` 分支；`MainActivity` 新增 `ID_CHAIN_53362 = 2009`。
  - 干净 boot 实测 7/7 exploit-only，handoff 全链通过，0 panic。

### 界面 / 交互

- 提权链列表加入 `CVE-2026-53361`、`CVE-2026-53362`（位于「更多方案」，按成功率排序；常用前 3 条保持 99491 / 143466 / 53362）。
- 选择 `CVE-2026-53361` 点击「一键提权」时新增确认弹窗（说明 Step9 轮转失败须重启、keepalive 进程注意事项）。
- 「来源 / 关于」卡片补充 53361（kernelctf 通用链移植）与 53362（AwesomeHyper 原链移植）致谢。
- 链输出 `REBOOT_REQUIRED=1` 时按既有流程提示重启（`FLOW_RESULT=REBOOT_REQUIRED`，不自动重启）。

### 文档

- `README.md` 重写为功能说明（不再包含逐版本更新叙述）。
- 新增 `CHANGELOG.md`（本文件）。
- 新增 `docs/cve53361/`：`REPORT.md`（移植报告）、`exp53361_hes.cc`（exploit 源码）、`cve53361-run.sh`、`build.sh`；新增 `docs/screenshot-53361-success.png`。
- `docs/chains-research.md` 修正「53361 不适用 g890797」的旧描述。

### 构建 / 版本

- `versionCode` 20 → 21，`versionName` 1.2.1 → 1.6.0。
- `build.ps1` 输出改为 `dist\HesRoot-v1.6.0.apk`，并保存为 UTF-8 with BOM 以兼容 Windows PowerShell 5.1。
- `exp53361` 最终二进制：2,111,536 B，SHA-256 `8b8424edaba5ce9ade9ef420596d1a89b3faf4ddef970e2ffbc9821b488ace67`；`exp53361_hes.cc` SHA-256 `8d93352c…`（详见 `docs/cve53361/REPORT.md` 第 7 节）。
- APK：`HesRoot-v1.6.0.apk`，49,918,331 B，SHA-256 `48bcd29d5e8e190618e5e31b923c4d98d337b5ca94d1e90de35ef0bc7751f83f`。

### UI / 使用体验优化（同版本 v1.6.0 重新发布，versionCode 21 不变）

- **默认提权链改为 CVE-2026-53362**；列表排序调整为 53362（默认）/ 99491 / 143466 为常用前 3 条，其余收在「更多方案」。
- **日志区**：修复横屏滚动（改由 ScrollView 负责滚动、TextView 负责文本与长按选择）；**日志不再自动清空**——每次提权记录自动保存到 `files/history/`，最多保留最近 5 次（重启后仍在），新增「历史」按钮查看/载入；新增「复制」「保存」按钮（保存到 `files/logs/` 并弹窗给出 `adb pull` 命令）；自动跟随底部（向上翻看历史时暂停跟随，滚回底部恢复）。
- **提权中 / 清理中**：主按钮与状态大卡实时显示已用时长；自动锁定通道 / 管理器 / 提权链切换与「打开管理器 / 清理痕迹」按钮，防止误操作。
- **状态大卡**：授权通道 / SELinux / 开机时长三格始终显示（本地读取即可，无需先连通道）；SELinux 未知时显示「—」。
- **提权链卡片**：链说明与「⚠ 缺点」放入独立圆角提示面板；标题提示默认链；53362 的说明/缺点文案校正。
- **「来源 / 关于」**：改为可折叠（默认收起），缩短首屏。
- APK 已按上述改动重新构建并替换 GitHub Release 资产（版本号保持 `1.6.0` / `versionCode 21`）。

### 验证与已知问题

- UI 优化与历史记录已真机复测：默认 53362 提权成功（`su 验证通过 uid=0`、管理器识别）、日志自动跟随底部、最近 5 次提权历史保存/载入（实测 2 条）、KernelSU 管理器小窗显示「工作中 [越狱模式]」。
- 53361：干净 boot 下 CLI 全链与 App UI 全链均成功（`KSU_LIVE`、`su -c id` → `uid=0` / `u:r:ksu:s0`、管理器识别成功）；轮转未命中时安全失败（`REBOOT_REQUIRED`）不 panic。
- 53361 限制：Step9 轮转是概率性的（实测 undercount 后 4/5 命中）；偶发在 Steps 3–13 阶段掉线重启（p13 实测 1/6 undercount 尝试，自动重启恢复）；成功后保留 2 个 root keepalive 进程（重启清理）。
- SukiSU Nova 3.0.0 后端：已接入同一通用 handoff 路径并完成资产静态核对，但本轮未在真机走到 handoff；真机全链仅验证 KernelSU 3.3.2。
- 53362 / 53361 仅适配内核 `6.12.81-android16-6-g890797cbdad4-abogki586174351-4k`。

## 历史版本（按提交顺序）

- **v1.2.1**（提交 `b572b25`）：每条链标注缺点（⚠ 缺点）；Shizuku 未安装时的下载对话框（GitHub 链接）；版本名改为 1.2.1。
- **v1.8.1**（提交 `e31feff`）：双按钮通道卡片（ADB / Shizuku）；链按成功率排序；「更多方案」折叠开关；状态仅显示授权后的 SELinux / 开机时长；免责声明。
- **v1.7.1**（提交 `1772ba7`）：UI v2（hero 卡片、链磁贴网格、500ms 快速状态）；清理痕迹；MIT 许可证（SPDX 头）；文档。
- **v1.5.0**（提交 `f29d29a`）：HONOR WIN Pad（HES-W00）临时 root 应用；8 条链；内置 shell 服务；深色 UI。
- **文档**（提交 `5ffcc95`）：环境检测结果记录（Chunqiu 4.7.1 / Maple 3.9.5）。