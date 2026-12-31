# HES-W00 新提权方案调研（2026-12-29，第二轮）

> 设备：HONOR WIN Pad **HES-W00**，MagicOS 11.0.0.130(SP6C00E126R102P2)，Android 17
> 内核：`6.12.81-android16-6-g890797cbdad4-abogki586174351-4k`，4K page，slot _b，BL locked
> 前提：**不损害系统、重启恢复正常**；本轮**不接设备**（只做资料整理 + 代码适配）
> 结论先行：**新候选里最值得先试的是 99233（HWP240yes 默认链）与 99235**；99491 仍是当前证据最扎实的（本机实测）首选；
> 143204 / 97935 是「一次机会」链，风险最高，放最后；HOneClick 的 99491-125 适配 **不要直接信**（见 §3）。

---

## 1. 已实测（截至 2026-12-29 16:10）

| 链 | 证据 | 结果 |
| --- | --- | --- |
| **CVE-2026-99491**（hnubl rootd 通道） | 手动 2/2 成功（12-26、12-27）；12-29 16:09 用 HesRoot v1.2.3 跑通：rootd 就绪 → ko_patch → late-load → `su` uid=0 `u:r:ksu:s0`，**全程 7 秒** | ✅ 主推 |
| **CVE-2026-143466**（mingyu0401 自研 pinet6 UAF） | 手动 x143466 full 1/1 成功（首轮命中） | ✅ 可用（未命中可重试） |
| 其它 | 未跑过 | 候选 |

> 注：12-29 那次 99491 成功之后 App 因 `__exit__` 哨兵 bug 误报「未检测到 kernelsu 模块」；
> 已修（`sh()` 剥掉哨兵），修后重跑走 `FLOW_RESULT=ALREADY` 并自动装上了 KernelSU 管理器。
> 现在设备是「root 中 + KernelSU 3.3.2 管理器已装」。

---

## 2. 候选链总表（全部来自 HWP240yes 1.16.4 的六链接口 + 97935）

`/data/local/tmp/winpad-ksu/chain.sh <chain> <backend> <mgr_pkg>`，
已全部在 HesRoot v1.3.0 里内置（见 §5）。

| 链 | 机制（一行） | 失败语义 | 成功后可重试？ | 副作用 / 风险 | 证据 |
| --- | --- | --- | --- | --- | --- |
| **99491** | rootd socket + 用户态 ko_patch + ksud late-load | 链内部自动重试 90×2s；失败 SELinux 已恢复 | 可 | 短暂 permissive；**可能短暂掉蓝牙**（HWP240yes README） | **本机 2/2 + App 1/1** |
| **143466** | tracefs 泄漏 slide + IPV6_ADDRFORM pinet6 UAF → 写 selinux_state / cap_effective → finit_module | 未命中**安全退出**，自动重试（最多 3 轮）；命中过一半失败→须重启 | 可（未命中时） | 成功后 x143466 挂起持 fd，**不能杀** | 本机手动 1/1 |
| **99233** | HyperBreak：tracefs fake-ring 写 cred → 内核态 UMH 子进程 finit_module | 未命中/中断要重启（`REBOOT_REQUIRED` 标记） | 未命中后需重启 | HWP240yes 的**默认链**（125） | 官方 README 默认，无本机记录 |
| **99235** | HyperBreak：tracefs hist 写 + tracepoint 静态调用 → cred 交换 → finit_module | 引擎从不清 payload；中断即需重启（残留 H2 会拒绝重跑 exit 9） | 未命中后需重启 | 需 99233 的 98499 UHID anchor 取 slide | 无本机记录 |
| **99490** | HyperBreak：Wacom fake-parse 写 selinux_state + cred（P3 两阶段） | **lost race 可能 panic**；每次开机只允许一轮，失败须重启 | 需重启 | 冻结的 wacom 状态；需 wprobe 取 slide | 无本机记录；ExtractKit 已把它**禁用** |
| **143204** | 两阶段：P1 fake skb → \_\_sock_wfree 置 Permissive+slide；P2 sock_rmem_free 满 cap_effective → finit_module | 未命中**保留隔离进程**（QUARANTINE pause），**本次开机不能再试**，须重启 | 不能（必须重启） | 时序敏感：**开机 <120s、CPU>30% 更易未命中**；未命中禁杀进程 | 本机未跑（作者自述命中率 20-30%） |
| **97935** | tracefs hist 命名触发器 UAF（97935）+ synth 16B 写 → 写 cred 与 AVC → init_module | 触发 S1 后**本次开机不可重复**，失败须重启；请勿强杀 cve97935 | 不能 | **全程 SELinux Enforcing=1**（最隐蔽），不翻转 permissive | 无本机记录；fvhfn-ai 上游 |

### 安全性排序（「不损害系统、重启恢复正常」）

1. **99491** — 已有本机多次成功，副作用最小（可能掉蓝牙，重启恢复）。
2. **143466** — 本机成功过；未命中安全退出可重试。成功后别杀进程。
3. **99233 / 99235** — HWP240yes 默认 / 同系列；失败要重启但没有「panic 概率高」的公开记录。
4. **99490** — 自述「lost race 可能 panic」，ExtractKit 已禁用 → 不推荐先试。
5. **143204 / 97935** — 一次机会链（失败就本次开机没得再试）。放最后。

> 所有链都是**内核内存利用**：不改分区、不写磁盘、不解 BL；重启后内核现场清零恢复。
> 真正要防的是「失败后内核挂了 / 残留隔离进程不能杀」——按提示重启即可，不要强杀进程。

---

## 3. 新发现的工具 / 线索（本轮联网查的）

### 3.1 HOneClick（superboyyy）v2.1 Alpha 4 r3（2026-12-29 发布，106MB）

- 18 条内建内核记录，第 14 条就是 `6.12.81-android16-6-g890797cbdad4-abogki586174351-4k` → **99491**。
- 它有一套自己生成的 **99491 125 系 exp（exp125 / exp_HES-125）**：
  源码 `native/cve99491/exp125.c`，按 `docs/99491-125/MATRIX.md` 给每个机型配置
  `timer_link=0xffffffc0802867dc`、`cred_link=0xffffffc08012b360`、
  `AVC lows=0xddd54,0xde31c`、`input_dev=1592 (num=1504, vals=1512)`。
- **⚠️ 但 issue #14（open，2026-12-23）**：同内核串的 YLE-W00（MagicPad 3 Pro 12.3）用 `AAP-125` 资产
  连续 6 次、3 个 clean boot 全在 **slide 阶段失败（raw=4096, 12次 no slide）**，无 panic。
  报者结论：**「荣耀按机型编译内核，uname-r 相同 ≠ 内核二进制布局相同」**。
  HOneClick 文档也写「没有真机验证 125 适配」。
- → 对 HES-W00：**不能把 HOneClick 的 exp125 当已验证方案**，只能作为待验证候选（它甚至有 HES-125 这个 label，
  但仓库 `assets/exp/` 里没有 exp_HES-125，只有 AAP-125 等代表 exp）。
- 值得学：流程 01 Shizuku → 02 管理器 → 03 开始提权 → 04 成功提示；**保持屏幕常亮**；「5 分钟没进展→重启重试」；
  只按 `uname -r` 严格匹配；多管理器选择（SukiSU / KernelSU / FinaSU）。

### 3.2 HonorTempRoot v2.79（LJ6776，2026-12-29）

- 内嵌 **HOneClick 125 载荷**：14 个内核，含 `AAP-125`（g890797cbdad4）→ `exp125 --stage pwn --no-avc --spray 512` + `ksu_grant`，
  **LKM 绑定 SukiSU Nova**；状态写「实验适配」；「AAP-125 已由 HOneClick 上游在 AAP-AN00 验证成功」（非 HES）。
- 支持 99491 主链 + 98260 / 53361 备选；运行通道 Shizuku / 无线调试 / USB 调试。
- 值得学的 UI/工程点：
  - **root 判定以 `su -c id` 为准**（不是「模块加载了就算成功」）→ 我们 App 也该在成功后加一次 su 校验/显示。
  - 顶部「成功卡片」，同一 boot 内重开 App 仍显示；重启后消失（用 bootId 记录）。
  - 按「系统指纹 + 内核 + 机型」记录成功/失败历史。
  - **开机 >15 分钟才允许重试 143204 类链**、失败后弹「立即重启 / 保存日志」。
  - 无线调试三种配对方式（自动发现 / 手动配对 / 手输 IP+端口+配对码）。
  - 主题/语言/日志保存位置/电源菜单（软重启保留 root、重启到 fastboot/recovery 等）。

### 3.3 ExtractKit 9.770（2026-12-25）

- 六条**启用**链：`53361`、`99235`、`99491`、`143204`、`98260`、`97935`；**`99490` 已禁用**。
- 是「用本机 boot 镜像→恢复 kallsyms/BTF→算偏移→生成 profile」的**校准工具**（ExtractKit-99491 分支 9.457）。
- 可当「没有对应 profile 的内核」时的兜底思路：从 `boot.img` 自校准（我们手上有 11.0.0.125 全量镜像 78 个）。

### 3.4 其它（仅记录，未深挖）

- **CVE-2026-53361**：ExtractKit / HonorTempRoot 原版只适配 g142（6.12.58），原本不适用 g890797；**本仓库 v1.6.0 已基于 kernelctf 通用链完成 HES-W00（g890797cbdad4）移植，并在干净 boot 上实测通过**（链资产 `app/src/main/assets/kit/chains/cve53361/`；移植报告与 exploit 源码见 `docs/cve53361/`）。
- **CVE-2026-98260**：ExtractKit 有，但 HWP240yes 没有把它列进 HES-W00 六链；无 HES 适配记录。
- **CVE-2026-98937**：perf_event_open callchain 的 KASLR slide 泄漏（ExtractKit 拿来用）。
- **CVE-2026-64560**：6.18.21（Magic9 Pro Max）才见。

### 3.5 HWP240yes 1.16.4 自己的说明（最可信的 HES-W00 资料）

- 11.0.0.125 支持 6 条链，**默认 99233**；「用 99491 时蓝牙可能短暂掉线，重启后恢复」。
- 许可/致谢：@hawyn（99491）、@青木信史 HyperBreak（99233/99235/99490）、
  @v4bel/UAR（143204/143466）、xplicit-dev/RebirthRoot（143204 参考）、feiguang-ai fgroot（符号提取）。
- 作者：「不改分区、不解 BL」。

### 3.6 HOneClick 99491-125 的静态验证（本轮新做，已接成第 8 条实验链）

拉了 HOneClick 源码（`research\_honeclick_src\HOneClick-main\`）看它的 99491 125 写法：**与 hnubl 99491 的 rootd 路线完全不同**——
tracefs 取 KASLR slide → **Wacom touch_input UAF**（回收 `input_dev`）→ UHID 伪造 `input_dev` 写 cred / sig_enforce / selinux
→ `finit_module` 它自己的 `ksu-template-125.ko` → `ksu_grant`（KSU_IOCTL_GRANT_ROOT）→ `root_stage.sh`（ksud install / su_compat）。

用我们手上的 HES 全量 kallsyms（`hwp_chains\ksu\syms-g890797cbdad4.txt`）对它的 HES-125 profile 做了核对：

| HOneClick 参数 (HES-125) | 在 HES syms 里落在 | 说明 |
| --- | --- | --- |
| `timer_link=0xffffffc0802867dc` | `alloc_posix_timer` +0x28 | ✓ 对得上 |
| `cred_link=0xffffffc08012b360` | `prepare_creds` +0x2c | ✓ 对得上 |
| AVC lows `0xddd54 / 0xde31c` | `avc_compute_av` +0x90 / +0x658 | ✓ 对得上 |
| input_dev 1592 (num=1504, vals=1512) | `struct input_dev` | 与 AAP-125 同组参数 |

- 另外 HES 11.0.0.125 的 boot.img 内核里**确实有** `wacom_remove_shared_data`、`touch_input`（wacom 相关字符串 130 处）→ Wacom 写原语的前提在。
- HOneClick 用 `exp/AAP-125`（所有 g890797 同组）+ `lkm/AAP-125.ko` + `syms/AAP-125.txt`，我们把这三个 + ko_patch/ksud/ksu_grant/root_stage.sh
  一起接进 HesRoot（`assets/kit/hoc/`），新增链 `hoc`：`exp125 --stage pwn --no-avc --spray 512` → 检查 `LOADKSU DONE module_live=1`
  → `ksu_grant` → `grant_root_rc=0` + `ROOT_STAGE_OK` → `/system/bin/su -c id` 验证。
- ⚠ 仍未本机验证；同内核串的 YLE-W00 在 issue #14 里 slide 全失败（raw=4096）。但它的 HES-125 参数**是按 HES 的固件校的且与 HES syms 对得上**，
  所以值得作为「其他链都失败时」的实验选项。**仅支持 KernelSU 官方管理器**（SukiSU 的 125 LKM 没打包）。

其它线索（Shark-Moto issue #19/#82）：Shark 的 6.12.81 引擎只有 g52d15（11.0.0.117）的 HES 参数，g890797 的 BRT-AN00 报「UNSUPPORTED」→ 不适用。

---

## 4. 对「成功率更高、不损害系统」的判断

- **成功率最高、证据最足** = **99491**（本机 3 次全成）。它本质是 rootd 通道 + 用户态 ko_patch，不依赖一次性 race 的
  概率（链内部会重试），所以最稳。
- **新链里最值得首批试的** = **99233**（HWP240yes 默认）+ **99235**；失败要重启，但有 HWP240yes 作为默认链的背影。
- **143466** 快、未命中可安全重试，适合作为「快速试一下」的备选。
- **99490 / 143204 / 97935** 一次机会链，事故/重启后不能用，放最后。
- 「不损害系统」的可操作做法：**每次只跑一条链；失败按提示重启（重启=恢复原样）；绝不强杀提权进程；不要在同一开机内
  反复对一次性链重试；不要 `ksud unload`；不写分区/不刷机**。

---

## 5. 本轮已做的适配（HesRoot v1.4.1，**未上机**）

- **v1.4.1**（versionCode 12，48.69MB，sha256 `93e38d30…76847`）：在 v1.3.1 的 7 链基础上加了第 8 条 **`hoc` 实验链**
  （HOneClick 99491-125：Wacom touch UAF + UHID；资产在 `assets/kit/hoc/`；仅 KernelSU；不弹「一次机会」确认框，走独立流程 `runHoc99491`）。

- 资产：加入 HWP240yes 的 5 条新链全部资产（已解 XZ）：
  `cve99233`、`cve99235`、`cve99490`、`cve143204`（p1/p2 + HES run，k7 未放）、`cve97935`。
- `deploy()` 改成：`cp -rf kit/chains/. → /data/local/tmp/winpad-hb/`、`cp -rf kit/chain/. → /data/local/tmp/hnubl-99491/`、
  `chmod -R 755`；ksu 目录仍按所选管理器单独铺（ksu-template.ko / ksud / syms.txt / ko_patch）。
- UI：提权链从 2 个选项 → **7 个**（带一句机制/风险说明），**默认 99491**；
  143204 / 97935 选中后点「一键提权」会先弹确认框（说明「本次开机仅一次、失败须重启、勿强杀」）。
- `runRoot` 识别 `REBOOT_REQUIRED`：日志明确提示「本次开机不能再试，请重启设备（重启后恢复正常）」；
  模块检测兼容 `kernelsu_lkm`。
- 版本 1.3.1 / versionCode 10；sha256 `9ac82267…9ed2c`（`E:\解锁\dist\HesRoot-v1.3.1.apk`，43.85MB）。
- 再加两处（学 HonorTempRoot）：成功判定加 `su -c id` 实际验证（不只信模块加载）；143204 确认框带「当前开机 N 秒（建议 ≥120 秒）」提示。

### 等接入设备后的验证顺序（建议）

1. 99491（已验；再确认新版部署不出错）→ 2. 99233 → 3. 99235 → 4. 143466 → 5. 97935 → 6. 99490 → 7. 143204。
   每轮：重启 → 等 2 分钟 → 跑 → 记 `FLOW_RESULT`、`uptime`、`getenforce`、`su -c id`、`/proc/modules`。
   一次性链若失败：重启后再换下一条，不要连试。
2. 可另试 HOneClick 2.1 Alpha 4 r3 / HonorTempRoot v2.79 的 `exp125` 路线（只读/只记录，先不动系统）。

---

## 6. 参考

- HWP240yes 1.16.4（本机 APK）`assets/kit/chain.sh` 头注释、`d90.java` 的链描述
- `E:\解锁\research\winpad_root\hwp_decompiled\`（反编译）、`hwp_chains\`（已解压的六链资产）
- https://github.com/superboyyy/HOneClick （README、docs/99491-125/*、issue #14）
- https://github.com/LJ6776/HonorTempRoot （README、v2.79 release）
- `E:\解锁\research\HonorTempRoot-README.md`、`awesome-temporary-root-honor.md`





---

## 7. 实测记录（2026-12-29 18:17–18:38，HesRoot v1.4.1，HES-W00 11.0.0.130）

条件：每次测完重启 → 开机 → `adb` 跑 start.sh 起内置 shell 服务 → 选链 → 一键提权。全部用 KernelSU 官方 3.3.2 管理器。

| 时间 | 链 | 结果 | 证据 |
| --- | --- | --- | --- |
| 18:17:33 | **99491** | ✅ 成功 | 7 秒，FLOW_RESULT=OK，su uid=0 u:r:ksu:s0；Crowning manager uid=10220；管理器装好 |
| 18:21:22 | **99233** | ✅ 成功 | m9 elapsed_ms=5082；POST SETUP_OK=1 lateload=manager enforce=1；Crowning uid=10220 |
| 18:23:5x | **99235** | ✅ 成功 | HB99235_DONE=1 rc=0 enforce=1；post SETUP_OK=1；Crowning uid=10220 |
| 18:25:20 | **143466** | ✅ 成功 | ~17 秒；x143466 DONE mode=full；su uid=0；Crowning 18:25:37 |
| 18:27:2x | **97935** | ✅ 成功 | CVE97935_RESULT result=ROOT uid=0 slide=0x1747400000；FINAL enforce=1 tracing_on=0 hist_left=0 synth_left=0；Crowning |
| 18:28:5x | **99490** | ✅ 成功 | P3LOAD finit_module rc=0（errno=11）；HB99490_DONE=1 rc=0 enforce=1；Crowning 18:29:05 |
| 18:33:0x | **143204** | ❌ 失败（设备重启） | 跑了 ~1 分钟设备自己重启（uptime 归零）；未看到 P2 成功；重启后无 root，状态正常。符合「未命中会保留隔离进程/须重启」的预期，未再重试 |
| 18:36:5x | **hoc**（HOneClick 99491-125） | ✅ 成功 | `LOADKSU DONE module_live=1 enforce=1`；root_id uid=0 u:r:ksu:s0；模块 kernelsu 221184；管理器显示「工作中 [越狱模式]」但红条「需要更新内核」（LKM 32680-5 vs 管理器 32767-7） |
| 18:38:36 | 重启 | ✅ 恢复 | reboot 后：Enforcing、kernelsu 0、`su` 不存在、管理器仍在 → 重启恢复正常 |

### 结论（实测）

- **首选 99491**（多次实测成功）。
- **99233 / 99235 / 99490 / 97935 / 143466 / hoc 都一次成功**（各 1 次，不能保证每次都中）。
- **143204 在这台机器上未命中并导致重启** → 最不推荐。
- 所有链都不写分区；重启后全部恢复。最坏情况就是像 143204 那样重启一次。
- hoc 的 LKM 版本（32680-5）与官方 KernelSU 3.3.2 管理器（32767-7）不匹配，管理器虽有「需要更新内核」红条但显示「工作中」。**hoc 只作实验备选，日常用 99491**。
- 另外发现的小问题：横屏下日志 TextView 不能滚动（ScrollingMovementMethod 在横向布局里被父布局吃掉了?）—— 文字超屏时后面的日志看不到；待修。
