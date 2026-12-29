# NOTICE / 来源与致谢

HesRoot 自身的代码（`MainActivity.kt`、`ShellChannel.kt`、`ShellDaemon.java`、UI 等）以 MIT 许可发布（见 LICENSE）。

`app/src/main/assets/` 中随附的第三方组件/二进制/模板来自下列开源项目或作者，**版权归其各自作者**，按其原有许可分发；本仓库仅为 HES-W00 适配做了打包与整合。

| 组件 / 链 | 来源 | 备注 |
| --- | --- | --- |
| HWP240yes 1.16.4（`chain.sh` / `flow.sh` / `kit/` 各链资产） | [mingyu0401/HWP240yes](https://github.com/mingyu0401/HWP240yes) | HES-W00 的 6 链入口、143466 / 143204 适配、99233 / 99235 / 99490 / 97935 资产 |
| 99491（rootd 通道：`exp` / `su` / `ko_patch` / `reclaim-calib` / `run99491.sh`） | @hawyn (hnubl) | HWP240yes README 致谢：99491 链与 kit 组件来源 |
| HyperBreak（99233 / 99235 / 99490 引擎与 payload） | @青木信史 (HyperBreak) | HWP240yes 仅做机型/版本适配 |
| CVE-2026-143466 | [mingyu0401/CVE-2026-143466-6.12.81](https://github.com/mingyu0401/CVE-2026-143466-6.12.81) | HES-W00 适配 |
| CVE-2026-143204 | [mingyu0401/CVE-2026-143204-WinPad](https://github.com/mingyu0401/CVE-2026-143204-WinPad) | HES-W00 适配 |
| CVE-2026-97935 + CVE-2026-99163 | fvhfn-ai（[CVE-2026-97935](https://github.com/fvhfn-ai/CVE-2026-97935)） | tracefs hist UAF，全程 Enforcing |
| HOneClick 99491-125（`assets/kit/hoc/*`：exp125 / ko_patch / ksud / ksu_grant / root_stage.sh / AAP-125 的 syms+LKM） | [superboyyy/HOneClick](https://github.com/superboyyy/HOneClick) | 2.1 版 `docs/99491-125`；HES-125 参数组 |
| CVE-2026-143204 / 143466 漏洞披露 | v4bel / UAR（[V4bel/UAR](https://github.com/V4bel/UAR)） | 披露来源 |
| RebirthRoot | xplicit-dev | 143204 利用参考 |
| KernelSU（管理器 APK 3.3.2 + LKM 模板 + ksud） | [tiann/KernelSU](https://github.com/tiann/KernelSU) | GPL-3.0 |
| SukiSU Nova（管理器 APK 3.0.0 + LKM 模板 + ksud） | SukiSU 项目 | 管理器与驱动 |
| Shizuku API 13.1.5 | [RikkaApps/Shizuku](https://github.com/RikkaApps/Shizuku) | shell 通道（可选） |
| Stellar | [roro2239/Stellar](https://github.com/roro2239/Stellar) | shell 通道 / 权限思路参考（已不依赖其 API） |
| 143204 就绪判定思路（开机 ≥120s / CPU 空闲） | [LJ6776/HonorTempRoot](https://github.com/LJ6776/HonorTempRoot) | 设计参考 |
| 符号提取 | feiguang-ai（fgroot） | 每内核符号表生成 |

## 说明

- 仓库不含任何联网权限的代码；APK 资产全部内置。
- 第三方组件的许可证以其上游仓库为准；若有不符请联系调整。
- 仅用于自有 / 已获授权设备的安全研究，请勿用于非法用途。
