# 环境检测实测（2026-12-29，HES-W00 / 11.0.0.130）

测试环境：HONOR WIN Pad HES-W00 · MagicOS 11.0.0.130 · 内核 `6.12.81-...-g890797cbdad4-...-4k`
root：HesRoot v1.2.1 → **CVE-2026-99491** → KernelSU 官方 3.3.2（LKM）· `pm hide me.weishu.kernelsu` 后测。
另一组是**重启后未 root 的基线**。

| 检测器 | 有 root（+ pm hide） | 未 root 基线 |
| --- | --- | --- |
| **春秋 Native Check 4.7.1** | **异常 1 项**：仅「USB 调试已开启」（按要求保留） | —（未跑） |
| **Maple 检测 3.9.5** | 310 项 / 307 完美 / **3 可疑** / 0 危险 | 366 项 / 361 完美 / **4 可疑 + 1 信息** / 0 危险 |

- 春秋 4.7.1（`com.chunqiunativecheck`）未处理前是 2 项异常：`USB 调试已开启` + `风险应用 me.weishu.kernelsu`；
  执行 `su -c "pm hide me.weishu.kernelsu"` 后只剩 **USB 调试已开启**。
- Maple 3.9.5（`com.maple.detect`）在**有 root 时反而更少可疑**（3 vs 基线 4）。
  未 root 基线多出来的 1 项是「分区指纹一致性检测」。

## 过不了 / 可疑的项目 及 原因

### 1. 分区指纹一致性检测（可疑，未 root 基线才出现）

检测依据（原文）：

```
ro.odm.build.fingerprint=HONOR/HES-W00/HNHES-Q_HES-W00:17/HONORHES-W00/11DLDLD130SP6C00E126:user/release-keys
ro.vendor.build.fingerprint=qti/canoe/canoe:16/BQ2A.250913.001-BP2A.250605.031.A3/eng.root:user/release-keys
可疑：构建姿态段不一致 release=17/16、id=HONORHES-W00/BQ2A.250913.001-BP2A.250605.031.A3、incremental=11DLDLD130SP6C00E126/eng.root
```

**原因：原厂本来就是这样（OEM 的 vendor 指纹是高通 `qti/canoe` 平台基线）。**

用 **11.0.0.125 全量包**（`HES-LGRP11-CHN_11.0.0.125\images\03_system_系统分区`）核对：

- `vendor.img`（offset 626808473 附近）：
  `ro.odm_dlkm.build.fingerprint=qti/canoe/canoe:16/BQ2A.250913.001-BP2A.250605.031.A3/eng.root:user/release-keys`
  以及 `com.android.build.vendor.fingerprint qti/canoe/canoe:16/BQ2A.250913.001-BP2A.250605.031.A3/eng.root:user/release-keys`
- `vendor.img`：`ro.product.vendor.brand=qti`、`device=canoe`
- `odm.img`（offset 805074186 附近）：`com.android.build.odm.fingerprint qti/canoe/canoe:16/.../eng.root:user/release-keys`

→ **不是 root 改的**，原厂全量包里 vendor 指纹就是 qti/canoe 的 Android 16 基线；ODM 是 HONOR 的 17 指纹，所以 release 17/16 对不上。
这是 Maple 拿「ODM 与 vendor 指纹一致」当判据导致的**原厂误报**，没有可改的「正确值」。

### 2. 属性区上下文检测（可疑）

检测依据：

```
可疑：属性区上下文 honor_build_hide_prop
已映射属性区上下文 185 个
property_area_context: honor_build_hide_prop
```

**原因：`honor_build_hide_prop` 是 HONOR 自己的 property type（原厂 sepolicy 定义），不是 root 创建的。**

设备上 `getprop -Z`：

```
[ro.build.hide]              [u:object_r:honor_build_hide_prop:s0]
[ro.build.hide.matchers]     [u:object_r:honor_build_hide_prop:s0]
[ro.build.hide.replacements] [u:object_r:honor_build_hide_prop:s0]
[ro.build.hide.settings]     [u:object_r:honor_build_hide_prop:s0]
```

`/vendor/etc/selinux/plat_pub_versioned.cil`、`vendor_sepolicy.cil` 里：

```
(type honor_build_hide_prop)
(typeattribute honor_build_hide_prop_202504)
```

这是 HONOR 系统自带的「隐藏 build 信息」属性区域（`ro.build.hide*`）。Maple 的判据是「属性区上下文名带 hide/隐藏标记」→ 被误判。
名字里的 `hide` 是 HONOR 原有的，**改不掉也不用改**。

### 3. Widevine 设备ID读取（可疑）

```
已读取 deviceUniqueId (32 字节)
Widevine级别: L3
硬件证明: Attestation链、挑战与吊销状态均通过(TEE/StrongBox)
说明: L3是软件内容保护级别，deviceUniqueId由软件路径保护
```

**原因：这是设备固有的 Widevine L3 状态**（L3 = 软件内容保护级别）。Maple 自己的参考文档也写：
**「L3 本身不算异常」**。不是 root 引起。

### 4. Widevine 与 TEE 交叉验证（可疑）

```
Widevine级别: L3
Attestation安全级别: 1, KeyMint: 1
硬件证明: Attestation链、挑战与吊销状态均通过(TEE/StrongBox)
说明: L3是软件内容保护级别；不能据此断言Bootloader一定解锁
```

**原因同上**：L3 + 硬件 attestation 通过，是原厂 DRM 配置（L3）与硬件安全状态，并不是 root 痕迹。
要变成「完美」得把 Widevine 提到 L1（需要 DRM 密钥 / 厂商签名，不可能）。

### 5. ADB 调试检测（信息 / 非可疑）

- Maple 把它列为「信息 · 用户配置」（不是可疑），春秋列为「异常」。
- 用户要求**保留 USB 调试**（要用 adb 起 shell 服务 / 传文件），因此不去隐藏它。

### 6. 风险应用 me.weishu.kernelsu（春秋检测，已解决）

- 春秋「风险应用」读 `pm list packages` + `/sdcard/Android/data/<包名>` 目录名，对照内置风险包名表。
- 解法：`su -c "pm hide me.weishu.kernelsu"` → 从 `pm list packages` 消失，`/sdcard/Android/data/me.weishu.kernelsu` 目录本来就不存在 → 该项消失。
- ⚠ `pm hide` 是**持久的**（重启后仍隐藏）：需要恢复时，root 后 `pm unhide me.weishu.kernelsu`（或重装管理器 APK）。
- 副作用：管理器 App 图标消失（但 su / KernelSU 功能仍可用）。

## 结论

- **由 root 引起的**（风险应用）= 用 `pm hide` 过了。
- **过不了的** 4 项（Maple 可疑）：都是**原厂特征 / 误报**（高通 vendor 指纹、HONOR 的 `honor_build_hide_prop`、设备 Widevine L3），**不是 root 痕迹**；
  未 root 基线同样会命中（甚至多一项），不建议也不必要去伪装。
- 春秋 4.7.1 在 root + pm hide 状态下，**除 USB 调试外全过**。

## 截图

- 春秋 4.7.1（只剩 USB 调试）：`docs/detection-chunqiu-4.7.1.png`
- Maple 3.9.5 有 root（3 可疑）：`docs/detection-maple-rooted.png`
- Maple 3.9.5 未 root 基线（4 可疑 + 1 信息）：`docs/detection-maple-baseline.png`、`docs/detection-maple-baseline-2.png`
