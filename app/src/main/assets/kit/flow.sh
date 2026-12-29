#!/system/bin/sh
# ============================================================
# WinPad Root 内置提权流程：CVE-2026-99491 -> rootd -> KernelSU
# 由 App 通过 Shizuku 以 shell 身份执行。
#
# 安全约束：
#   * 只接受内置内核白名单，其他内核直接退出
#   * 不重启设备、不卸载内核模块、不修改系统分区
#   * Root 仅本次开机有效，重启后需重新执行
# ============================================================
set -u

BACKEND=${1:-ksu}
MGR_PKG=${2:-}
case "$BACKEND" in
  ksu)    MGR="KernelSU" ;;
  next)   MGR="KernelSU-Next" ;;
  sukisu) MGR="SukiSU Nova" ;;
  *)      MGR=$BACKEND ;;
esac

ROOT=/data/local/tmp/hnubl-99491
KSU=/data/local/tmp/winpad-ksu
SU=$ROOT/su
SOCK=/data/local/tmp/hnubl-99491-root.sock
LOG=$ROOT/app-chain.log
KERNEL=$(uname -r)
MODEL=$(getprop ro.product.model 2>/dev/null)
ALLOWED_MODEL=HES-W00

# 内核白名单：release -> 内核 token（与 kernels/<token>/profile.json 对应）
case "$KERNEL" in
  6.12.58-android16-6-g3a7ac1674240-abogki541502914-4k) TOKEN=g3a7ac1674240 ;;
  6.12.81-android16-6-g52d15df5db87-abogki576042287-4k) TOKEN=g52d15df5db87 ;;
  6.12.81-android16-6-g890797cbdad4-abogki586174351-4k) TOKEN=g890797cbdad4 ;;
  *) TOKEN= ;;
esac

say() { echo "[FLOW] $*"; }
fail() { say "$*"; echo "FLOW_RESULT=FAIL"; exit 1; }

# 以 root 执行：链的 rootd 在就用它，否则退回 /system/bin/su（late-load 带 allow-shell）
rootsh() {
  if [ -x "$SU" ] && "$SU" -c 'id' 2>/dev/null | grep -q 'uid=0'; then
    "$SU" -c "$1"
  else
    su -c "$1"
  fi
}

# 收尾（失败也不例外）：setenforce 1 恢复强制模式。HyperBreak 的做法——
# 内核驱动的 SELinux 规则在 permissive 阶段由模块自行注入并备份原策略，
# 环境起来后立刻恢复 Enforcing，绝不把机器留在 permissive。
restore_enforcing() {
  ENF=$(getenforce 2>/dev/null)
  if [ -n "$ENF" ] && [ "$ENF" != "Enforcing" ]; then
    if rootsh "setenforce 1" >/dev/null 2>&1; then
      say "SELinux 已恢复强制模式（$ENF -> Enforcing）"
    else
      say "警告：SELinux 恢复强制模式失败，当前 $ENF"
    fi
  fi
}
on_fail() {
  restore_enforcing
  fail "$1"
}

# 驱动在晚加载时自行注入 SELinux 规则（此时链已把 SELinux 切到 permissive，
# 模块检测到 permissive 才走「apply rules + 备份原策略」路径，与正常刷入
# KernelSU 的指纹一致）。不再用 magiskpolicy 从用户态灌规则：那会留下比官方
# KSU 更显眼的策略痕迹（allow domain ksu_file * *、permissive kernel 等），
# 环境检测一眼就能抓到。

# 驱动在内核里只认编译时写死的那一个管理器包名，并校验 APK 签名。
# 对不上时 su 照常可用，但管理器会显示「未安装」。模块初始化时就会扫一次并把结果写进内核日志。
report_manager() {
  DM=$(rootsh dmesg 2>/dev/null \
    | grep -E 'Crowning manager|manager is uninstalled|Found manager base.apk|manager uid unchanged' \
    | tail -3)
  case "$DM" in
    *Crowning*|*"manager uid unchanged"*)
      say "内核已认出管理器 $MGR_PKG"
      return 0 ;;
    *"manager is uninstalled"*|*"is_manager: 0"*)
      say "警告：内核没有认出 $MGR_PKG，管理器里会显示「未安装」（su 不受影响）"
      say "$DM"
      say "原因：已装的管理器包名或签名与驱动不配套，换回配套的管理器后重启再试"
      return 1 ;;
    *)
      say "内核日志里暂未找到管理器识别记录（可能已被覆盖），请在管理器里确认"
      return 0 ;;
  esac
}

[ "$MODEL" = "$ALLOWED_MODEL" ] || fail "型号不在白名单：$MODEL"
[ -n "$TOKEN" ] || fail "内核不在白名单：$KERNEL"
[ -n "$MGR_PKG" ] || fail "缺少管理器包名参数"
PROFILE=$ROOT/kernels/$TOKEN/profile.json

if grep -q '^kernelsu ' /proc/modules 2>/dev/null; then
  say "KernelSU 已加载，无需重复操作"
  report_manager
  echo "FLOW_RESULT=ALREADY"
  exit 0
fi

[ -x "$ROOT/run99491.sh" ] || fail "套件不完整：缺少 run99491.sh"
[ -r "$PROFILE" ] || fail "套件不完整：缺少 $PROFILE"
[ -x "$SU" ] || fail "套件不完整：缺少 su"
[ -x "$KSU/ko_patch" ] || fail "套件不完整：缺少 ko_patch"
[ -x "$KSU/ksud" ] || fail "套件不完整：缺少 ksud"
[ -r "$KSU/ksu-template.ko" ] || fail "套件不完整：缺少 ksu-template.ko"
[ -r "$KSU/syms.txt" ] || fail "套件不完整：缺少 syms.txt"

say "管理器后端：$MGR（驱动只认 $MGR_PKG）"
say "内核 $TOKEN（$KERNEL）"
say "用户态 ksud：$("$KSU/ksud" -V 2>/dev/null | head -1)"
say "符号表：$(wc -l < "$KSU/syms.txt" 2>/dev/null) 条（全量，按内核匹配）"
# 链会读工作目录根下的 reclaim-calib，按当前内核挑一份
if [ -r "$ROOT/kernels/$TOKEN/reclaim-calib" ]; then
  cp -f "$ROOT/kernels/$TOKEN/reclaim-calib" "$ROOT/reclaim-calib" 2>/dev/null \
    && say "已加载对应内核的回收标定"
fi
say "1/4 运行 99491 提权链（约 30-60 秒，链内部会自动重试）"
rm -f "$SOCK" "$ROOT/rootd.ready" "$LOG" 2>/dev/null
setsid sh "$ROOT/run99491.sh" >> "$LOG" 2>&1 < /dev/null &
i=0
while [ "$i" -lt 90 ]; do
  if [ -S "$SOCK" ] && "$SU" -c 'id' 2>/dev/null | grep -q 'uid=0'; then
    break
  fi
  sleep 2
  i=$((i + 1))
done
if ! "$SU" -c 'id' 2>/dev/null | grep -q 'uid=0'; then
  say "提权失败，链日志末尾："
  tail -15 "$LOG" 2>/dev/null
  on_fail "未拿到临时 root（SELinux 已恢复强制模式）"
fi
say "rootd 就绪（临时 root 通道已建立）"

SLIDE=$(sed -n 's/.*slide = \(0x[0-9a-fA-F]*\).*/\1/p' "$LOG" | tail -1)
[ -n "$SLIDE" ] || on_fail "无法从链日志解析内核 slide"
say "KASLR slide=$SLIDE"

say "2/4 为 $MGR 驱动打补丁"
OUT=$("$SU" -c "$KSU/ko_patch $KSU/ksu-template.ko $KSU/ksu-patched.ko $KSU/syms.txt $SLIDE $KERNEL" 2>&1)
case "$OUT" in
  *MISSING=0*) say "补丁完成（符号全部匹配）" ;;
  *) say "$OUT"; on_fail "ko_patch 失败（SELinux 已恢复强制模式）" ;;
esac
say "ko vermagic：$(grep -a -o 'vermagic=[^ ]*' "$KSU/ksu-patched.ko" 2>/dev/null | head -1)"

say "3/4 部署 ksud 与内核模块"
"$SU" -c "mkdir -p /data/adb/ksu/lib; cp $KSU/ksu-patched.ko /data/adb/ksu/lib/android16-6.12_kernelsu.ko; cp $KSU/ksud /data/adb/ksud; chmod 755 /data/adb/ksud; chmod 644 /data/adb/ksu/lib/android16-6.12_kernelsu.ko" \
  || on_fail "部署 /data/adb 失败（SELinux 已恢复强制模式）"
say "已写入 /data/adb/ksud 和内核模块"

# 注：不再有 magiskpolicy/ksu_rules 步骤；规则由驱动在 permissive 下自行注入。

say "4/4 晚加载 KernelSU 内核模块"
"$SU" -c "/data/adb/ksud late-load --allow-shell" >/dev/null 2>&1
i=0
while [ "$i" -lt 30 ]; do
  grep -q '^kernelsu ' /proc/modules 2>/dev/null && break
  sleep 2
  i=$((i + 1))
done
if ! grep -q '^kernelsu ' /proc/modules 2>/dev/null; then
  say "late-load 未生效，尝试 ksud insmod 兜底"
  "$SU" -c "/data/adb/ksud insmod /data/adb/ksu/lib/android16-6.12_kernelsu.ko allow_shell=1" >/dev/null 2>&1
  i=0
  while [ "$i" -lt 15 ]; do
    grep -q '^kernelsu ' /proc/modules 2>/dev/null && break
    sleep 2
    i=$((i + 1))
  done
fi

if ! grep -q '^kernelsu ' /proc/modules 2>/dev/null; then
  on_fail "KernelSU 模块未加载（SELinux 已恢复强制模式）"
fi

say "KernelSU 已加载：$(grep '^kernelsu ' /proc/modules)"

say "收尾：恢复 SELinux 强制模式"
restore_enforcing

# selinux_hide：内核特性，把 /sys/fs/selinux 的读取结果按应用 UID 清洗
# （伪造 status / policyload / sequence，策略内容不再暴露 ksu 类型）。
# 支持与否随驱动版本，失败不阻断。
say "收尾：开启 selinux_hide"
rootsh "/data/adb/ksud feature set selinux_hide 1" >/dev/null 2>&1 \
  && say "selinux_hide 已开启（应用侧读到的是清洗过的 SELinux 状态）" \
  || say "此驱动不支持 selinux_hide，跳过"

if su -c 'id' 2>/dev/null | grep -q 'uid=0'; then
  say "su 验证通过：$(su -c 'id' 2>/dev/null)"
else
  say "提示：模块已加载，但当前 shell 调用 su 未通过，请在 $MGR 管理器中确认"
fi
report_manager
say "临时 Root：重启后失效；禁止执行 ksud unload"
echo "FLOW_RESULT=OK"
exit 0
