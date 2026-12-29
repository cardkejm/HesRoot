#!/system/bin/sh
# shellcheck disable=SC2329
# cve99233-native-run.sh — generic 99233 m9 native chain (uid 2000 start).
# No userspace page write, fixed userspace offset, kprobe payload or ISEC write.
# The exact per-kernel profile is mandatory and is checked before any trigger.
D=/data/local/tmp
BIN=${CVE99233_ENGINE:-$D/cve99233}
PAYLOAD=${CVE99233_NATIVE_PAYLOAD:-$D/cve99233-payload}
POST=${CVE99233_POST:-$D/cve99233-post.sh}
KO_SRC=${CVE99233_MANAGER_KO:-$D/cve99233-manager.ko}
KO_OUT=$D/cve99233-manager-patched.ko
SYMS=${CVE99233_SYMS:-$D/cve99233-syms.txt}
KOPATCH=${CVE99233_KO_PATCH:-$D/cve99233-ko_patch}
PROFILE=${CC99233_PROFILE:-$D/cve99233.profile}
OPTS=$D/cve99233_options
DONE=$D/cve99233.done
RUNLOG=$D/cve99233-native-run.log
POSTLOG=$D/cve99233-post.log
PROOF=$D/cve99233-proof
M9RC=$D/cve99233-native-m9.rc
KSUD=${CVE99233_KSUD:-$D/cve99233-ksud}
KSU_LIB_DIR=${CVE99233_KSU_LIB_DIR:-$D/HyperBreak/ksu}
SELINUX_HIDE=${CVE99233_SELINUX_HIDE:-0}
SU_COMPAT=${CVE99233_SU_COMPAT:-1}
KERNEL_UMOUNT=${CVE99233_KERNEL_UMOUNT:-1}
ADB_ROOT=${CVE99233_ADB_ROOT:-0}
MANAGER_PKG=${CVE99233_MANAGER_PKG:-}
REBOOT_MARK=$D/cve99233-reboot-required
TRACING=/sys/kernel/tracing/tracing_on
TRACING_SAVED=$(cat "$TRACING" 2>/dev/null)
FORCED_REBOOT=0
RESTORE_DONE=0

mark_reboot() {
  BB=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
  {
    echo "boot_id=$BB"
    echo "reason=$1"
  } > "$REBOOT_MARK.tmp" 2>/dev/null && mv -f "$REBOOT_MARK.tmp" "$REBOOT_MARK" 2>/dev/null
  sync 2>/dev/null
  echo "HB99233_REBOOT_REQUIRED=1 reason=$1"
}

clear_reboot_if_safe() {
  [ "$FORCED_REBOOT" = 0 ] || return 0
  BB=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
  MB=$(sed -n 's/^boot_id=//p' "$REBOOT_MARK" 2>/dev/null)
  [ -n "$MB" ] && [ "$MB" = "$BB" ] && rm -f "$REBOOT_MARK" 2>/dev/null
  return 0
}

mitigate_avc_threshold() {
  [ "$WARM" = 0 ] && grep -q '^graph written' "$RUNLOG" 2>/dev/null || return 0
  if [ -z "$SU_BIN" ]; then
    echo "HB99233_AVC_THRESHOLD=unavailable"
    return 0
  fi
  # The graph write leaves a roughly 0x600 active_nodes phantom.  Keep the
  # threshold above it for the rest of this boot so later AVC insertions do
  # not continuously reclaim.  This is only load mitigation, not an
  # active_nodes repair; restoring 512 now would restart the reclaim loop.
  # The single-quoted program must expand only inside su's shell, never here.
  # shellcheck disable=SC2016
  if PREV=$(/system/bin/timeout 15 "$SU_BIN" -c '
    old=$(cat /sys/fs/selinux/avc/cache_threshold 2>/dev/null) || exit 1
    printf 4096 > /sys/fs/selinux/avc/cache_threshold 2>/dev/null || exit 1
    now=$(cat /sys/fs/selinux/avc/cache_threshold 2>/dev/null) || exit 1
    [ "$now" = 4096 ] || exit 1
    echo "$old"
  ' 2>/dev/null); then
    case "$PREV" in
      ''|*[!0-9]*) echo "HB99233_AVC_THRESHOLD=unavailable" ;;
      *) echo "HB99233_AVC_THRESHOLD=4096 previous=$PREV" ;;
    esac
  else
    echo "HB99233_AVC_THRESHOLD=unavailable"
  fi
  return 0
}

cleanup_synth() {
  [ -w /sys/kernel/tracing/synthetic_events ] || return 0
  echo '!rss_stat_throttled' > /sys/kernel/tracing/synthetic_events 2>/dev/null
  echo '!suspend_resume_minimal' > /sys/kernel/tracing/synthetic_events 2>/dev/null
}

restore_native() {
  [ "$RESTORE_DONE" = 0 ] || return 1
  RESTORE_DONE=1
  cleanup_synth
  ENF=$(cat /sys/fs/selinux/enforce 2>/dev/null)
  if [ "$ENF" != "1" ]; then
    printf '1' > /sys/fs/selinux/enforce 2>/dev/null
    ENF=$(cat /sys/fs/selinux/enforce 2>/dev/null)
  fi
  if [ "$ENF" != "1" ]; then
    for SU in /data/adb/ksu/bin/su /system/bin/su; do
      [ -x "$SU" ] || continue
      /system/bin/timeout 15 "$SU" -c 'setenforce 1' >/dev/null 2>&1
      ENF=$(cat /sys/fs/selinux/enforce 2>/dev/null)
      [ "$ENF" = "1" ] && break
    done
  fi
  case "$TRACING_SAVED" in 0|1) printf '%s' "$TRACING_SAVED" > "$TRACING" 2>/dev/null ;; esac
  LEFT=0
  for H in /sys/bus/hid/devices/0003:056A:2648.*; do
    [ -e "$H" ] || continue
    LEFT=$((LEFT+1))
  done
  echo "HB99233_UHID_LEFT=$LEFT"
  echo "HB99233_ENFORCE=$ENF"
  if [ "$ENF" = "1" ] && [ "$LEFT" = "0" ] && [ "$FORCED_REBOOT" = 0 ]; then
    echo "HB99233_RESTORE_OK=1"
    clear_reboot_if_safe
    rm -f "$M9RC" "$KO_OUT.tmp" "$REBOOT_MARK.tmp"
    return 0
  fi
  echo "HB99233_RESTORE_OK=0"
  mark_reboot native_restore_unconfirmed
  return 1
}

on_exit() {
  RC=$?
  trap - EXIT HUP INT TERM
  restore_native
  REST=$?
  [ "$REST" -eq 0 ] || RC=1
  echo "HB99233_RESTORE_RC=$REST"
  exit "$RC"
}
trap 'on_exit' EXIT
trap 'FORCED_REBOOT=1; exit 129' HUP
trap 'FORCED_REBOOT=1; exit 130' INT
trap 'FORCED_REBOOT=1; exit 143' TERM

if [ "${CC99233_RECOVER_ONLY:-0}" = "1" ]; then
  FORCED_REBOOT=1
  exit 1
fi

EXPECTED=$(sed -n 's/^release=//p' "$PROFILE" 2>/dev/null | head -1)
RUNNING=$(uname -r)
if [ -z "$EXPECTED" ] || [ "$EXPECTED" != "$RUNNING" ]; then
  echo "HB99233_PREFLIGHT=profile_release"
  exit 1
fi
if ! grep -Eq '^trace_buffer_max_data_size_off=0x[0-9a-fA-F]+$' "$PROFILE"; then
  echo "HB99233_PREFLIGHT=profile_layout"
  exit 1
fi
if [ ! -x "$BIN" ] || [ ! -x "$PAYLOAD" ] || [ ! -x "$KOPATCH" ] || \
   [ ! -s "$KO_SRC" ] || [ ! -s "$SYMS" ] || [ ! -s "$POST" ]; then
  echo "HB99233_PREFLIGHT=native_assets"
  exit 1
fi

rm -f "$DONE" "$RUNLOG" "$POSTLOG" "$PROOF" "$M9RC" "$D/cve99233-ko.log" \
      "$KO_OUT" "$KO_OUT.tmp"
echo "HB99233_NATIVE=1"
echo "HB99233_ENFORCE_PRE=$(cat /sys/fs/selinux/enforce 2>/dev/null)"

# The payload runs this post before restoring enforcing on a cold load. Write
# the options before starting m9; do not race the kernel-executed payload.
{
  echo "ALLOW_SHELL=1"
  echo "SELINUX_HIDE=$SELINUX_HIDE"
  echo "SU_COMPAT=$SU_COMPAT"
  echo "KERNEL_UMOUNT=$KERNEL_UMOUNT"
  echo "ADB_ROOT=$ADB_ROOT"
  echo "MANAGER_PKG=$MANAGER_PKG"
  echo "KSUD_SRC=$KSUD"
  echo "KSU_LIB_DIR=$KSU_LIB_DIR"
  echo "LOG=$POSTLOG"
  echo "DONE=$DONE"
} > "$OPTS"

KSU_LIVE=$(grep -Ec '^(kernelsu|kernelsu_lkm) ' /proc/modules 2>/dev/null)
if [ "$KSU_LIVE" != "0" ]; then
  WARM=1
  echo "HB99233_WARM=1"
else
  WARM=0
  # A separate bounded slide acquisition keeps m9 in the foreground, so an
  # App cancellation cannot strand a hidden background pipeline. m9 obtains
  # the same per-boot slide again and validates the profile itself.
  SL=$(CC99233_PROFILE="$PROFILE" CC99233_REQUIRE_PROFILE=1 \
       "$BIN" slide 2>>"$RUNLOG" | sed -n 's/^SLIDE=//p' | tail -1)
  echo "HB99233_SLIDE=${SL:-fail}"
  case "$SL" in 0x*) ;; *) exit 1 ;; esac

  TRACK_COND=1
  if [ "$MANAGER_PKG" = "dev.maplesu.manager" ] || [ "${CVE99491_FLAVOR:-}" = "maplesu" ]; then
    TRACK_COND=0
  fi
  TRACK_THRONE_COND="$TRACK_COND" "$KOPATCH" "$KO_SRC" "$KO_OUT.tmp" \
    "$SYMS" "$SL" "$RUNNING" > "$D/cve99233-ko.log" 2>&1
  KO_RC=$?
  if [ "$KO_RC" -eq 0 ] && ! grep -Eq '^PATCHED=[0-9]+ MISSING=0 ' "$D/cve99233-ko.log" 2>/dev/null; then
    KO_RC=1
  fi
  if [ "$KO_RC" -eq 0 ] && [ -s "$KO_OUT.tmp" ]; then
    mv -f "$KO_OUT.tmp" "$KO_OUT"
  else
    rm -f "$KO_OUT.tmp"
    KO_RC=1
  fi
  tail -3 "$D/cve99233-ko.log"
  echo "HB99233_KO_PATCH_RC=$KO_RC"
  [ "$KO_RC" -eq 0 ] || exit 1
  echo "HB99233_LOAD_OPTIONS=module=$KO_OUT params=allow_shell=1"

  { CC_M9_PAYLOAD="$PAYLOAD" CC99233_PROFILE="$PROFILE" CC99233_REQUIRE_PROFILE=1 \
      "$BIN" m9 2>&1; echo "$?" > "$M9RC"; } | tee "$RUNLOG"
  M9_RC=$(cat "$M9RC" 2>/dev/null)
  [ -n "$M9_RC" ] || M9_RC=1
  echo "HB99233_M9_RC=$M9_RC"
  if grep -q '^M8_DONE' "$PROOF" 2>/dev/null; then
    echo "HB99233_PROOF=ok"
  else
    echo "HB99233_PROOF=missing"
  fi
  if grep -q ' LOAD=0 ' "$PROOF" 2>/dev/null; then
    echo "HB99233_LOAD_RC=00000000"
  elif grep -q ' LOAD=-17 ' "$PROOF" 2>/dev/null; then
    echo "HB99233_LOAD_RC=efffffff"
  fi
  sed -n 's/^MODA /HB99233_MODA /p; s/^MODULES_KERNELSU=/HB99233_MODULES_KERNELSU=/p' "$PROOF" 2>/dev/null
fi

SU_BIN=""
for SU in /system/bin/su /data/adb/ksu/bin/su; do
  [ -x "$SU" ] || continue
  if /system/bin/timeout 15 "$SU" -c 'true' >/dev/null 2>&1; then
    SU_BIN="$SU"
    break
  fi
done
mitigate_avc_threshold
if [ -n "$SU_BIN" ]; then
  /system/bin/timeout 180 "$SU_BIN" -c "WARM=$WARM sh '$POST'"
  echo "HB99233_POST_RC=$?"
  tail -30 "$POSTLOG" 2>/dev/null
else
  echo "HB99233_POST_RC=no_su"
fi

if [ -f "$DONE" ]; then
  cat "$DONE"
else
  echo "HB99233_DONE=0 rc=post_missing enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null)"
fi
if [ -n "$SU_BIN" ]; then
  SUD=$(/system/bin/timeout 20 "$SU_BIN" -c id 2>&1)
  case "$SUD" in *"uid=0"*) echo "HB99233_SU=ok" ;; *) echo "HB99233_SU=fail" ;; esac
else
  echo "HB99233_SU=fail"
fi

[ "$WARM" = 1 ] && exit 0
[ "$M9_RC" = 0 ] && grep -q '^M8_DONE' "$PROOF" 2>/dev/null && \
  grep -q '^MODULES_KERNELSU=1' "$PROOF" 2>/dev/null
exit $?
