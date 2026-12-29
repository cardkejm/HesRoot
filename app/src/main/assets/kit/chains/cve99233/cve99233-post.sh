#!/system/bin/sh
# cve99233-post.sh — KSU userspace stage for the 99233 chain.
#
# Runs as a KSU-domain root child (`su -c`, allowed by the payload's
# allow_shell=1).  It performs the load-option tail that the App owns:
# ksud copy, ksu_file relabel, `ksud install`, late-load manager
# registration and the KSU feature switches.  The upstream payload already
# restored SELinux enforcing, so this script must not need a permissive
# window: it only uses KSU-domain root operations.
#
# Loading follows the 99491 reference (adapted, not copied): the LKM is
# already live (the payload loaded it with real cred), so this stage only
# makes the selected manager's ksud available, runs its userspace install,
# and lets the manager App own the KSU boot stage.  The copy is skipped when
# /data/adb/ksud already matches the staged binary; the install itself runs
# every time (idempotent, ~0.2 s).  `ksud late-load` is deliberately not
# used: with the module already live and no image under /data/adb/ksu/lib
# it is a silent no-op, and the stage scripts belong to the manager App.
D=/data/local/tmp
OPTS=$D/cve99233_options
# mksh exits a non-interactive shell when the special built-in `.` cannot
# read the file, even under `2>/dev/null || true`.  The UMH payload runs this
# script before run.sh has written OPTS, so guard the source instead.
if [ -f "$OPTS" ]; then . "$OPTS"; fi
LOG=${LOG:-$D/cve99233-post.log}
DONE=${DONE:-$D/cve99233.done}
KSUD_SRC=${KSUD_SRC:-$D/cve99233-ksud}
KSU_LIB_DIR=${KSU_LIB_DIR:-$D/HyperBreak/ksu}
# The upstream payload loads the LKM with allow_shell=1, so the manager's
# late-load registration runs with the same shell permission.
ALLOW_SHELL=${ALLOW_SHELL:-1}
SELINUX_HIDE=${SELINUX_HIDE:-0}
SU_COMPAT=${SU_COMPAT:-1}
KERNEL_UMOUNT=${KERNEL_UMOUNT:-1}
ADB_ROOT=${ADB_ROOT:-0}
MANAGER_PKG=${MANAGER_PKG:-}
WARM=${WARM:-0}
MANAGER_REG=$D/cve99233_manager_registered
exec > "$LOG" 2>&1
STATUS=1
T0=$(date +%s)
el() { echo $(( $(date +%s) - T0 )); }

log() { echo "[post99233] $*"; }

write_done() {
  ENF=$(cat /sys/fs/selinux/enforce 2>/dev/null)
  if [ "$ENF" != "1" ]; then
    printf '1' > /sys/fs/selinux/enforce 2>/dev/null
    ENF=$(cat /sys/fs/selinux/enforce 2>/dev/null)
  fi
  OK=0
  [ "$STATUS" -eq 0 ] && OK=1
  echo "HB99233_DONE=$OK rc=$STATUS enforce=$ENF" > "$DONE"
}
trap 'write_done' EXIT

log "uid=$(id -u) context=$(cat /proc/self/attr/current 2>/dev/null) enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null)"
if ! awk '{print $1}' /proc/modules 2>/dev/null | grep -Eqx 'kernelsu|kernelsu_lkm'; then
  log "supported KSU module is not live; refusing the userspace stage"
  STATUS=1
  exit 1
fi
echo "HB99233_MODULES_KERNELSU=1"

# Userspace loading, 99491-reference semantics (see the header).
echo "HB99233_WARM=$WARM"
echo "HB99233_MANAGER_PKG=${MANAGER_PKG:-auto}"
echo "HB99233_POST_T_MODULES=$(el)"

# An older manager can leave /data/adb/ksu or its bin as a symlink or a
# plain file; ksud install() refuses that.  Move it aside first.
for d in /data/adb/ksu /data/adb/ksu/bin; do
  if [ -L "$d" ] || { [ -e "$d" ] && [ ! -d "$d" ]; }; then
    mv "$d" "$d.bak" 2>/dev/null || rm -rf "$d"
  fi
done
mkdir -p /data/adb/ksu/bin /data/adb/modules

# Keep the installed ksud on the selected manager's binary.  Only copy when
# the bytes differ (7 MB otherwise) and replace atomically, since the old
# ksud may still be running.
SRC_SHA=$(sha256sum "$KSUD_SRC" 2>/dev/null | cut -d' ' -f1)
DST_SHA=$(sha256sum /data/adb/ksud 2>/dev/null | cut -d' ' -f1)
if [ -n "$SRC_SHA" ] && [ "$SRC_SHA" = "$DST_SHA" ]; then
  echo "HB99233_KSUD=unchanged"
  echo "HB99233_KSUD_RC=0"
  echo "HB99233_RELABEL_RC=0"
elif [ -z "$SRC_SHA" ] && [ -x /data/adb/ksud ]; then
  echo "HB99233_KSUD=installed_only"
  echo "HB99233_KSUD_RC=0"
  echo "HB99233_RELABEL_RC=0"
else
  cp "$KSUD_SRC" /data/adb/ksud.new
  KV=$?
  if [ "$KV" -ne 0 ]; then
    log "ksud copy failed (src=$KSUD_SRC)"
    STATUS=1
    exit 1
  fi
  chmod 755 /data/adb/ksud.new
  chcon u:object_r:ksu_file:s0 /data/adb/ksud.new 2>/dev/null
  RELABEL_RC=$?
  mv -f /data/adb/ksud.new /data/adb/ksud
  echo "HB99233_KSUD=replaced"
  echo "HB99233_KSUD_RC=$KV"
  echo "HB99233_RELABEL_RC=$RELABEL_RC"
fi
rm -f /data/adb/ksu/bin/su /data/adb/ksu/bin/ksud
ln -s /data/adb/ksud /data/adb/ksu/bin/su
ln -s /data/adb/ksud /data/adb/ksu/bin/ksud

# The userspace install runs every time (idempotent, ~0.2 s).  This is the
# step the 99491 reference performs after finit_module; it sets up the bin
# tools, labels and the su entry the wrapper probes.
# Execute from the pinned source, never from the destination removed by install().
if [ "$KSUD_SRC" = "/data/adb/ksud" ] || [ ! -x "$KSUD_SRC" ]; then
  echo "HB99233_KS_INSTALL_SRC=invalid"
  exit 1
fi
"$KSUD_SRC" install
INSTALL_RC=$?
echo "HB99233_KS_INSTALL=$INSTALL_RC"
SETUP_OK=0
[ "$INSTALL_RC" -eq 0 ] && SETUP_OK=1
echo "HB99233_POST_T_INSTALL=$(el)"

# No late-load: the KSU boot stage (module mounts, Zygisk, boot scripts) is
# the manager App's, per the 99491 reference.  Record the decision.
LATELOAD=manager
echo "HB99233_LATELOAD=$LATELOAD"
echo "HB99233_POST_T_LATELOAD=$(el)"

apply_feature() {
  _n="$1"
  _v="$2"
  if /data/adb/ksud feature set "$_n" "$_v" >/dev/null 2>&1; then
    echo "HB99233_FEATURE_${_n}=${_v}"
  else
    echo "HB99233_FEATURE_${_n}=unsupported_or_failed"
  fi
}
# One `feature list` reports every feature's current value, so a warm run
# spawns ksud only for the features that actually differ.  Measured on the
# HONOR MLY-AN00: five ksud spawns (~0.7 s of CPU) become one (~0.15 s); the
# four set/get calls were idempotent rewrites of state applied by the
# previous warm run.
feature_values() {
  /data/adb/ksud feature list 2>/dev/null | awk '
    /^\[/ {
      v = ($0 ~ /^\[ENABLED \(1\)\]/) ? 1 : 0
      n = $0
      sub(/^\[[^]]*\] /, "", n)
      sub(/ \(ID=.*/, "", n)
      if (n != "") print n "=" v
    }'
}
feat_has() {
  case "
$KFV
" in
    *"
$1=$2
"*) return 0 ;;
  esac
  return 1
}
if [ "$SETUP_OK" -eq 1 ]; then
  KFV=$(feature_values)
  for _pair in "su_compat=$SU_COMPAT" "kernel_umount=$KERNEL_UMOUNT" \
               "selinux_hide=$SELINUX_HIDE" "adb_root=$ADB_ROOT"; do
    _n=${_pair%%=*}
    _v=${_pair#*=}
    if feat_has "$_n" "$_v"; then
      echo "HB99233_FEATURE_${_n}=${_v}"
    else
      apply_feature "$_n" "$_v"
    fi
  done
  unset _pair _n _v
  if [ "$SELINUX_HIDE" = "1" ]; then
    if feat_has selinux_hide 1; then
      HG="Status: enabled"
    else
      HG=$(/data/adb/ksud feature get selinux_hide 2>&1)
      printf '%s\n' "$HG" | tail -3
    fi
    case "$HG" in
      *"Status: enabled"*) echo "HB99233_SELINUX_HIDE=ok" ;;
      *) echo "HB99233_SELINUX_HIDE=fail" ;;
    esac
  fi
fi
echo "HB99233_POST_T_FEATURES=$(el)"

if [ "$SETUP_OK" -eq 1 ] && [ "$MANAGER_PKG" = "dev.maplesu.manager" ]; then
  if ! MANAGER_PKG="$MANAGER_PKG" sh "$D/maplesu-recovery.sh" /data/adb/ksud; then
    SETUP_OK=0
  fi
fi

ENF=$(cat /sys/fs/selinux/enforce 2>/dev/null)
echo "HB99233_ENFORCE=$ENF"
log "SETUP_OK=$SETUP_OK lateload=$LATELOAD warm=$WARM enforce=$ENF"
if [ "$SETUP_OK" -eq 1 ] && [ "$ENF" = "1" ]; then
  STATUS=0
else
  STATUS=1
fi
exit "$STATUS"
