#!/system/bin/sh
set -u
D=/data/local/tmp/hnubl-99491
KERNEL=$(uname -r 2>/dev/null || echo unknown)
case "$KERNEL" in
    "6.12.58-android16-6-g3a7ac1674240-abogki541502914-4k") TOKEN=g3a7ac1674240 ;;
    "6.12.38-android16-5-gfde7767f6ef6-abogki481467632-4k") TOKEN=gfde7767f6ef6 ;;
    "6.12.58-android16-6-g459a4285ccf8-abogki532718632-4k") TOKEN=g459a4285ccf8 ;;
    "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k") TOKEN=g142ddad31e60 ;;
    "6.12.23-android16-5-gcd85666d7884-abogki452537391-4k") TOKEN=gcd85666d7884 ;;
    "6.12.23-android16-5-g45ea5e4bce8a-abogki445100407-4k") TOKEN=g45ea5e4bce8a ;;
    "6.12.81-android16-6-g52d15df5db87-abogki576042287-4k") TOKEN=g52d15df5db87 ;;
    "6.12.81-android16-6-g890797cbdad4-abogki586174351-4k") TOKEN=g890797cbdad4 ;;
    "6.12.38-android16-5-g4b3671e1f5b7-abogki460618149-4k") TOKEN=g4b3671e1f5b7 ;;
    *) echo "99491_CHAIN_END=FAIL code=71 kernel=$KERNEL"; exit 71 ;;
esac
PROFILE=$D/kernels/$TOKEN/profile.json
[ -x "$D/exp" ] || { echo "99491_CHAIN_END=FAIL code=125 missing=exp"; exit 125; }
[ -r "$PROFILE" ] || { echo "99491_CHAIN_END=FAIL code=125 missing=$PROFILE"; exit 125; }
[ -x "$D/su" ] || { echo "99491_CHAIN_END=FAIL code=125 missing=su"; exit 125; }
rm -f "$D/engine.exit" "$D/rootd.ready"
echo $$ > "$D/engine.pid"
echo "99491_START kernel=$KERNEL token=$TOKEN mode=real_cred ksu=0"
exec "$D/exp" --mode=real_cred --profile "$PROFILE" --workdir "$D"
