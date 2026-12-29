#!/system/bin/sh
set -u
D=/data/local/tmp/hnubl-99491
ENCODED=${1:-}
[ -n "$ENCODED" ] || { echo "ROOT99491_EMPTY_COMMAND" >&2; exit 2; }
COMMAND=$(printf '%s' "$ENCODED" | base64 -d) || { echo "ROOT99491_BAD_COMMAND" >&2; exit 2; }
[ -x "$D/su" ] || { echo "ROOT99491_CLIENT_MISSING" >&2; exit 125; }
exec "$D/su" -c "$COMMAND"
