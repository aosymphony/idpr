#!/usr/bin/env bash
# zt-down.sh DIR — remove the live scenario's ZITADEL and its PostgreSQL.
dir="$1"; ctrs=$(sed -n 's/^ZT_CTRS="\(.*\)"/\1/p' "$dir/env" 2> /dev/null)
[ -n "$ctrs" ] && podman rm -f -v $ctrs > /dev/null 2>&1; exit 0
