#!/usr/bin/env bash
# iris-down.sh DIR — stop the live scenario's iris by its PID (never by a pattern).
dir="$1"; pid=$(sed -n 's/^IRIS_PID=//p' "$dir/env" 2> /dev/null)
[ -n "$pid" ] && kill "$pid" 2> /dev/null; exit 0
