#!/usr/bin/env bash
# iris-down.sh DIR — stop the live scenario's iris by its PID (never by a pattern): TERM, up to 10 s
# to end, then KILL. The PID from DIR/env, else DIR/pid (a provisioning that ended early).
dir="$1"; pid=$(sed -n 's/^IRIS_PID=//p' "$dir/env" 2> /dev/null)
[ -n "$pid" ] || pid=$(cat "$dir/pid" 2> /dev/null)
[ -n "$pid" ] || exit 0
kill "$pid" 2> /dev/null || exit 0
for _ in $(seq 1 100); do kill -0 "$pid" 2> /dev/null || exit 0; sleep 0.1; done
kill -9 "$pid" 2> /dev/null; exit 0
