#!/usr/bin/env bash
# logout.sh — standalone shell form of ../../../specs/run/wf/atomic/logout.yaml.
# Revoke the provider's tokens `aoex idpr login` kept (RFC 7009) and
# drop them
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --provider, --revoke, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
PROVIDER="${PROVIDER:-}"
REVOKE="${REVOKE:-true}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --provider) PROVIDER="$2"; shift 2 ;;
    --revoke) REVOKE="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: logout"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex idpr logout --provider "${PROVIDER}" --revoke "${REVOKE}"

log "logout complete."
