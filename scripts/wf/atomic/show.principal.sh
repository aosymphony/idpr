#!/usr/bin/env bash
# show principal.sh — standalone shell form of ../../../specs/run/wf/atomic/show.principal.yaml.
# Show the caller as AO services see them: account, subject, groups,
# provider roles, assurance, session
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --file, --var, --provider, --cached, --output, --time-limit,
# --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
FILE="${FILE:-}"
VAR="${VAR:-}"
PROVIDER="${PROVIDER:-}"
CACHED="${CACHED:-false}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --file) FILE="$2"; shift 2 ;;
    --var) VAR="$2"; shift 2 ;;
    --provider) PROVIDER="$2"; shift 2 ;;
    --cached) CACHED="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: principal"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex idpr show principal --token-file "${FILE}" --token-env "${VAR}" --provider "${PROVIDER}" --cached "${CACHED}" --output "${OUTPUT}"

log "show principal complete."
