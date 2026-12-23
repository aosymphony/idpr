#!/usr/bin/env bash
# revoke session.sh — standalone shell form of ../../../specs/run/wf/atomic/revoke.session.yaml.
# Refuse the provider's tokens of a person or a session on the token
# path: every AO service refuses a token of that subject issued before
# now, or any token of that session, though its expiry has not come
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --logout-token-file, --sub, --sid, --provider, --keep, --reason,
# --dry-run, --output, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
LOGOUT_TOKEN_FILE="${LOGOUT_TOKEN_FILE:-}"
SUB="${SUB:-}"
SID="${SID:-}"
PROVIDER="${PROVIDER:-}"
KEEP="${KEEP:-24h}"
REASON="${REASON:-}"
DRY_RUN="${DRY_RUN:-false}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --logout-token-file) LOGOUT_TOKEN_FILE="$2"; shift 2 ;;
    --sub) SUB="$2"; shift 2 ;;
    --sid) SID="$2"; shift 2 ;;
    --provider) PROVIDER="$2"; shift 2 ;;
    --keep) KEEP="$2"; shift 2 ;;
    --reason) REASON="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: session"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex idpr revoke session --logout-token-file "${LOGOUT_TOKEN_FILE}" --sub "${SUB}" --sid "${SID}" --provider "${PROVIDER}" --keep "${KEEP}" --reason "${REASON}" --dry-run "${DRY_RUN}" --output "${OUTPUT}"

log "revoke session complete."
