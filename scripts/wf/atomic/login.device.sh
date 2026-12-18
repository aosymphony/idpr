#!/usr/bin/env bash
# login device.sh — standalone shell form of ../../../specs/run/wf/atomic/login.device.yaml.
# Log in on any device: the device authorization grant (RFC 8628) —
# idpr shows a code and an address and waits for the approval
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --provider, --min-level, --max-age, --timeout, --url-file, --output,
# --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
PROVIDER="${PROVIDER:-}"
MIN_LEVEL="${MIN_LEVEL:-}"
MAX_AGE="${MAX_AGE:-}"
TIMEOUT="${TIMEOUT:-300}"
URL_FILE="${URL_FILE:-}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --provider) PROVIDER="$2"; shift 2 ;;
    --min-level) MIN_LEVEL="$2"; shift 2 ;;
    --max-age) MAX_AGE="$2"; shift 2 ;;
    --timeout) TIMEOUT="$2"; shift 2 ;;
    --url-file) URL_FILE="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: device"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex idpr login device --provider "${PROVIDER}" --min "${MIN_LEVEL}" --max-age "${MAX_AGE}" --timeout "${TIMEOUT}" --url-file "${URL_FILE}" --output "${OUTPUT}"

log "login device complete."
