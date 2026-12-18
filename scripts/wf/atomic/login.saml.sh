#!/usr/bin/env bash
# login saml.sh — standalone shell form of ../../../specs/run/wf/atomic/login.saml.yaml.
# Log in at the estate's SAML provider: an AuthnRequest (HTTP-
# Redirect) — idpr listens on the loopback assertion consumer address
# for the browser's POST, checks the response and shows the principal
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --provider, --min-level, --max-age, --timeout, --url-file, --output,
# --force, --time-limit, --memory-limit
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
FORCE="${FORCE:-false}"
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
    --force) FORCE="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: saml"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex idpr login saml --provider "${PROVIDER}" --min "${MIN_LEVEL}" --max-age "${MAX_AGE}" --timeout "${TIMEOUT}" --url-file "${URL_FILE}" --output "${OUTPUT}" --force "${FORCE}"

log "login saml complete."
