#!/usr/bin/env bash
# check assertion.sh — standalone shell form of ../../../specs/run/wf/atomic/check.assertion.yaml.
# Check a SAML response from the estate's SAML provider: the signature
# by the provider's configured certificate covering the assertion, the
# issuer, the destination, the audience, the time window, the bearer
# confirmation, a first use — then the principal
# 1 step(s).
# Required (export as environment variables): RESPONSE_FILE
# Optional (--flag, or environment variable): --workflow, --workload,
# --request-id, --unsolicited, --output, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${RESPONSE_FILE:?required — set the RESPONSE_FILE environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
REQUEST_ID="${REQUEST_ID:-}"
UNSOLICITED="${UNSOLICITED:-false}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --request-id) REQUEST_ID="$2"; shift 2 ;;
    --unsolicited) UNSOLICITED="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: assertion"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex idpr check assertion --response-file "${RESPONSE_FILE}" --request-id "${REQUEST_ID}" --unsolicited "${UNSOLICITED}" --output "${OUTPUT}"

log "check assertion complete."
