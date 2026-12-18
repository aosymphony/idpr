#!/usr/bin/env bash
# check token.sh — standalone shell form of ../../../specs/run/wf/atomic/check.token.yaml.
# Check a provider's token against the token rules: the algorithm on
# the allowlist (RS256, PS256, ES256, EdDSA), a key the provider
# published, the issuer and the audience exact, exp/nbf/iat within ±60
# s
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --token-file, --var, --provider, --cached, --issuer, --audience,
# --file, --output, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
TOKEN_FILE="${TOKEN_FILE:-}"
VAR="${VAR:-}"
PROVIDER="${PROVIDER:-}"
CACHED="${CACHED:-false}"
ISSUER="${ISSUER:-}"
AUDIENCE="${AUDIENCE:-}"
FILE="${FILE:-}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --token-file) TOKEN_FILE="$2"; shift 2 ;;
    --var) VAR="$2"; shift 2 ;;
    --provider) PROVIDER="$2"; shift 2 ;;
    --cached) CACHED="$2"; shift 2 ;;
    --issuer) ISSUER="$2"; shift 2 ;;
    --audience) AUDIENCE="$2"; shift 2 ;;
    --file) FILE="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: token"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex idpr check token --token-file "${TOKEN_FILE}" --token-env "${VAR}" --provider "${PROVIDER}" --cached "${CACHED}" --issuer "${ISSUER}" --audience "${AUDIENCE}" --ca-file "${FILE}" --output "${OUTPUT}"

log "check token complete."
