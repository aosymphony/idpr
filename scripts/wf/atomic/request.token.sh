#!/usr/bin/env bash
# request token.sh — standalone shell form of ../../../specs/run/wf/atomic/request.token.yaml.
# Exchange a token at the provider for one of another audience,
# resource or kind (OAuth 2.0 Token Exchange, RFC 8693): a service
# calling another for its caller (delegation, with --actor-token-file)
# or in its name (impersonation, the provider's policy permitting)
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --file, --var, --provider, --cached, --subject-token-type, --actor-
# token-file, --actor-token-type, --audience, --resource, --scope,
# --requested-token-type, --out, --dry-run, --output, --time-limit,
# --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
FILE="${FILE:-}"
VAR="${VAR:-}"
PROVIDER="${PROVIDER:-}"
CACHED="${CACHED:-false}"
SUBJECT_TOKEN_TYPE="${SUBJECT_TOKEN_TYPE:-access_token}"
ACTOR_TOKEN_FILE="${ACTOR_TOKEN_FILE:-}"
ACTOR_TOKEN_TYPE="${ACTOR_TOKEN_TYPE:-access_token}"
AUDIENCE="${AUDIENCE:-}"
RESOURCE="${RESOURCE:-}"
SCOPE="${SCOPE:-}"
REQUESTED_TOKEN_TYPE="${REQUESTED_TOKEN_TYPE:-}"
OUT="${OUT:-}"
DRY_RUN="${DRY_RUN:-false}"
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
    --subject-token-type) SUBJECT_TOKEN_TYPE="$2"; shift 2 ;;
    --actor-token-file) ACTOR_TOKEN_FILE="$2"; shift 2 ;;
    --actor-token-type) ACTOR_TOKEN_TYPE="$2"; shift 2 ;;
    --audience) AUDIENCE="$2"; shift 2 ;;
    --resource) RESOURCE="$2"; shift 2 ;;
    --scope) SCOPE="$2"; shift 2 ;;
    --requested-token-type) REQUESTED_TOKEN_TYPE="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: token"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex idpr request token --token-file "${FILE}" --token-env "${VAR}" --provider "${PROVIDER}" --cached "${CACHED}" --subject-token-type "${SUBJECT_TOKEN_TYPE}" --actor-token-file "${ACTOR_TOKEN_FILE}" --actor-token-type "${ACTOR_TOKEN_TYPE}" --audience "${AUDIENCE}" --resource "${RESOURCE}" --scope "${SCOPE}" --requested-token-type "${REQUESTED_TOKEN_TYPE}" --out "${OUT}" --dry-run "${DRY_RUN}" --output "${OUTPUT}"

log "request token complete."
