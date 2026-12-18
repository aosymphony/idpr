#!/usr/bin/env bash
# diff manifest.sh — standalone shell form of ../../../specs/run/wf/atomic/diff.manifest.yaml.
# Compare the identity provider with the manifest (assisted mode, read
# only): AO's clients, roles, groups, claim mappers and realm settings
# as the provider holds them against the manifest (Keycloak, ZITADEL)
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --profile, --realm, --client, --redirect, --cli-client, --cli-
# redirect, --provider, --fail-on-drift, --output, --time-limit,
# --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
PROFILE="${PROFILE:-}"
REALM="${REALM:-}"
CLIENT="${CLIENT:-}"
REDIRECT="${REDIRECT:-}"
CLI_CLIENT="${CLI_CLIENT:-}"
CLI_REDIRECT="${CLI_REDIRECT:-}"
PROVIDER="${PROVIDER:-}"
FAIL_ON_DRIFT="${FAIL_ON_DRIFT:-false}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --realm) REALM="$2"; shift 2 ;;
    --client) CLIENT="$2"; shift 2 ;;
    --redirect) REDIRECT="$2"; shift 2 ;;
    --cli-client) CLI_CLIENT="$2"; shift 2 ;;
    --cli-redirect) CLI_REDIRECT="$2"; shift 2 ;;
    --provider) PROVIDER="$2"; shift 2 ;;
    --fail-on-drift) FAIL_ON_DRIFT="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: manifest"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex idpr diff manifest --profile "${PROFILE}" --realm "${REALM}" --client "${CLIENT}" --redirect "${REDIRECT}" --cli-client "${CLI_CLIENT}" --cli-redirect "${CLI_REDIRECT}" --provider "${PROVIDER}" --fail-on-drift "${FAIL_ON_DRIFT}" --output "${OUTPUT}"

log "diff manifest complete."
