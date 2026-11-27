#!/usr/bin/env bash
# render manifest.sh — standalone shell form of ../../../specs/run/wf/atomic/render.manifest.yaml.
# Render AO's footprint in the identity provider: its clients with
# redirect addresses and flows, its roles, the claim mappers, the
# step-up levels — for the provider's team (nothing is changed in the
# provider)
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --profile, --realm, --client, --redirect, --cli-client, --cli-
# redirect, --provider, --format, --file, --time-limit, --memory-limit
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
FORMAT="${FORMAT:-yaml}"
FILE="${FILE:-}"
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
    --format) FORMAT="$2"; shift 2 ;;
    --file) FILE="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: manifest"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex idnt render manifest --profile "${PROFILE}" --realm "${REALM}" --client "${CLIENT}" --redirect "${REDIRECT}" --cli-client "${CLI_CLIENT}" --cli-redirect "${CLI_REDIRECT}" --provider "${PROVIDER}" --format "${FORMAT}" --out "${FILE}"

log "render manifest complete."
