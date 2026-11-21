#!/usr/bin/env bash
# render manifest.sh — standalone shell form of ../../../specs/run/wf/atomic/render.manifest.yaml.
# Render AO's footprint in the identity provider: its clients with
# redirect addresses and flows, its roles, the claim mappers, the
# step-up levels — for the provider's team (nothing is changed in the
# provider)
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --client, --format, --file, --profile, --realm, --uri, --time-limit,
# --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
CLIENT="${CLIENT:-ao-fleet}"
FORMAT="${FORMAT:-yaml}"
FILE="${FILE:-}"
PROFILE="${PROFILE:-keycloak}"
REALM="${REALM:-ao}"
URI="${URI:-}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --client) CLIENT="$2"; shift 2 ;;
    --format) FORMAT="$2"; shift 2 ;;
    --file) FILE="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --realm) REALM="$2"; shift 2 ;;
    --uri) URI="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: manifest"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex idnt render manifest --client "${CLIENT}" --format "${FORMAT}" --out "${FILE}" --profile "${PROFILE}" --realm "${REALM}" --redirect "${URI}"

log "render manifest complete."
