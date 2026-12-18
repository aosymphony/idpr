#!/usr/bin/env bash
# keycloak-it.sh — idpr against a real Keycloak: a container on the loopback of this host
# (podman, under the calling user, 127.0.0.1:${KC_PORT:-18080}; never a node's Keycloak), the test
# realm `ao` (keycloak-realm.py), a browser-form login of the test user (keycloak-browser-login.py),
# then the ignored Rust test (idpr-oidc tests/keycloak.rs) and the command line (`check token`,
# `show principal`, `show assurance`, `check assurance`) over an identity file naming the container.
# The container is removed at the end (KEEP=1 keeps it). Throwaway secrets live in a 0700 scratch
# directory and are never printed.
#   scripts/test/keycloak-it.sh            run (KC_VERSION, default 26.8.2 as the node installation)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$here/../.."
fam="$(sed -n 's/^FAMILY=//p' "$repo/specs/deploy/host/repo.conf")"
KC_VERSION="${KC_VERSION:-26.8.2}"
KC_PORT="${KC_PORT:-18080}"
NAME="${fam}-it-keycloak"
export KC_URL="http://127.0.0.1:$KC_PORT"
work="$(mktemp -d)"; chmod 700 "$work"
cleanup() { [ "${KEEP:-0}" = 1 ] || podman rm -f -v "$NAME" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT
secret() { head -c 18 /dev/urandom | base64 | tr -d '/+='; }
secret > "$work/admin.pw"; export IT_CLIENT_SECRET="$(secret)" IT_USER_PASSWORD="$(secret)" KC_ADMIN_PASSWORD_FILE="$work/admin.pw"

podman rm -f -v "$NAME" >/dev/null 2>&1 || true
podman run -d --name "$NAME" --network host \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$(cat "$work/admin.pw")" \
    "quay.io/keycloak/keycloak:$KC_VERSION" start-dev --http-host=127.0.0.1 --http-port="$KC_PORT" --http-management-port=$((KC_PORT + 900)) >/dev/null
for _ in $(seq 1 60); do
    curl -fsS -o /dev/null "$KC_URL/realms/master/.well-known/openid-configuration" 2>/dev/null && break; sleep 2
done
curl -fsS -o /dev/null "$KC_URL/realms/master/.well-known/openid-configuration" || { echo "Keycloak did not come up at $KC_URL"; exit 1; }
python3 -I "$here/keycloak-realm.py"
python3 -I "$here/keycloak-browser-login.py" > "$work/token"

export IDPR_IT_KC_ISSUER="$KC_URL/realms/ao" IDPR_IT_TOKEN_FILE="$work/token"
( cd "$repo" && cargo test -q -p idpr-oidc --test keycloak -- --ignored && cargo build -q -p "aoex-$fam" ) < /dev/null

# the command line over an identity file naming the container
export AO_HOME="$work/appl" AO_DATA="$work/data" HOME="$work/home" AO_SESSION_FILE="$work/no-session"
mkdir -p "$AO_HOME/config" "$AO_DATA/ao" "$HOME"
printf 'providers:\n  - name: kc\n    kind: keycloak\n    base_url: %s\n    realm: ao\n    client_id: ao-fleet\n    client_secret_env: IT_CLIENT_SECRET\n' "$KC_URL" > "$AO_HOME/config/identity.yaml"
bin="aoex-$fam"
"$bin" check token --token-file "$work/token"
"$bin" show principal --token-file "$work/token"
"$bin" show assurance --token-file "$work/token" --output json | grep -q '"level": "aal1"'
if "$bin" check assurance --action prot.backup.delete --token-file "$work/token" 2> "$work/stepup"; then
    echo "a password login was allowed to delete a backup"; exit 1
fi
grep -q 'insufficient_user_authentication' "$work/stepup"
"$bin" check assurance --action proj.read --token-file "$work/token"
echo "keycloak $KC_VERSION: idpr integration OK"
