#!/usr/bin/env bash
# keycloak-up.sh DIR — a throw-away Keycloak for idpr's live scenarios: rootless podman
# under the caller, host network on an acquired loopback port, `start-dev`; the realm
# `ao` made by keycloak-setup.py (users, the management client, a SAML client — NOT
# AO's footprint: the scenarios render, diff and apply that). Writes DIR/env
# (KC_URL, KC_CTR, the secret files' paths; never a secret itself). Exit 77 (SKIP)
# without podman, without the image, or with less than 8 GB of memory available.
# The container ends by itself after KC_TTL seconds (default 1800); keycloak-down.sh DIR
# removes it at once.
set -euo pipefail
dir="$1"; here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
img="${KC_IMAGE:-quay.io/keycloak/keycloak:26.8.2}"
command -v podman > /dev/null || { echo "SKIP: podman missing"; exit 77; }
podman image exists "$img" || { echo "SKIP: image $img missing (podman pull $img)"; exit 77; }
avail=$(awk '/MemAvailable/{print int($2/1048576)}' /proc/meminfo)
[ "$avail" -ge 8 ] || { echo "SKIP: ${avail} GB available"; exit 77; }
mkdir -p "$dir"; chmod 700 "$dir"
secret() { head -c 18 /dev/urandom | base64 | tr -d '/+='; }
for f in admin anna bob manage; do secret > "$dir/$f.pw"; done; chmod 600 "$dir"/*.pw
# ports for programs that take no port 0: acquired (free, below the kernel's ephemeral range, claimed)
ports=$(aoex util acquire port --count 2) || exit 1
read -r port mport <<<"$ports"
ctr="idpr-live-kc-$(printf %s "$dir" | md5sum | cut -c1-10)"
podman rm -f -v "$ctr" > /dev/null 2>&1 || true
podman run -d --rm --name "$ctr" --network host --timeout "${KC_TTL:-1800}" \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$(cat "$dir/admin.pw")" \
  "$img" start-dev --http-host=127.0.0.1 --http-port="$port" --http-management-port="$mport" > /dev/null
url="http://127.0.0.1:$port"
for _ in $(seq 1 90); do curl -fsS -o /dev/null "$url/realms/master/.well-known/openid-configuration" 2> /dev/null && break; sleep 2; done
curl -fsS -o /dev/null "$url/realms/master/.well-known/openid-configuration" || { echo "Keycloak did not come up at $url"; podman logs --tail 30 "$ctr" 2>&1 | tail -5; exit 1; }
cat > "$dir/env" <<ENV
KC_URL=$url
KC_CTR=$ctr
KC_DIR=$dir
ENV
KC_URL="$url" KC_DIR="$dir" python3 -I "$here/keycloak-setup.py"
echo "keycloak at $url ($ctr)"
