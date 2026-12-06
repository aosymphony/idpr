#!/usr/bin/env bash
# zt-up.sh DIR — a throw-away ZITADEL for idpr's live scenarios: rootless podman
# under the caller, PostgreSQL 17 and ZITADEL (start-from-init) on free loopback
# ports, plain http, the built-in login (v1: server-rendered forms) — the first
# organisation with the human admin `zadmin` and the machine user `ao-idpr-manage`
# whose personal access token is written to DIR/manage.pat (0600). zt-setup.py
# then adds the people (anna). Writes DIR/env (ZT_URL, ZT_CTRS). Exit 77 (SKIP)
# without podman, without the images, or with less than 8 GB available.
set -euo pipefail
dir="$1"; here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
zimg="${ZT_IMAGE:-ghcr.io/zitadel/zitadel:v4.20.6}"; pimg="${ZT_PG_IMAGE:-docker.io/library/postgres:17}"
command -v podman > /dev/null || { echo "SKIP: podman missing"; exit 77; }
for i in "$zimg" "$pimg"; do podman image exists "$i" || { echo "SKIP: image $i missing (podman pull $i)"; exit 77; }; done
avail=$(awk '/MemAvailable/{print int($2/1048576)}' /proc/meminfo)
[ "$avail" -ge 8 ] || { echo "SKIP: ${avail} GB available"; exit 77; }
mkdir -p "$dir/pat"; chmod 700 "$dir"; chmod 777 "$dir/pat"
secret() { head -c 18 /dev/urandom | base64 | tr -d '/+='; }
for f in pg zadmin anna; do secret > "$dir/$f.pw"; done
# exactly 32 bytes (ZITADEL refuses any other length)
head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$dir/masterkey"
chmod 600 "$dir"/*.pw "$dir/masterkey"
# ports for programs that take no port 0: acquired (free, below the kernel's ephemeral range, claimed)
ports=$(aoex util acquire port --count 2) || exit 1
read -r pport zport <<<"$ports"
tag="$(printf %s "$dir" | md5sum | cut -c1-10)"; pg="idpr-live-ztpg-$tag"; zt="idpr-live-zt-$tag"
podman rm -f -v "$pg" "$zt" > /dev/null 2>&1 || true
podman run -d --rm --name "$pg" --network host --timeout "${ZT_TTL:-1800}" -e POSTGRES_PASSWORD="$(cat "$dir/pg.pw")" -e PGPORT="$pport" \
  "$pimg" -c listen_addresses=127.0.0.1 > /dev/null
for _ in $(seq 1 60); do podman exec "$pg" pg_isready -h 127.0.0.1 -p "$pport" > /dev/null 2>&1 && break; sleep 1; done
# the PAT file is written by ZITADEL (uid 1000 in the image) into a directory it may write
podman run -d --name "$zt" --network host --timeout "${ZT_TTL:-1800}" -v "$dir/pat:/pat:Z" \
  -e ZITADEL_DATABASE_POSTGRES_HOST=127.0.0.1 -e ZITADEL_DATABASE_POSTGRES_PORT="$pport" -e ZITADEL_DATABASE_POSTGRES_DATABASE=zitadel \
  -e ZITADEL_DATABASE_POSTGRES_USER_USERNAME=zitadel -e ZITADEL_DATABASE_POSTGRES_USER_PASSWORD="$(cat "$dir/pg.pw")" -e ZITADEL_DATABASE_POSTGRES_USER_SSL_MODE=disable \
  -e ZITADEL_DATABASE_POSTGRES_ADMIN_USERNAME=postgres -e ZITADEL_DATABASE_POSTGRES_ADMIN_PASSWORD="$(cat "$dir/pg.pw")" -e ZITADEL_DATABASE_POSTGRES_ADMIN_SSL_MODE=disable \
  -e ZITADEL_EXTERNALSECURE=false -e ZITADEL_EXTERNALDOMAIN=localhost -e ZITADEL_EXTERNALPORT="$zport" -e ZITADEL_PORT="$zport" \
  -e ZITADEL_DEFAULTINSTANCE_FEATURES_LOGINV2_REQUIRED=false \
  -e ZITADEL_FIRSTINSTANCE_ORG_NAME=AO -e ZITADEL_FIRSTINSTANCE_ORG_HUMAN_USERNAME=zadmin -e ZITADEL_FIRSTINSTANCE_ORG_HUMAN_PASSWORD="$(cat "$dir/zadmin.pw")Aa1!" \
  -e ZITADEL_FIRSTINSTANCE_ORG_HUMAN_PASSWORDCHANGEREQUIRED=false \
  -e ZITADEL_FIRSTINSTANCE_ORG_MACHINE_MACHINE_USERNAME=ao-idpr-manage -e ZITADEL_FIRSTINSTANCE_ORG_MACHINE_MACHINE_NAME="AO idpr management" \
  -e ZITADEL_FIRSTINSTANCE_ORG_MACHINE_PAT_EXPIRATIONDATE=2030-01-01T00:00:00Z -e ZITADEL_FIRSTINSTANCE_PATPATH=/pat/manage.pat \
  "$zimg" start-from-init --masterkey "$(cat "$dir/masterkey")" --tlsMode disabled > /dev/null
url="http://localhost:$zport"
for _ in $(seq 1 120); do curl -fsS -o /dev/null "$url/.well-known/openid-configuration" 2> /dev/null && test -s "$dir/pat/manage.pat" && break
  podman container exists "$zt" && [ "$(podman inspect -f '{{.State.Running}}' "$zt")" = true ] || break; sleep 2; done
curl -fsS -o /dev/null "$url/.well-known/openid-configuration" || { echo "ZITADEL did not come up at $url"; podman logs --tail 20 "$zt" 2>&1 | tail -8; exit 1; }
test -s "$dir/pat/manage.pat" || { echo "ZITADEL wrote no PAT"; exit 1; }
cp "$dir/pat/manage.pat" "$dir/manage.pat"; chmod 600 "$dir/manage.pat"
# the management API answers some seconds after the discovery document
for _ in $(seq 1 60); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $(cat "$dir/manage.pat")" "$url/management/v1/orgs/me")" = 200 ] && break; sleep 2
done
cat > "$dir/env" <<ENV
ZT_URL=$url
ZT_CTRS="$zt $pg"
ZT_DIR=$dir
ENV
ZT_URL="$url" ZT_DIR="$dir" python3 -I "$here/zt-setup.py"
echo "zitadel at $url ($zt, $pg)"
