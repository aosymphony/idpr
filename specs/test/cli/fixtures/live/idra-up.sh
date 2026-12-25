#!/usr/bin/env bash
# idra-up.sh DIR — idra (op/idra, AO's fork of Rauthy) for idpr's live scenarios: the
# `rauthy` binary built from op/idra (RAUTHY_BIN, else `rauthy` on PATH, else the
# checkout's target/{release,debug}/rauthy), a single node with its embedded Hiqlite
# store under DIR, plain http on an acquired loopback port. Bootstrapped from DIR/bootstrap
# (written here): AO's command-line client `ao-cli` (public: the device grant and the
# code with PKCE to the loopback), the roles and groups AO maps, the user anna
# (ao-users); with IDRA_API_KEY=1 an API key for idpr's management account (DIR/api.key). Writes DIR/env (IDRA_URL, IDRA_PID). Exit 77 (SKIP) without the binary. Stopped by
# idra-down.sh DIR, else by its watchdog (DIR gone, or IDRA_TTL seconds).
set -euo pipefail
dir="$1"; here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bin="${RAUTHY_BIN:-}"
[ -n "$bin" ] || bin="$(command -v rauthy 2> /dev/null || true)"
if [ -z "$bin" ]; then
  for c in "$here/../../../../../../idra/target/release/rauthy" "$here/../../../../../../idra/target/debug/rauthy"; do [ -x "$c" ] && bin="$c" && break; done
fi
[ -n "$bin" ] && [ -x "$bin" ] || { echo "SKIP: no rauthy binary (build op/idra: cargo build -p rauthy; or RAUTHY_BIN=…)"; exit 77; }
mkdir -p "$dir/bootstrap" "$dir/data"; chmod 700 "$dir"
secret() { od -An -tx1 -N 16 /dev/urandom | tr -d ' \n'; }
secret > "$dir/anna.pw"; secret > "$dir/admin.pw"; chmod 600 "$dir"/*.pw
# ports for programs that take no port 0: acquired (free, below the kernel's ephemeral range, claimed)
ports=$(aoex util acquire port --count 3) || exit 1
read -r port raft api <<<"$ports"
redirect="${IDRA_CLI_REDIRECT:-http://127.0.0.1:8975/callback}"
python3 - "$dir" "$redirect" <<'PY'
import json, sys
d, redirect = sys.argv[1], sys.argv[2]
pw = open(f"{d}/anna.pw").read().strip()
j = lambda n, v: open(f"{d}/bootstrap/{n}.json", "w").write(json.dumps(v, indent=2))
j("roles", [{"name": r} for r in ("ao-admin", "ao-operator", "ao-approver", "ao-viewer")])
j("groups", [{"name": g} for g in ("ao-users", "ao-platform-admin")])
j("clients", [{"id": "ao-cli", "name": "AO command line", "secret": None, "redirect_uris": [redirect], "enabled": True,
               "flows_enabled": ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"],
               "access_token_alg": "EdDSA", "id_token_alg": "EdDSA", "auth_code_lifetime": 300, "access_token_lifetime": 900,
               "scopes": ["openid", "profile", "email", "groups"], "default_scopes": ["openid", "profile", "email", "groups"],
               "challenges": ["S256"], "force_mfa": False}])
j("users", [{"email": "anna@example.org", "preferred_username": "anna", "given_name": "Anna", "family_name": "Example", "language": "en",
             "password": {"Plain": pw}, "roles": ["ao-viewer"], "groups": ["ao-users"], "enabled": True, "email_verified": True}])
PY
# IDRA_API_KEY=1: an API key for idpr's management account, limited to AO's footprint — the access
# groups Clients, Roles, Groups (read, create, update) and Secrets (read): DIR/api.key holds it as
# idra takes it (`<name>\$<secret>`, 0600)
apikey=""
if [ "${IDRA_API_KEY:-0}" = 1 ]; then
  ksecret="$(secret)$(secret)"
  kjson='{"name":"ao-idpr","exp":null,"access":[{"group":"Clients","access_rights":["read","create","update"]},{"group":"Roles","access_rights":["read","create","update"]},{"group":"Groups","access_rights":["read","create","update"]},{"group":"Secrets","access_rights":["read"]}]}'
  apikey="api_key = '$(printf %s "$kjson" | base64 | tr -d '\n')'
api_key_secret = '$ksecret'"
  ( umask 077; printf '%s$%s\n' ao-idpr "$ksecret" > "$dir/api.key" )
fi
cat > "$dir/config.toml" <<TOML
[bootstrap]
admin_email = 'admin@example.org'
password_plain = '$(cat "$dir/admin.pw")'
bootstrap_dir = '$dir/bootstrap'
$apikey
[cluster]
node_id = 1
nodes = ["1 127.0.0.1:$raft 127.0.0.1:$api"]
data_dir = '$dir/data'
secret_raft = '$(secret)$(secret)'
secret_api = '$(secret)$(secret)'
[encryption]
keys = ['idprlive/$(head -c 32 /dev/urandom | base64 | tr -d '\n')']
key_active = 'idprlive'
[server]
port_http = $port
scheme = 'http'
pub_url = 'localhost:$port'
http_workers = 1
metrics_enable = false
swagger_ui_enable = false
[pow]
difficulty = 10
[webauthn]
rp_id = 'localhost'
rp_origin = 'http://localhost:$port'
[access]
password_reset_cookie_binding = false
TOML
chmod 600 "$dir/config.toml"
# (the PID is rauthy's own: the session's shell writes its PID and becomes rauthy — the PID of a
# backgrounded `cd && setsid …` list is its subshell's, and stopping that leaves rauthy running)
rm -f "$dir/pid"
( cd "$dir" && setsid sh -c 'echo $$ > "$2/pid"; exec "$1" serve -c "$2/config.toml"' idra "$bin" "$dir" > "$dir/rauthy.log" 2>&1 < /dev/null & )
for _ in $(seq 1 300); do [ -s "$dir/pid" ] && break; sleep 0.1; done
pid=$(cat "$dir/pid")
# THE SCENARIO STOPS WHAT IT STARTS: idra-down.sh (by this PID) ends every task's failure path and the
# last task; a watchdog stops idra as well when DIR is gone (the case's scratch removed) or after
# IDRA_TTL seconds (default 1800, beyond the runner's case timeout) — a killed runner leaves no idra
setsid bash -c 'pid=$1 dir=$2 ttl=$3; end=$(( $(date +%s) + ttl ));
  while kill -0 "$pid" 2> /dev/null; do
    if [ ! -d "$dir" ] || [ "$(date +%s)" -ge "$end" ]; then kill "$pid" 2> /dev/null; exit 0; fi; sleep 5
  done' idra-watchdog "$pid" "$dir" "${IDRA_TTL:-1800}" > /dev/null 2>&1 < /dev/null &
url="http://localhost:$port/auth/v1"
for _ in $(seq 1 300); do curl -fsS -o /dev/null "$url/.well-known/openid-configuration" 2> /dev/null && break; sleep 1; done
curl -fsS -o /dev/null "$url/.well-known/openid-configuration" || { echo "idra did not come up at $url"; tail -15 "$dir/rauthy.log"; kill "$pid" 2> /dev/null; exit 1; }
cat > "$dir/env" <<ENV
IDRA_URL=$url
IDRA_PID=$pid
IDRA_DIR=$dir
ENV
echo "idra (rauthy $("$bin" --version | awk '{print $2}')) at $url"
