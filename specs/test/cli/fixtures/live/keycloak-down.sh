#!/usr/bin/env bash
# keycloak-down.sh DIR — remove the live scenario's Keycloak (its name is in DIR/env).
dir="$1"; ctr=$(sed -n 's/^KC_CTR=//p' "$dir/env" 2> /dev/null)
[ -n "$ctr" ] && podman rm -f -v "$ctr" > /dev/null 2>&1; exit 0
