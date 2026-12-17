#!/usr/bin/env bash

# No rendering or configuration writes in the reload-only repair path.
wm_private_entry_repair_guard() {
  local state="$1" vhost="$2" marker receipt actual expected
  marker="$state/entry-private-ingress"
  receipt="$state/entry-private-vhost.sha256"
  [[ -e "$marker" || -L "$marker" ]] || return 0
  [[ -f "$marker" && ! -L "$marker" && -f "$receipt" && ! -L "$receipt" &&
     -f "$vhost" && ! -L "$vhost" ]] || return 1
  IFS= read -r expected < "$receipt" || return 1
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || return 1
  actual="$(sha256sum < "$vhost")" || return 1
  [[ "${actual%% *}" == "$expected" ]]
}

wm_private_entry_repair_effective() {
  local state="$1" vhost="$2" enabled="$3" managed="$4" lib
  local marker="$state/entry-private-ingress"
  [[ -e "$marker" || -L "$marker" ]] || return 0
  [[ -L "$enabled" && "$(readlink -f -- "$enabled")" == "$vhost" &&
    -f "$managed" && ! -L "$managed" && -f "$state/config.json" && ! -L "$state/config.json" ]] || return 1
  lib="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" || return 1
  # The effective dump may contain private route names; never print it.
  nginx -T 2>/dev/null | python3 -B "$lib/private_entry_vhost.py" \
    "$state/config.json" "$vhost" "$enabled" "$managed"
}
