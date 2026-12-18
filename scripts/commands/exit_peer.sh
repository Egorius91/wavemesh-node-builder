#!/usr/bin/env bash

wm_require_exit_role() { [[ "$NODE_ROLE" == "exit" ]] || wm_fail "This command requires an exit node"; }

wm_exit_peer_create() {
  local entry_id="" entry_ip="" display_name="" output="" output_dir transaction port path uuid tag clients desired inbound_id published_id candidate manifest admission
  while [[ $# -gt 0 ]]; do case "$1" in
    --entry-id) entry_id="${2:-}"; shift 2;; --entry-ip) entry_ip="${2:-}"; shift 2;; --display-name) display_name="${2:-}"; shift 2;; --output) output="${2:-}"; shift 2;; *) wm_fail "Unknown exit peer create option: $1";; esac; done
  [[ -n "$entry_id" && -n "$display_name" && -n "$output" ]] || wm_fail "Usage: wavemesh exit peer create --entry-id ID [--entry-ip IP] --display-name TEXT --output FILE"
  output_dir="$(dirname "$output")"; [[ -d "$output_dir" && -w "$output_dir" ]] || wm_fail "Manifest output directory is not writable: $output_dir"
  [[ ! -e "$output" && ! -L "$output" ]] || wm_fail "Refusing to overwrite existing manifest: $output"
  wm_lock_mutation "exit-peer-create"; wm_load_config; wm_require_exit_role; wm_transaction_begin "exit-peer-create" exit-peer-add-v1; transaction="$WM_ACTIVE_TRANSACTION"
  admission="$(dirname "$WM_EXIT_PEER_TOOL")/exit_peer_admission.py"
  port="$(wm_random_port 22000 28999)"; path="/relay/$(wm_random_alnum 18)/"; uuid="$(cat /proc/sys/kernel/random/uuid)"; tag="wm-relay-${entry_id}"
  clients="$transaction/clients.json"; desired="$transaction/inbound.json"; candidate="$transaction/config.candidate.json"; manifest="$transaction/manifest.secret.json"
  UUID="$uuid" TAG="$tag" python3 - <<'PY' > "$clients"
import json,os
print(json.dumps([{"id":os.environ["UUID"],"email":os.environ["TAG"],"enable":True,"flow":"","limitIp":0,"totalGB":0,"expiryTime":0,"tgId":0,"subId":""}]))
PY
  python3 "$WM_INBOUND_TOOL" build --tag "$tag" --remark="--!${tag}" --port "$port" --path "$path" --host "$DOMAIN" --clients "$clients" --output "$desired"
  # Validate the candidate and stock renderer in private transaction storage
  # before committing the one allowed panel mutation. Zero is preview-only.
  python3 "$WM_EXIT_PEER_TOOL" create --config "$WM_CONFIG_JSON" --candidate "$candidate" --manifest "$manifest" --entry-id "$entry_id" --entry-ip "$entry_ip" --display-name "$display_name" --path "$path" --uuid "$uuid" --port "$port" --inbound-id 0 2>/dev/null ||
    wm_fail "Exit peer candidate rejected before dispatch"
  python3 "$WM_NGINX_RENDERER" --config "$candidate" --output "$transaction/nginx.preview.conf" 2>/dev/null ||
    wm_fail "Exit peer candidate renderer rejected before dispatch"
  wm_xui_request_success GET /panel/api/inbounds/list none > "$transaction/relay.inventory.before.json" ||
    wm_fail "Exit peer panel inventory unavailable"
  nginx -T > "$transaction/relay.nginx.before.txt" 2>/dev/null ||
    wm_fail "Exit peer nginx inventory unavailable"
  ss -H -ltnu > "$transaction/relay.sockets.txt" 2>/dev/null ||
    wm_fail "Exit peer socket inventory unavailable"
  python3 "$admission" preflight "$WM_CONFIG_JSON" "$desired" "$transaction/relay.inventory.before.json" "$entry_id" "$transaction/relay.nginx.before.txt" "$transaction/relay.sockets.txt" ||
    wm_fail "Exit peer stopped before dispatch"
  wm_xui_request_success GET /panel/api/inbounds/list none > "$transaction/relay.inventory.final.json" ||
    wm_fail "Exit peer panel recheck unavailable"
  ss -H -ltnu > "$transaction/relay.sockets.txt" 2>/dev/null ||
    wm_fail "Exit peer socket recheck unavailable"
  nginx -T > "$transaction/relay.nginx.final.txt" 2>/dev/null ||
    wm_fail "Exit peer nginx recheck unavailable"
  cmp -s "$transaction/relay.nginx.before.txt" "$transaction/relay.nginx.final.txt" &&
    cmp -s "$WM_CONFIG_JSON" "$transaction/config.before.json" &&
    python3 "$admission" recheck "$WM_CONFIG_JSON" "$desired" "$transaction/relay.inventory.final.json" "$entry_id" "$transaction/relay.inventory.before.json" "$transaction/relay.sockets.txt" ||
    wm_fail "Exit peer inventory drift; no dispatch"
  [[ ! -e "$output" && ! -L "$output" ]] || wm_fail "Exit peer output already exists"
  local add_body
  add_body="$(cat "$desired")" || wm_fail "Exit peer payload unavailable"
  python3 "$admission" fence "$transaction" || wm_fail "Could not persist Exit peer dispatch fence"
  # Do not call reconcile here. No update, retry or generic rollback is safe.
  wm_xui_request_success POST /panel/api/inbounds/add json "$add_body" >/dev/null ||
    wm_fail "Exit peer add outcome unknown; reconcile without repeating"
  wm_xui_request_success GET /panel/api/inbounds/list none > "$transaction/relay.inventory.after.json" ||
    wm_fail "Exit peer read-back unavailable; reconcile without repeating"
  inbound_id="$(python3 "$admission" verify "$desired" "$transaction/relay.inventory.final.json" "$transaction/relay.inventory.after.json")" ||
    wm_fail "Exit peer read-back mismatch; reconcile without repeating"
  cmp -s "$WM_CONFIG_JSON" "$transaction/config.before.json" ||
    wm_fail "Exit peer configuration changed after dispatch; reconcile without repeating"
  python3 "$WM_EXIT_PEER_TOOL" create --config "$WM_CONFIG_JSON" --candidate "$candidate" --manifest "$manifest" --entry-id "$entry_id" --entry-ip "$entry_ip" --display-name "$display_name" --path "$path" --uuid "$uuid" --port "$port" --inbound-id "$inbound_id" 2>/dev/null || wm_fail "Could not build relay peer desired state"
  wm_nginx_apply_desired "$candidate" "$transaction" 2>/dev/null || wm_fail "Exit peer nginx publication failed; reconcile without repeating"
  # Keep the second read-back close to configuration/manifest publication.
  # This is detection only: panel writers do not take the Builder flock.
  wm_xui_request_success GET /panel/api/inbounds/list none > "$transaction/relay.inventory.publish.json" ||
    wm_fail "Exit peer final read-back unavailable; reconcile without repeating"
  published_id="$(python3 "$admission" verify "$desired" "$transaction/relay.inventory.final.json" "$transaction/relay.inventory.publish.json")" ||
    wm_fail "Exit peer final read-back mismatch; reconcile without repeating"
  [[ "$published_id" == "$inbound_id" ]] &&
    cmp -s "$WM_CONFIG_JSON" "$transaction/config.before.json" ||
    wm_fail "Exit peer changed before manifest publication; reconcile without repeating"
  wm_atomic_install_json "$candidate" "$WM_CONFIG_JSON" || wm_fail "Could not publish Exit peer configuration"
  wm_export_config_env_from_json || wm_fail "Could not refresh Exit peer configuration environment"
  python3 "$admission" publish-manifest "$manifest" "$output" || wm_fail "Exit peer manifest publication uncertain; reconcile without repeating"
  wm_transaction_commit "$transaction" || wm_fail "Could not finalize Exit peer transaction"
  rm -f -- "$transaction"/relay.inventory.{before,final,after,publish}.json "$transaction"/relay.nginx.{before,final}.txt "$transaction/relay.sockets.txt" "$transaction/nginx.preview.conf" || wm_warn "Could not clear private Exit peer working files"
  wm_success "Relay peer created: ${entry_id}"; wm_success "Join manifest written: ${output}"; wm_info "Manifest contains secrets and was not printed"
}

wm_exit_peer_list() {
  wm_load_config; wm_require_exit_role
  python3 - "$WM_CONFIG_JSON" <<'PY'
import json,sys
cfg=json.load(open(sys.argv[1],encoding="utf-8")); peers=cfg.get("relay_peers",[])
if not peers: print("No relay peers")
for p in peers: print(f"{p['id']}\t{'enabled' if p.get('enabled',True) else 'disabled'}\t{p.get('display_name','')}\t127.0.0.1:{p['inbound']['local_port']}")
PY
}

wm_exit_peer_remove() {
  local entry_id="" transaction candidate inbound_id
  while [[ $# -gt 0 ]]; do case "$1" in --entry-id) entry_id="${2:-}"; shift 2;; *) wm_fail "Unknown exit peer remove option: $1";; esac; done
  [[ -n "$entry_id" ]] || wm_fail "Usage: wavemesh exit peer remove --entry-id ID"
  wm_lock_mutation "exit-peer-remove"; wm_load_config; wm_require_exit_role; wm_transaction_begin "exit-peer-remove"; transaction="$WM_ACTIVE_TRANSACTION"; candidate="$transaction/config.candidate.json"
  inbound_id="$(python3 "$WM_EXIT_PEER_TOOL" remove --config "$WM_CONFIG_JSON" --candidate "$candidate" --entry-id "$entry_id")" || wm_fail "Could not build peer removal"
  wm_nginx_apply_desired "$candidate" "$transaction" || wm_fail "nginx rejected peer removal"
  wm_inbound_delete "$inbound_id" || wm_fail "Could not delete relay inbound; transaction will be rolled back"
  wm_atomic_install_json "$candidate" "$WM_CONFIG_JSON"; wm_export_config_env_from_json; wm_transaction_commit "$transaction"
  wm_success "Relay peer removed: ${entry_id}"
}

wm_exit_peer_command() { case "${1:-}" in create) shift; wm_exit_peer_create "$@";; list) shift; wm_exit_peer_list "$@";; remove) shift; wm_exit_peer_remove "$@";; *) wm_fail "Usage: wavemesh exit peer create|list|remove";; esac; }
