#!/usr/bin/env bash

# Locally observed SSH ports are identification only, never permission to add an ACL.
wm_detect_ssh_ports() {
  local listeners socket_listen="" session_port=""
  listeners="$(ss -H -ltnp)" || return 1
  if [[ -n "${SSH_CONNECTION:-}" ]]; then
    read -r _ _ _ session_port <<< "$SSH_CONNECTION"
  fi
  if systemctl is-active --quiet ssh.socket; then
    socket_listen="$(systemctl show -p Listen --value ssh.socket)" || return 1
    [[ "$socket_listen" =~ :[0-9]+[[:space:]]+\(Stream\) ]] || return 1
  fi
  {
    awk '/\("(sshd|sshd-session)"/ { n=split($4,a,":"); print a[n] }' <<< "$listeners"
    awk '{ for (i=2; i<=NF; i++) if ($i=="(Stream)" && $(i-1) ~ /:[0-9]+$/) { n=split($(i-1),a,":"); print a[n] } }' <<< "$socket_listen"
    [[ -z "$session_port" ]] || printf '%s\n' "$session_port"
  } | awk 'NF && !seen[$0]++'
}


WM_EXIT_FIREWALL_TOOL="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/exit_firewall.py"

wm_firewall_port_valid() {
  [[ "$1" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$1 <= 65535 ))
}

wm_check_private_exit_firewall() {
  local phase="$1" rules="$2" listeners
  shift 2
  listeners="$(ss -H -ltnupe)" || wm_fail "Cannot inventory Exit listeners"
  printf '%s\n' "$listeners" |
    python3 "$WM_EXIT_FIREWALL_TOOL" listeners "$PANEL_PORT" "$@" ||
    wm_fail "Unexpected public Exit listener; no acceptance"
  local mode=rules
  if [[ "${WM_ENTRY_PRIVATE:-0}" == 1 ]]; then
    mode=entry
    [[ "$phase" != final ]] || phase=web443
  fi
  printf '%s\n' "$rules" |
    SSH_CONNECTION="${SSH_CONNECTION:-}" WM_EXIT_SOCKET_ROWS="$listeners" \
      WM_PRIVATE_ENTRY_DNS_IPS="${WM_PRIVATE_ENTRY_DNS_IPS:-}" \
      python3 "$WM_EXIT_FIREWALL_TOOL" "$mode" "$phase" "$PANEL_PORT" "$@" ||
    wm_fail "Private node UFW policy does not match allowed ingress"
}

wm_entry_forwarding_disabled() {
  local path
  for path in /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv4/conf/*/forwarding /proc/sys/net/ipv6/conf/*/forwarding; do
    [[ -r "$path" && "$(< "$path")" == 0 ]] || return 1
  done
}

wm_verify_private_entry_defaults() {
  local defaults="$1" config="${WM_UFW_DEFAULTS_FILE:-/etc/default/ufw}" policy tool chain output
  policy="$(grep -E '^[[:space:]]*DEFAULT_FORWARD_POLICY[[:space:]]*=' "$config")" || return 1
  [[ "$policy" =~ ^[[:space:]]*DEFAULT_FORWARD_POLICY[[:space:]]*=[[:space:]]*(DROP|\"DROP\")[[:space:]]*$ ]] || return 1
  if grep -Eq '^Default: deny \(incoming\), [^,]+ \(outgoing\), disabled \(routed\)$' <<< "$defaults"; then
    wm_entry_forwarding_disabled || return 1
  else
    grep -Eq '^Default: deny \(incoming\), [^,]+ \(outgoing\), deny \(routed\)$' <<< "$defaults" || return 1
  fi
  for tool in iptables ip6tables; do
    for chain in INPUT FORWARD; do
      output="$(LC_ALL=C "$tool" -S "$chain")" || return 1
      grep -Fxq -- "-P $chain DROP" <<< "$output" || return 1
    done
  done
}

wm_verify_firewall() {
  local phase="$1" rules defaults
  shift
  defaults="$(LC_ALL=C ufw status verbose)" || wm_fail "Cannot read UFW status"
  grep -qx 'Status: active' <<< "$defaults" ||
    wm_fail "UFW inactive; configure and verify the existing SSH ACL before installation"
  rules="$(LC_ALL=C ufw status numbered)" || wm_fail "Cannot read installed UFW rules"
  grep -qx 'Status: active' <<< "$rules" || wm_fail "UFW rules unavailable"
  if [[ "${WM_EXIT_PRIVATE:-0}" == 1 || "${WM_ENTRY_PRIVATE:-0}" == 1 ]]; then
    if [[ "${WM_ENTRY_PRIVATE:-0}" == 1 ]]; then
      wm_verify_private_entry_defaults "$defaults" ||
        wm_fail "Private Entry requires default-deny input and routed traffic"
    fi
    grep -Eq '^Default: deny \(incoming\),' <<< "$defaults" ||
      wm_fail "Private Exit requires default-deny incoming UFW"
    wm_check_private_exit_firewall "$phase" "$rules" "$@"
  elif [[ "$phase" == final ]]; then
    printf '%s\n' "$rules" |
      python3 "$WM_EXIT_FIREWALL_TOOL" legacy "$PANEL_PORT" ||
      wm_fail "Required legacy web/private-port UFW rules could not be read back"
  fi
}

wm_setup_firewall() {
  wm_info "Checking firewall without changing SSH ACLs"
  local raw port
  local -a ssh_ports=()
  raw="$(wm_detect_ssh_ports)" || wm_fail "Could not read SSH listeners"
  if [[ -n "$raw" ]]; then mapfile -t ssh_ports <<< "$raw"; fi
  wm_firewall_port_valid "${PANEL_PORT:-}" || wm_fail "Invalid 3X-UI panel port"
  case "$PANEL_PORT" in 80|443|2096) wm_fail "3X-UI panel port conflicts with a service port";; esac
  for port in "${ssh_ports[@]}"; do
    wm_firewall_port_valid "$port" || wm_fail "Invalid SSH listen port"
    [[ "$port" != "$PANEL_PORT" && "$port" != 2096 && "$port" != 80 && "$port" != 443 ]] ||
      wm_fail "SSH conflicts with an installer service port; firewall unchanged"
  done
  grep -Eq '^[[:space:]]*IPV6[[:space:]]*=[[:space:]]*yes[[:space:]]*$' "${WM_UFW_DEFAULTS_FILE:-/etc/default/ufw}" ||
    wm_fail "Cannot enforce both address families: UFW IPv6 must already be enabled"
  wm_verify_firewall before "${ssh_ports[@]}"
  # Do not enable/reset UFW or add any SSH allow: local sshd and an open
  # session are not authorization to create a wider management ACL.
  for port in "$PANEL_PORT" 2096; do
    LC_ALL=C ufw insert 1 deny "$port/tcp" >/dev/null || wm_fail "UFW could not deny a private TCP port"
  done
  if [[ "${WM_ENTRY_PRIVATE:-0}" == 1 ]]; then
    wm_verify_firewall fenced "${ssh_ports[@]}"
  else
    for port in 80 443; do
      LC_ALL=C ufw allow "$port/tcp" >/dev/null || wm_fail "UFW could not allow TCP $port"
    done
    wm_verify_firewall final "${ssh_ports[@]}"
  fi
  WM_FIREWALL_SSH_PORTS=("${ssh_ports[@]}")
  wm_info "UFW inventory checked; SSH ACL unchanged"
}

wm_private_entry_prepackage_firewall() {
  local raw
  local -a ssh=()
  command -v ufw >/dev/null || wm_fail "Private Entry requires preconfigured UFW before installing nginx"
  raw="$(wm_detect_ssh_ports)" || wm_fail "Could not read SSH listeners before package installation"
  [[ -z "$raw" ]] || mapfile -t ssh <<< "$raw"
  grep -Eq '^[[:space:]]*IPV6[[:space:]]*=[[:space:]]*yes[[:space:]]*$' "${WM_UFW_DEFAULTS_FILE:-/etc/default/ufw}" ||
    wm_fail "Private Entry requires UFW IPv6 before package installation"
  wm_verify_firewall before "${ssh[@]}"
}

wm_private_entry_owned_allow_count() {
  local rules
  rules="$(LC_ALL=C ufw status numbered)" || return 1
  printf '%s\n' "$rules" | python3 "$WM_EXIT_FIREWALL_TOOL" entry-owned-allow "$@"
}

wm_rollback_private_entry_publish() {
  local port="$1" target count rules failed=0
  shift
  for target in "$@"; do
    local -a scope=("$port") command=("$port/tcp")
    if [[ -n "$target" ]]; then
      scope+=("$target")
      command=(in proto tcp to "$target" port "$port")
    fi
    if ! count="$(wm_private_entry_owned_allow_count "${scope[@]}")"; then
      failed=1
      continue
    fi
    if [[ "$count" != 0 ]]; then
      # Pre-admission proved this exact approval absent; read-back now identifies it.
      if ! LC_ALL=C ufw --force delete allow "${command[@]}" >/dev/null; then
        wm_warn "UFW deletion needs read-back after rollback"
      fi
      if ! count="$(wm_private_entry_owned_allow_count "${scope[@]}")" || [[ "$count" != 0 ]]; then
        failed=1
      fi
    fi
  done
  if ! rules="$(LC_ALL=C ufw status numbered)" ||
     ! printf '%s\n' "$rules" | python3 "$WM_EXIT_FIREWALL_TOOL" entry-web-closed "$port"; then
    failed=1
  fi
  if (( failed )); then
    wm_fail "Private Entry publication outcome is unresolved; close its provider ingress and reconcile UFW before retry"
  fi
  wm_fail "Private Entry publication failed; newly added web approvals are absent after rollback"
}

wm_publish_private_entry_port() {
  local port="$1"
  local address previous
  local -a attempted=()
  case "$port" in 80|443) ;; *) wm_fail "Invalid private Entry publish port";; esac
  nginx -t || wm_fail "Refusing to publish invalid private Entry nginx configuration"
  systemctl is-active --quiet nginx || wm_fail "Refusing to publish inactive private Entry nginx"
  if [[ "$port" == 443 ]]; then
    # Freeze the visible vhost and verify the include from the actual nginx parse.
    wm_private_entry_repair_guard "$WM_STATE_DIR" /etc/nginx/sites-available/wavemesh-node.conf &&
      wm_private_entry_repair_effective "$WM_STATE_DIR" /etc/nginx/sites-available/wavemesh-node.conf \
        /etc/nginx/sites-enabled/wavemesh-node.conf /etc/nginx/wavemesh-managed-locations.conf ||
      wm_fail "Private Entry effective vhost verification failed"
    wm_xui_port_is_loopback "$PANEL_PORT" || wm_fail "Refusing to publish Entry with a non-loopback panel"
    wm_xui_local_ready || wm_fail "Refusing to publish Entry with incomplete local management"
  fi
  if [[ "$port" == 80 ]]; then
    wm_verify_firewall pre80 "${WM_FIREWALL_SSH_PORTS[@]}"
    attempted+=("")
    LC_ALL=C ufw allow 80/tcp >/dev/null || wm_rollback_private_entry_publish 80 "${attempted[@]}"
  else
    previous="${WM_PRIVATE_ENTRY_DNS_IPS:-}"
    wm_validate_dns
    [[ -n "$previous" && "$previous" == "$WM_PRIVATE_ENTRY_DNS_IPS" ]] ||
      wm_fail "Private Entry DNS changed during install; HTTPS remains closed"
    wm_verify_firewall pre443 "${WM_FIREWALL_SSH_PORTS[@]}"
    while IFS= read -r address; do
      [[ -n "$address" ]] || continue
      attempted+=("$address")
      LC_ALL=C ufw allow in proto tcp to "$address" port 443 >/dev/null ||
        wm_rollback_private_entry_publish 443 "${attempted[@]}"
    done <<< "$WM_PRIVATE_ENTRY_DNS_IPS"
  fi
  if ! (wm_verify_firewall "web$port" "${WM_FIREWALL_SSH_PORTS[@]}"); then
    wm_rollback_private_entry_publish "$port" "${attempted[@]}"
  fi
}

wm_check_provider_ports_hint() {
  wm_info "If HTTPS/SSL fails, check provider firewall: open TCP 80 and TCP 443 in VPS control panel."
}
