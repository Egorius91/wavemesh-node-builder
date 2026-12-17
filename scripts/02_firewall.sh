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
  printf '%s\n' "$rules" |
    SSH_CONNECTION="${SSH_CONNECTION:-}" WM_EXIT_SOCKET_ROWS="$listeners" \
      python3 "$WM_EXIT_FIREWALL_TOOL" rules "$phase" "$PANEL_PORT" "$@" ||
    wm_fail "Private Exit UFW policy does not match allowed ingress"
}

wm_verify_firewall() {
  local phase="$1" rules defaults
  shift
  defaults="$(LC_ALL=C ufw status verbose)" || wm_fail "Cannot read UFW status"
  grep -qx 'Status: active' <<< "$defaults" ||
    wm_fail "UFW inactive; configure and verify the existing SSH ACL before installation"
  rules="$(LC_ALL=C ufw status numbered)" || wm_fail "Cannot read installed UFW rules"
  grep -qx 'Status: active' <<< "$rules" || wm_fail "UFW rules unavailable"
  if [[ "${WM_EXIT_PRIVATE:-0}" == 1 ]]; then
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
  for port in 80 443; do
    LC_ALL=C ufw allow "$port/tcp" >/dev/null || wm_fail "UFW could not allow TCP $port"
  done
  for port in "$PANEL_PORT" 2096; do
    LC_ALL=C ufw insert 1 deny "$port/tcp" >/dev/null || wm_fail "UFW could not deny a private TCP port"
  done
  wm_verify_firewall final "${ssh_ports[@]}"
  WM_FIREWALL_SSH_PORTS=("${ssh_ports[@]}")
  wm_info "UFW inventory checked; SSH ACL unchanged"
}

wm_check_provider_ports_hint() {
  wm_info "If HTTPS/SSL fails, check provider firewall: open TCP 80 and TCP 443 in VPS control panel."
}
