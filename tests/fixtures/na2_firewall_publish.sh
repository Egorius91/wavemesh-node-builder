#!/usr/bin/env bash
# Exercise the installer's shell functions with UFW, nginx and systemd fixtures.
set -Eeuo pipefail
export PATH="/usr/bin:$PATH"
source scripts/02_firewall.sh

wm_info() { :; }
wm_warn() { printf 'WARN %s\n' "$*"; }
wm_fail() { printf 'STOP %s\n' "$*"; exit 42; }
systemctl() { [[ "$*" == 'is-active --quiet nginx' ]]; }
nginx() { [[ "$*" == '-t' ]]; }
wm_private_entry_repair_guard() { :; }
wm_private_entry_repair_effective() { :; }
wm_xui_port_is_loopback() { [[ "$1" == "$PANEL_PORT" ]]; }
wm_xui_local_ready() { :; }
wm_validate_dns() { :; }
wm_entry_forwarding_disabled() { [[ "$SCENARIO" != 'forwarding-on' ]]; }
python3() {
  if [[ -x '/c/Python314/python.exe' ]]; then
    local script="$1"
    shift
    '/c/Python314/python.exe' -B "$(cygpath -aw "$script")" "$@"
  else
    command python3 -B "$@"
  fi
}

SCENARIO="$1"
WM_ENTRY_PRIVATE=1
WM_STATE_DIR='/fixture/state'
PANEL_PORT=48920
SSH_CONNECTION='192.0.2.10 11500 198.51.100.10 22'
WM_PRIVATE_ENTRY_DNS_IPS=$'198.51.100.10\n2001:db8::1'
ROUTED="${2:-disabled}"
STAGE=0
FIXTURE="$(mktemp -d)"
trap 'rm -f -- "$FIXTURE/defaults" "$FIXTURE/rules" "$FIXTURE/writes"; rmdir -- "$FIXTURE"' EXIT
WM_UFW_DEFAULTS_FILE="$FIXTURE/defaults"
STATE="$FIXTURE/rules"
WRITES="$FIXTURE/writes"
printf 'IPV6=yes\nDEFAULT_FORWARD_POLICY="DROP"\n' > "$WM_UFW_DEFAULTS_FILE"
: > "$WRITES"
printf '%s\n' 'Status: active' '[1] 22/tcp ALLOW IN 192.0.2.10' > "$STATE"

iptables() {
  [[ "$1" == '-S' && "$2" =~ ^(INPUT|FORWARD)$ ]] || return 3
  printf -- '-P %s DROP\n' "$2"
}
ip6tables() {
  if [[ "$SCENARIO" == 'forward-policy' && "$2" == FORWARD ]]; then
    printf -- '-P FORWARD ACCEPT\n'
  else
    iptables "$@"
  fi
}

ss() {
  if [[ "$*" == '-H -ltnp' ]]; then
    printf '%s\n' 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=22,fd=3))'
    return 0
  fi
  printf '%s\n' 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=22,fd=3))'
  local host port
  for host in '0.0.0.0' '[::]'; do
    for port in 80 443; do
      (( port <= STAGE )) || continue
      if [[ "$SCENARIO" == 'post-readback-failed' && "$host" == '[::]' && "$port" == 443 ]] &&
         grep -q '^ADD_443_V6$' "$WRITES"; then
        continue
      fi
      printf 'tcp LISTEN 0 128 %s:%s *:* users:(("nginx",pid=20,fd=5))\n' "$host" "$port"
    done
  done
}

ufw() {
  case "$*" in
    'status verbose') printf 'Status: active\nDefault: deny (incoming), allow (outgoing), %s (routed)\n' "$ROUTED" ;;
    'status numbered')
      if [[ "$SCENARIO" == 'unknown-status' ]] && grep -q '^ADD_443_V6$' "$WRITES"; then return 7; fi
      cat "$STATE"
      ;;
    'insert 1 deny 48920/tcp'|'insert 1 deny 2096/tcp')
      printf '[2] %s DENY IN Anywhere\n[3] %s (v6) DENY IN Anywhere (v6)\n' "$4" "$4" >> "$STATE"
      ;;
    'allow 80/tcp')
      printf 'ADD_80\n' >> "$WRITES"
      printf '[4] 80/tcp ALLOW IN Anywhere\n[5] 80/tcp (v6) ALLOW IN Anywhere (v6)\n' >> "$STATE"
      ;;
    'allow in proto tcp to 198.51.100.10 port 443')
      printf 'ADD_443_V4\n' >> "$WRITES"
      printf '[6] 198.51.100.10/32 443/tcp ALLOW IN Anywhere\n' >> "$STATE"
      ;;
    'allow in proto tcp to 2001:db8::1 port 443')
      printf 'ADD_443_V6\n' >> "$WRITES"
      printf '[7] 2001:db8::1 443/tcp ALLOW IN Anywhere (v6)\n' >> "$STATE"
      [[ "$SCENARIO" != 'lost-reply' && "$SCENARIO" != 'unknown-status' ]]
      ;;
    '--force delete allow in proto tcp to 198.51.100.10 port 443')
      printf 'DEL_443_V4\n' >> "$WRITES"
      sed -i '/198\.51\.100\.10\/32 443\/tcp ALLOW IN/d' "$STATE"
      ;;
    '--force delete allow in proto tcp to 2001:db8::1 port 443')
      printf 'DEL_443_V6\n' >> "$WRITES"
      sed -i '/2001:db8::1 443\/tcp ALLOW IN/d' "$STATE"
      ;;
    *) printf 'Unexpected fixture command %s\n' "$*" >&2; return 3 ;;
  esac
}

case "$SCENARIO" in
  forwarding-on|forward-policy)
    if (wm_private_entry_prepackage_firewall); then exit 1; fi
    [[ ! -s "$WRITES" ]]
    printf 'SHELL_BLOCKED_BEFORE_WRITES\n'
    exit 0
    ;;
esac

if [[ "$SCENARIO" == 'prepackage-early80' ]]; then
  printf '[0] 80/tcp ALLOW IN Anywhere\n' >> "$STATE"
  if (wm_private_entry_prepackage_firewall); then exit 1; fi
  [[ ! -s "$WRITES" ]]
  printf 'SHELL_BLOCKED_BEFORE_PACKAGES\n'
  exit 0
fi
wm_private_entry_prepackage_firewall
if [[ "$SCENARIO" == 'apt-nginx-listening' ]]; then STAGE=80; fi
wm_setup_firewall
STAGE=80
if [[ "$SCENARIO" == 'early80' ]]; then
  printf '[0] 80/tcp ALLOW IN Anywhere\n' >> "$STATE"
  if (wm_publish_private_entry_port 80); then exit 1; fi
  [[ ! -s "$WRITES" ]]
  printf 'SHELL_BLOCKED_EARLY_80\n'
  exit 0
fi
wm_publish_private_entry_port 80
printf 'SHELL_WEB80_PASS\n'
STAGE=443

case "$SCENARIO" in
  phases|apt-nginx-listening)
    wm_publish_private_entry_port 443
    printf 'SHELL_WEB443_PASS\n'
    ;;
  denied443)
    printf '[0] 443/tcp REJECT IN Anywhere\n' >> "$STATE"
    if (wm_publish_private_entry_port 443); then exit 1; fi
    ! grep -q '^ADD_443_' "$WRITES"
    grep -q '443/tcp REJECT IN Anywhere' "$STATE"
    printf 'SHELL_PRESERVED_EXISTING_REJECT\n'
    ;;
  lost-reply|post-readback-failed)
    if (wm_publish_private_entry_port 443); then exit 1; fi
    ! grep -q '443/tcp ALLOW IN' "$STATE"
    grep -q '^DEL_443_V4$' "$WRITES"
    grep -q '^DEL_443_V6$' "$WRITES"
    grep -q '^\[1\] 22/tcp ALLOW IN 192.0.2.10$' "$STATE"
    grep -q '80/tcp ALLOW IN Anywhere$' "$STATE"
    printf 'SHELL_ROLLBACK_HTTPS_ONLY\n'
    ;;
  unknown-status)
    if (wm_publish_private_entry_port 443); then exit 1; fi
    ! grep -q '^DEL_443_' "$WRITES"
    printf 'SHELL_STOPPED_UNKNOWN_WITHOUT_BLIND_DELETE\n'
    ;;
  *) exit 2 ;;
esac
