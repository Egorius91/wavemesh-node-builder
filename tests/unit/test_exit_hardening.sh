#!/usr/bin/env bash
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$repo/scripts/02_firewall.sh"
source "$repo/scripts/05_nginx_ssl.sh"
source "$repo/scripts/06_3xui.sh"
tmp="$(mktemp -d)"
trap 'rm -f -- "$tmp"/{ufw,commands,result,old-panel,repair.json,repaired.conf,repair-check}; rm -f -- "$tmp/state/exit-private-ingress"; rmdir -- "$tmp/state" "$tmp" 2>/dev/null || true' EXIT
WM_UFW_DEFAULTS_FILE="$tmp/ufw"
PANEL_PORT=48901
NODE_ROLE=exit
WM_STATE_DIR="$tmp/state"
WM_CONFIG_JSON="$WM_STATE_DIR/config.json"
printf 'IPV6=yes\n' > "$WM_UFW_DEFAULTS_FILE"
wm_info(){ printf '%s\n' "$*"; }
wm_fail(){ printf '%s\n' "$*" >&2; exit 1; }
python3(){
  if [[ -n "${TEST_PYTHON:-}" ]]; then
    "$TEST_PYTHON" -B "$@"
  else
    command python3 -B "$@"
  fi
}
ss(){
  if [[ " $* " == *' -ltnp '* ]]; then
    printf '%s\n' 'LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=100,fd=3))' 'LISTEN 0 128 127.0.0.1:2223 0.0.0.0:* users:(("sshd",pid=100,fd=4))'
  elif [[ " $* " == *' -ltnupe '* ]]; then
    printf '%s\n' 'tcp LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=100,fd=3))' 'tcp LISTEN 0 128 127.0.0.1:2223 0.0.0.0:* users:(("sshd",pid=100,fd=4))'
    if [[ "${EXTRA_LISTENER:-0}" == 1 ]]; then
      printf '%s\n' 'tcp LISTEN 0 128 [::]:48901 [::]:* users:(("x-ui",pid=88,fd=5))'
    fi
  else
    printf '%s\n' 'LISTEN 0 128 127.0.0.1:48901 0.0.0.0:*'
    if [[ "${EXTRA_LISTENER:-0}" == 1 ]]; then
      printf '%s\n' 'LISTEN 0 128 [::]:48901 [::]:*'
    fi
  fi
  return 0
}
systemctl(){
  if [[ "$*" == 'is-active --quiet ssh.socket' ]]; then return 0; fi
  if [[ "$*" == 'show -p Listen --value ssh.socket' ]]; then printf '%s\n' '[::]:2222 (Stream)'; return 0; fi
  return 1
}
ufw(){
  local family port
  printf '%s\n' "$*" >> "$tmp/commands"
  [[ "$*" != "${FAIL_COMMAND:-not a real command}" ]] || return 1
  case "$*" in
    'status verbose')
      if [[ "${INACTIVE:-0}" == 1 ]]; then printf 'Status: inactive\n'; return 0; fi
      printf 'Status: active\nDefault: %s (incoming), allow (outgoing)\n' "${DEFAULT_POLICY:-deny}";;
    'status numbered')
      printf 'Status: active\n'
      printf '[ 1] 2222/tcp LIMIT IN %s\n' "${SSH_SCOPE:-192.0.2.0/24}"
      printf '[ 2] 2222/tcp (v6) ALLOW IN 2001:db8::/64\n'
      if [[ "${EXTRA_ALLOW:-0}" == 1 ]]; then printf '[ 3] 8080/tcp ALLOW IN Anywhere\n'; fi
      for port in 80 443 48901 2096; do
        if grep -Fqx "allow $port/tcp" "$tmp/commands"; then
          printf '[ 5] %s/tcp ALLOW IN Anywhere\n[ 6] %s/tcp (v6) ALLOW IN Anywhere (v6)\n' "$port" "$port"
        elif grep -Fqx "insert 1 deny $port/tcp" "$tmp/commands"; then
          printf '[ 7] %s/tcp DENY IN Anywhere\n' "$port"
          if [[ "${DROP_V6:-0}" != 1 ]]; then printf '[ 8] %s/tcp (v6) DENY IN Anywhere (v6)\n' "$port"; fi
        fi
      done;;
    'allow 80/tcp'|'allow 443/tcp'|'insert 1 deny 48901/tcp'|'insert 1 deny 2096/tcp') ;;
    *) return 1;;
  esac
}
export SSH_CONNECTION='192.0.2.1 23456 192.0.2.2 2222'
wm_select_install_ingress_mode "$tmp/old-site" "$tmp/old-panel"
[[ "$WM_EXIT_PRIVATE" == 1 ]]
touch "$tmp/old-panel"
wm_select_install_ingress_mode "$tmp/old-site" "$tmp/old-panel"
[[ "$WM_EXIT_PRIVATE" == 0 ]]
mkdir -p "$WM_STATE_DIR"
touch "$WM_STATE_DIR/exit-private-ingress"
wm_select_install_ingress_mode "$tmp/old-site" "$tmp/old-panel"
[[ "$WM_EXIT_PRIVATE" == 1 ]]
NODE_ROLE=entry
wm_select_install_ingress_mode "$tmp/old-site" "$tmp/old-panel"
[[ "$WM_EXIT_PRIVATE" == 0 ]]
NODE_ROLE=exit
WM_EXIT_PRIVATE=1
: > "$tmp/commands"
wm_setup_firewall > "$tmp/result"
grep -q 'SSH ACL unchanged' "$tmp/result"
if grep -Eq '2222|2223|enable|default ' "$tmp/commands"; then exit 1; fi
for case_name in inactive default unknown_allow broad_ssh foreign_listener deny_failure missing_v6; do
  : > "$tmp/commands"
  if (
    case "$case_name" in
      inactive) INACTIVE=1;;
      default) DEFAULT_POLICY=allow;;
      unknown_allow) EXTRA_ALLOW=1;;
      broad_ssh) SSH_SCOPE=Anywhere;;
      foreign_listener) EXTRA_LISTENER=1;;
      deny_failure) FAIL_COMMAND='insert 1 deny 2096/tcp';;
      missing_v6) DROP_V6=1;;
    esac
    wm_setup_firewall
  ) > "$tmp/result" 2>&1; then printf 'Unexpected acceptance: %s\n' "$case_name"; exit 1; fi
  if grep -q 'SSH ACL unchanged' "$tmp/result"; then exit 1; fi
  case "$case_name" in
    deny_failure|missing_v6) ;;
    *) if grep -Eq '^allow |^insert |^--force ' "$tmp/commands"; then exit 1; fi;;
  esac
done
# Legacy can contain a more permissive ACL; do not rewrite it or promote any SSH rule.
: > "$tmp/commands"
WM_EXIT_PRIVATE=0
SSH_SCOPE=Anywhere wm_setup_firewall > "$tmp/result"
if grep -Eq '2222|2223|enable|default ' "$tmp/commands"; then exit 1; fi

DOMAIN=exit.example.invalid
WM_CERTBOT_DIR=/var/www/certbot
WM_SITE_DIR=/var/www/wavemesh-site
site="$(wm_nginx_private_exit_https_site)"
for path in / /about.html /contact.html /assets/style.css /assets/img/hero.svg /robots.txt; do
  grep -Fq "location = $path {" <<< "$site"
done
grep -Fq 'location / { return 404; }' <<< "$site"
grep -Fq 'disable_symlinks on;' <<< "$site"
if grep -Eq 'proxy_pass|autoindex|try_files \$uri \$uri/' <<< "$site"; then exit 1; fi
# Repair replaces the include only, using the candidate JSON, not the install shell flag.
WM_LIB_DIR="$repo/scripts"
source "$repo/scripts/commands/runtime.sh"
WM_RUNTIME_CANDIDATE="$tmp/repair.json"
printf '%s\n' '{"node":{"role":"exit"},"panel":{"listen_port":48901,"path":"/private-panel/","public_ingress":false},"network":{"subscription":{"backend":"xui-native","local_port":2096,"path":"/abcdefghij/abcdefghijklmnopqr/"}},"relay_peers":[{"id":"test","inbound":{"local_port":24000,"public_path":"/relay/abcdefghijklmnopqr/"}}]}' > "$WM_RUNTIME_CANDIDATE"
wm_subscription_backend(){ printf '%s\n' xui-native; }
wm_nginx_apply_desired(){
  python3 "$repo/scripts/lib/nginx_renderer.py" --config "$1" --output "$tmp/repaired.conf"
}
wm_native_require_capabilities(){ printf '%s\n' local > "$tmp/repair-check"; }
wm_native_validate_public(){ printf '%s\n' public > "$tmp/repair-check"; }
wm_runtime_apply_public_state "$tmp"
grep -qx local "$tmp/repair-check"
grep -Fq ':24000;' "$tmp/repaired.conf"
if grep -Eq ':48901|:2096|private-panel' "$tmp/repaired.conf"; then exit 1; fi
sed -i 's/"public_ingress":false/"public_ingress":true/' "$WM_RUNTIME_CANDIDATE"
wm_runtime_apply_public_state "$tmp"
grep -qx public "$tmp/repair-check"
grep -Fq ':2096;' "$tmp/repaired.conf"
wm_xui_port_is_loopback "$PANEL_PORT"
if EXTRA_LISTENER=1 wm_xui_port_is_loopback "$PANEL_PORT"; then exit 1; fi
printf '%s\n' 'PASS: fresh and retry vs legacy, unchanged scoped SSH, IPv4/IPv6 rules, unapproved listeners, public static allowlist'
