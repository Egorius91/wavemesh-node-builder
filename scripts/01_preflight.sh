#!/usr/bin/env bash

wm_preflight_os() {
  wm_info "Checking OS"
  [[ -f /etc/os-release ]] || wm_fail "Unsupported OS"
  # shellcheck disable=SC1091
  source /etc/os-release
  case "${ID:-}" in
    ubuntu|debian) wm_success "Supported OS: $PRETTY_NAME" ;;
    *) wm_fail "Only Ubuntu/Debian are supported in MVP. Detected: ${PRETTY_NAME:-unknown}" ;;
  esac
}

wm_install_packages() {
  wm_info "Installing packages"
  apt-get update -y
  DEBIAN_FRONTEND=noninteractive apt-get install -y curl wget jq openssl ca-certificates gnupg lsb-release ufw nginx certbot python3 python3-venv sqlite3 qrencode dnsutils netcat-openbsd logrotate
  wm_success "Packages installed"
}

wm_detect_public_ip() {
  PUBLIC_IP="$(curl -4fsS https://api.ipify.org || true)"
  [[ -n "$PUBLIC_IP" ]] || PUBLIC_IP="$(hostname -I | awk '{print $1}')"
  [[ -n "$PUBLIC_IP" ]] || wm_fail "Could not detect public IP"
  wm_success "Public IP: $PUBLIC_IP"
}

wm_validate_dns() {
  wm_info "Checking DNS A-record for $DOMAIN"
  local dns_ip
  if [[ "${WM_ENTRY_PRIVATE:-0}" == 1 ]]; then
    WM_PRIVATE_ENTRY_DNS_IPS="$(WM_DNS_DOMAIN="$DOMAIN" WM_DNS_IPV4="$PUBLIC_IP" python3 - <<'PY_DNS'
import ipaddress
import json
import os
import subprocess
domain = os.environ["WM_DNS_DOMAIN"]
def run(*args):
    return subprocess.check_output(args, timeout=10, text=True)
def addresses(rr):
    return {ipaddress.ip_address(row) for row in
            run("dig", "+short", "+time=3", "+tries=1", rr, domain + ".").splitlines()}
primary = ipaddress.IPv4Address(os.environ["WM_DNS_IPV4"])
local_ipv4 = {ipaddress.IPv4Address(info["local"])
              for iface in json.loads(run("ip", "-j", "-4", "addr", "show", "scope", "global"))
              for info in iface["addr_info"] if info.get("scope") == "global"}
if addresses("A") != {primary} or not primary.is_global or primary not in local_ipv4:
    raise SystemExit("Private Entry DNS: expected one public A record assigned to this VPS")
published = addresses("AAAA")
if published:
    local = {ipaddress.IPv6Address(info["local"])
             for iface in json.loads(run("ip", "-j", "-6", "addr", "show", "scope", "global"))
             for info in iface["addr_info"]
             if info.get("scope") == "global" and not info.get("tentative") and
             not info.get("dadfailed") and not info.get("deprecated")}
    if not published <= local or not all(address.is_global for address in published):
        raise SystemExit("Private Entry DNS: AAAA points outside assigned IPv6 addresses")
print(primary)
for address in sorted(published):
    print(address)
PY_DNS
    )" || wm_fail "Private Entry DNS admission failed before ACME"
    [[ -n "$WM_PRIVATE_ENTRY_DNS_IPS" ]] || wm_fail "Private Entry has no verified DNS address"
    export WM_PRIVATE_ENTRY_DNS_IPS
    wm_success "Private Entry DNS matches local address ownership"
    return 0
  fi
  dns_ip="$(dig +short A "$DOMAIN" | tail -n1 || true)"
  [[ -n "$dns_ip" ]] || wm_fail "Domain $DOMAIN has no A-record"
  if [[ "$dns_ip" != "$PUBLIC_IP" ]]; then
    wm_warn "DNS A-record points to $dns_ip, current VPS IP is $PUBLIC_IP"
    wm_warn "SSL may fail unless DNS has propagated. Continue only if this is expected."
  else
    wm_success "DNS points to this VPS"
  fi
}
