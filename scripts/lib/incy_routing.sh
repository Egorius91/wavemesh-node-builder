#!/usr/bin/env bash

WM_INCY_LIB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

wm_incy_install_admission() {
  local existing=false
  [[ ! -e "$WM_CONFIG_JSON" && ! -e /etc/x-ui/x-ui.db && ! -e "${XUI_RUNTIME_BIN:-/usr/local/x-ui/x-ui}" ]] || existing=true
  python3 "$WM_INCY_LIB/incy_routing.py" --role "$NODE_ROLE" --domain "$DOMAIN" \
    --source "$INCY_ROUTING_SOURCE" --publisher "$INCY_ROUTING_PUBLISHER" --existing "$existing" \
    --pinned "${XUI_REQUIRE_PINNED_RELEASE:-false}" --panel-sha "${XUI_PANEL_SHA256:-}" || wm_fail "INCY fresh-install admission rejected"
}

wm_incy_prepare_source() {
  [[ -n "$INCY_ROUTING_SOURCE" ]] || return 0
  local expected actual public_dir
  expected="$(python3 -c 'import sys; sys.path.insert(0,sys.argv[1]); from incy_routing import PANEL_SHA256; print(PANEL_SHA256)' "$WM_INCY_LIB")" || return 1
  actual="$(sha256sum "${XUI_RUNTIME_BIN:-/usr/local/x-ui/x-ui}" | awk '{print $1}')" || return 1
  [[ "$actual" == "$expected" ]] || { wm_warn "INCY panel binary is not the supported pinned version"; return 1; }
  if [[ "$INCY_ROUTING_PUBLISHER" == true ]]; then
    public_dir="$WM_SITE_DIR/images/wm-incy"
    [[ ! -e "$public_dir" && ! -L "$public_dir" && ! -e /etc/wavemesh-incy && ! -e /usr/local/lib/wavemesh/incy ]] || return 1
    # This account is created only on the explicitly selected publisher.
    ! getent passwd wavemesh-incy >/dev/null || return 1
    useradd --system --no-create-home --shell /usr/sbin/nologin --user-group wavemesh-incy || return 1
    install -d -m 0755 /usr/local/lib/wavemesh/incy /etc/wavemesh-incy "$WM_SITE_DIR/images" || return 1
    install -d -o wavemesh-incy -g wavemesh-incy -m 0755 "$public_dir" || return 1
    install -d -o wavemesh-incy -g wavemesh-incy -m 0700 /var/lib/wavemesh-incy || return 1
    install -m 0644 "$WM_INCY_LIB/incy_routing.py" "$WM_INCY_LIB/roscom_publisher.py" \
      "$WM_INCY_LIB/geo_validate.py" "$WM_INCY_LIB/roscom-default-v1.json" /usr/local/lib/wavemesh/incy/ || return 1
    install -m 0644 "$WM_INCY_LIB/../../docs/third-party/roscom-geosite-MIT.txt" "$public_dir/GEOSITE-LICENSE-MIT.txt" || return 1
    python3 - "$INCY_ROUTING_SOURCE" "$public_dir" <<'PY' || return 1
import json,sys
from pathlib import Path
Path('/etc/wavemesh-incy/config.json').write_text(json.dumps({
    'source_url':sys.argv[1], 'public_dir':sys.argv[2], 'state_dir':'/var/lib/wavemesh-incy'}),encoding='utf-8')
PY
    chmod 0644 /etc/wavemesh-incy/config.json || return 1
    install -m 0644 "$WM_INCY_LIB/../../operations/wavemesh-incy.service" /etc/systemd/system/ || return 1
    install -m 0644 "$WM_INCY_LIB/../../operations/wavemesh-incy.timer" /etc/systemd/system/ || return 1
    systemctl daemon-reload || return 1
    # No panel field is enabled if the first publication or HTTPS readback fails.
    systemctl start wavemesh-incy.service || return 1
    systemctl enable --now wavemesh-incy.timer || return 1
  fi
  python3 "$WM_INCY_LIB/roscom_publisher.py" --source "$INCY_ROUTING_SOURCE"
}
