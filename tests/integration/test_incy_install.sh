#!/usr/bin/env bash
set -Eeuo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$root/scripts/00_common.sh"
source "$root/scripts/lib/incy_routing.sh"
work="$(mktemp -d /tmp/wm-incy-install.XXXXXX)"
trap 'rm -rf -- "$work"' EXIT
WM_CONFIG_JSON="$work/config.json"
XUI_RUNTIME_BIN="$work/absent-panel"
NODE_ROLE=entry
DOMAIN=entry.example.com
INCY_ROUTING_SOURCE=https://publisher.example.com/images/wm-incy/current/incy.json
XUI_REQUIRE_PINNED_RELEASE=true
XUI_PANEL_SHA256=278d1ff2cb2db18863217c329b21a03abbaa0976700ec3696a84c67a067dbd89
wm_incy_install_admission
# Config generation on a fresh node persists the explicitly selected publisher.
export NODE_ID=synthetic-entry NODE_COUNTRY=RU NODE_CITY=Synthetic
export PUBLIC_IP=192.0.2.1 PANEL_PORT=2053 XHTTP_LOCAL_PORT=23456
export PANEL_PATH=/synthetic-panel/ XHTTP_PATH=/synthetic-xhttp/ SUB_PATH=/synthetic-subscription/
export PANEL_USERNAME=synthetic PANEL_PASSWORD=synthetic SITE_THEME=video-platform-api
wm_write_config_json
python3 - "$WM_CONFIG_JSON" "$INCY_ROUTING_SOURCE" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]));assert c['network']['subscription']['incy_autorouting_source']==sys.argv[2]
PY
before="$(sha256sum "$WM_CONFIG_JSON")"
if (wm_incy_install_admission) >/dev/null 2>&1; then echo EXISTING_ADMISSION_WAS_NOT_REJECTED; exit 1; fi
[[ "$before" == "$(sha256sum "$WM_CONFIG_JSON")" ]]
rm -- "$WM_CONFIG_JSON"
NODE_ROLE='exit'
if (wm_incy_install_admission) >/dev/null 2>&1; then echo EXIT_ADMISSION_WAS_NOT_REJECTED; exit 1; fi
NODE_ROLE=entry; INCY_ROUTING_PUBLISHER=true
if (wm_incy_install_admission) >/dev/null 2>&1; then echo PUBLISHER_HOST_WAS_NOT_REJECTED; exit 1; fi
# Disabled means no account, service, network or filesystem preparation.
INCY_ROUTING_SOURCE=''; INCY_ROUTING_PUBLISHER=false
systemctl() { touch "$work/unexpected-action"; return 1; }
useradd() { touch "$work/unexpected-action"; return 1; }
wm_incy_install_admission
wm_incy_prepare_source
[[ ! -e "$work/unexpected-action" ]]
echo 'INCY fresh-install admission, persisted source, existing/EXIT guards and disabled no-op: PASS'
