#!/usr/bin/env bash
# Future admitted disposable offline Linux VM only. No deployment/PKI/real data.
# The host runner must use env -i and verify the frozen package and actual grant.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C LC_ALL=C
wmInput="${1:?fixed private fixture input required}"
[[ "${2:-}" == --including-owner-admission ]]
[[ "$(id -u)" == 0 && "$(hostname)" == wm-local-test ]]
[[ "$wmInput" =~ ^/tmp/wm-private-panel-input-[a-f0-9]{16}$ ]]
[[ "$(realpath -e -- "$wmInput")" == "$wmInput" && ! -L "$wmInput" ]]
wmSource="$wmInput/builder"
wmFixture="$wmSource/operations/private_panel_bootstrap/native_private_bootstrap_fixture.py"
wmPhase=PRECHECK
wmFinish() {
  wmExit=$?
  trap - EXIT
  if [[ "$wmExit" != 0 ]]; then
    printf '%s\n' PRIVATE_BOOTSTRAP_FIXTURE_STOP >&2
  fi
  # Outer host cleanup must settle the owned VM and discard its overlay even
  # when this guest stops early. Never treat this marker as cleanup acceptance.
  printf '%s\n' "$wmExit" > "$wmInput/GUEST-EXIT.txt"
  exit "$wmExit"
}
trap wmFinish EXIT
printf '%s\n' "$wmPhase" > "$wmInput/PHASE.txt"
python3 -I -B "$wmFixture" admit "$wmInput" --including-owner-admission
wmPhase=PINNED_IMPORT_AND_INSTALL_FILES
printf '%s\n' "$wmPhase" > "$wmInput/PHASE.txt"
XUI_REPO=MHSanaei/3x-ui
XUI_RELEASE_TAG=local-pinned
XUI_MANAGER_BIN=/usr/bin/x-ui
XUI_HOME=/usr/local/x-ui
XUI_RUNTIME_BIN=/usr/local/x-ui/x-ui
XUI_SERVICE=x-ui
XUI_REQUIRE_PINNED_RELEASE=true
XUI_RELEASE_ARCHIVE="$wmInput/runtime.tar.gz"
XUI_RELEASE_ARCHIVE_SHA256=bf80a75d67c8ee1f20d9a238aca6526ec883d65eae7c3b6c845c28ebb06b4175
XUI_PANEL_SHA256=40f0cdbb62ddd957c351ccb58730b90e5aaceee65e7d90ebc30139bc8573ddef
XUI_XRAY_SHA256=a27e3f95ab6ce270956d0cecd32eda4686a811afc71c64a6a734a3dede14883e
source "$wmSource/scripts/06_3xui.sh"
wm_info() { :; }
wm_success() { :; }
wm_warn() { :; }
wm_fail() { printf '%s\n' PRIVATE_BOOTSTRAP_PINNED_INSTALL_REFUSED >&2; exit 1; }
wm_get_latest_xui_release_json() { touch "$wmInput/UPSTREAM_CALLED"; wm_fail; }
curl() { touch "$wmInput/NETWORK_CURL_CALLED"; return 1; }
wget() { touch "$wmInput/NETWORK_WGET_CALLED"; return 1; }
wmResult="$(wm_download_latest_xui_release)"
[[ "$wmResult" == *'|wavemesh-pinned-'* ]]
wmExtract="${wmResult%%|*}"
wmTag="${wmResult##*|}"
# The preceding admit proved these canonical paths absent in this fresh leased
# VM. The actual Builder installer replaces XUI_HOME; never call it on a server.
wm_install_xui_files_from_release "$wmExtract" "$wmTag"
wmPhase=PRIVATE_SQL_SERVICE_LOGIN_RESTART
printf '%s\n' "$wmPhase" > "$wmInput/PHASE.txt"
python3 -I -B "$wmFixture" run "$wmInput" --including-owner-admission
[[ ! -e "$wmInput/UPSTREAM_CALLED" && ! -e "$wmInput/NETWORK_CURL_CALLED" && ! -e "$wmInput/NETWORK_WGET_CALLED" ]]
printf '%s\n' PRIVATE_BOOTSTRAP_GUEST_ACCEPTED_REQUIRES_HOST_CLEANUP > "$wmInput/PHASE.txt"
