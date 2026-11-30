#!/usr/bin/env bash
set -Eeuo pipefail
# Native Linux/root only. Synthetic bytes; never run installer services or ELF.
[[ "$(uname -s)" == Linux && "$(id -u)" == 0 ]] || { echo 'NOT_RUN: Linux UID0 required' >&2; exit 77; }
ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$ROOT_DIR/scripts/06_3xui.sh"
wm_fail() { echo "$*" >&2; exit 1; }
wm_info() { :; }
wm_success() { :; }
tmp="$(mktemp -d /tmp/wavemesh-pinned-test.XXXXXXXX)"
[[ "$tmp" == /tmp/wavemesh-pinned-test.* && ! -L "$tmp" ]]
trap 'rm -rf -- "$tmp"' EXIT
export TMPDIR="$tmp"
python3 - "$tmp" <<'PY'
import io, pathlib, tarfile, sys
root=pathlib.Path(sys.argv[1]); (root/'panel').write_bytes(b'synthetic panel never executed')
(root/'core').write_bytes(b'synthetic core never executed')
with tarfile.open(root/'release.tar.gz','w:gz',format=tarfile.USTAR_FORMAT) as output:
    for name,leaf in (('x-ui/x-ui','panel'),('x-ui/bin/xray-linux-amd64','core')):
        raw=(root/leaf).read_bytes(); item=tarfile.TarInfo(name); item.size=len(raw);item.mode=0o777;item.uid=item.gid=1001
        output.addfile(item,io.BytesIO(raw))
(root/'release.tar.gz').chmod(0o600)
PY
XUI_REQUIRE_PINNED_RELEASE=true
XUI_RELEASE_ARCHIVE="$tmp/release.tar.gz"
XUI_RELEASE_ARCHIVE_SHA256="$(sha256sum "$XUI_RELEASE_ARCHIVE" | awk '{print $1}')"
XUI_PANEL_SHA256="$(sha256sum "$tmp/panel" | awk '{print $1}')"
XUI_XRAY_SHA256="$(sha256sum "$tmp/core" | awk '{print $1}')"
curl() { touch "$tmp/NETWORK_CALLED"; return 97; }
wm_get_latest_xui_release_json() { touch "$tmp/UPSTREAM_CALLED"; return 98; }
result="$(wm_download_latest_xui_release)"
extract="${result%%|*}"
[[ "$result" == *'|wavemesh-pinned-'* && "$extract" == "$tmp"/wavemesh-pinned-xui.*/extract ]]
cmp "$extract/x-ui/x-ui" "$tmp/panel"
cmp "$extract/x-ui/bin/xray-linux-amd64" "$tmp/core"
[[ "$(stat -c '%u:%g:%a' "$extract/x-ui/x-ui")" == 0:0:600 ]]
[[ ! -e "$tmp/NETWORK_CALLED" && ! -e "$tmp/UPSTREAM_CALLED" ]]
if (XUI_XRAY_SHA256=''; wm_download_latest_xui_release >/dev/null 2>&1); then wm_fail 'Partial pins accepted'; fi
if (XUI_RELEASE_ARCHIVE_SHA256="$(printf '%064d' 0)"; wm_download_latest_xui_release >/dev/null 2>&1); then wm_fail 'Wrong archive accepted'; fi
wm_xui_panel_installed() { return 0; }
wm_seed_xui_initial_config() { touch "$tmp/SEED_CALLED"; }
XUI_HOME="$tmp/existing"
XUI_RUNTIME_BIN="$tmp/existing/x-ui"
mkdir -p "$XUI_HOME/bin"
cp "$tmp/panel" "$XUI_RUNTIME_BIN"
cp "$tmp/core" "$XUI_HOME/bin/xray-linux-amd64"
if (XUI_PANEL_SHA256="$(printf '%064d' 0)"; wm_install_3xui >/dev/null 2>&1); then wm_fail 'Wrong installed pair accepted'; fi
[[ ! -e "$tmp/SEED_CALLED" && ! -e "$tmp/NETWORK_CALLED" && ! -e "$tmp/UPSTREAM_CALLED" ]]
echo 'PASS: pinned local import, custody, no fallback, partial/wrong pins and wrong installed pair refused before seed'
