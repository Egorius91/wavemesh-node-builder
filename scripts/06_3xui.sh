#!/usr/bin/env bash

XUI_REPO="${XUI_REPO:-MHSanaei/3x-ui}"
XUI_RELEASE_TAG="${XUI_RELEASE_TAG:-latest}"
XUI_MANAGER_BIN="${XUI_MANAGER_BIN:-/usr/bin/x-ui}"
XUI_HOME="${XUI_HOME:-/usr/local/x-ui}"
XUI_RUNTIME_BIN="${XUI_RUNTIME_BIN:-/usr/local/x-ui/x-ui}"
XUI_SERVICE="${XUI_SERVICE:-x-ui}"
XUI_RELEASE_ARCHIVE="${XUI_RELEASE_ARCHIVE:-}"
XUI_RELEASE_ARCHIVE_SHA256="${XUI_RELEASE_ARCHIVE_SHA256:-}"
XUI_PANEL_SHA256="${XUI_PANEL_SHA256:-}"
XUI_XRAY_SHA256="${XUI_XRAY_SHA256:-}"
XUI_REQUIRE_PINNED_RELEASE="${XUI_REQUIRE_PINNED_RELEASE:-false}"
WM_XUI_IMPORTER="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)/tools/import_pinned_xui_release.py"
XUI_DB_CANDIDATES=(
  "/etc/x-ui/x-ui.db"
  "/usr/local/x-ui/bin/x-ui.db"
  "/usr/local/x-ui/x-ui.db"
)

wm_find_xui_db() {
  local p
  for p in "${XUI_DB_CANDIDATES[@]}"; do
    [[ -f "$p" ]] && { echo "$p"; return 0; }
  done
  find /etc /usr/local -maxdepth 4 -type f -name '*x-ui*.db' 2>/dev/null | head -n1
}

wm_detect_xui_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    armv7l|armv7*) echo "armv7" ;;
    armv6l|armv6*) echo "armv6" ;;
    *) wm_fail "Unsupported architecture for 3X-UI release asset: $(uname -m)" ;;
  esac
}

wm_xui_panel_installed() {
  [[ -x "$XUI_RUNTIME_BIN" ]] && [[ -f /etc/systemd/system/x-ui.service || -f /usr/lib/systemd/system/x-ui.service ]]
}

wm_get_latest_xui_release_json() {
  if [[ "$XUI_RELEASE_TAG" == "latest" ]]; then
    curl -fsSL "https://api.github.com/repos/${XUI_REPO}/releases/latest"
  else
    curl -fsSL "https://api.github.com/repos/${XUI_REPO}/releases/tags/${XUI_RELEASE_TAG}"
  fi
}

wm_select_xui_asset_url() {
  local release_json="$1"
  local arch="$2"
  local asset_url=""

  asset_url="$(printf '%s' "$release_json" | jq -r --arg arch "$arch" '
    .assets[]?
    | select((.name | ascii_downcase) as $n
      | ($n == ("x-ui-linux-" + $arch + ".tar.gz"))
        or (($n | contains("linux"))
          and ($n | contains($arch))
          and (($n | endswith(".tar.gz")) or ($n | endswith(".tgz")) or ($n | endswith(".zip")))))
    | .browser_download_url
  ' | head -n1)"

  if [[ -z "$asset_url" || "$asset_url" == "null" ]]; then
    asset_url="$(printf '%s' "$release_json" | jq -r --arg arch "$arch" '
      .assets[]?
      | select((.name | ascii_downcase) as $n | ($n | contains($arch)))
      | .browser_download_url
    ' | head -n1)"
  fi

  [[ -n "$asset_url" && "$asset_url" != "null" ]] || return 1
  printf '%s' "$asset_url"
}

wm_extract_xui_release_archive() {
  local archive="$1" asset_url="$2" extract_dir="$3"
  case "$asset_url" in
    *.zip) unzip -q "$archive" -d "$extract_dir" ;;
    *) mkdir -p "$extract_dir" && tar --no-same-owner --no-same-permissions -xzf "$archive" -C "$extract_dir" ;;
  esac
}

wm_xui_pinned_requested() {
  [[ "$XUI_REQUIRE_PINNED_RELEASE" != "false" || -n "$XUI_RELEASE_ARCHIVE$XUI_RELEASE_ARCHIVE_SHA256$XUI_PANEL_SHA256$XUI_XRAY_SHA256" ]]
}

wm_assert_xui_pinned_request() {
  [[ "$XUI_REQUIRE_PINNED_RELEASE" == "true" || "$XUI_REQUIRE_PINNED_RELEASE" == "false" ]] || wm_fail "Invalid pinned release mode"
  [[ "$XUI_RELEASE_ARCHIVE" == /* && -n "$XUI_RELEASE_ARCHIVE" ]] || wm_fail "Pinned release archive is required"
  [[ "$XUI_RELEASE_ARCHIVE_SHA256" =~ ^[a-f0-9]{64}$ && "$XUI_PANEL_SHA256" =~ ^[a-f0-9]{64}$ && "$XUI_XRAY_SHA256" =~ ^[a-f0-9]{64}$ ]] || wm_fail "Complete pinned release hashes are required"
  [[ "$(wm_detect_xui_arch)" == "amd64" ]] || wm_fail "Pinned local release requires linux-amd64"
}

wm_assert_xui_pinned_installed() {
  wm_assert_xui_pinned_request
  local panel core
  panel="$(sha256sum -- "$XUI_RUNTIME_BIN" | awk '{print $1}')" || wm_fail "Could not verify installed panel"
  core="$(sha256sum -- "$XUI_HOME/bin/xray-linux-amd64" | awk '{print $1}')" || wm_fail "Could not verify installed Xray"
  [[ "$panel" == "$XUI_PANEL_SHA256" && "$core" == "$XUI_XRAY_SHA256" ]] || wm_fail "Installed panel/Xray differ from pinned release"
}

wm_download_latest_xui_release() {
  if wm_xui_pinned_requested; then
    wm_assert_xui_pinned_request
    python3 "$WM_XUI_IMPORTER" --archive "$XUI_RELEASE_ARCHIVE" \
      --archive-sha256 "$XUI_RELEASE_ARCHIVE_SHA256" --panel-sha256 "$XUI_PANEL_SHA256" \
      --core-sha256 "$XUI_XRAY_SHA256" || wm_fail "Pinned local release import refused"
    return 0
  fi
  local arch release_json asset_url tag workdir archive
  arch="$(wm_detect_xui_arch)"
  wm_info "Resolving latest stable 3X-UI release for linux-${arch}" >&2
  release_json="$(wm_get_latest_xui_release_json)" || wm_fail "Could not query GitHub releases for ${XUI_REPO}"

  if ! printf '%s' "$release_json" | jq -e '.tag_name and .assets' >/dev/null 2>&1; then
    wm_warn "GitHub release response was not valid JSON for ${XUI_REPO}" >&2
    wm_fail "Could not parse GitHub release metadata"
  fi

  tag="$(printf '%s' "$release_json" | jq -r '.tag_name // "unknown"')"
  asset_url="$(wm_select_xui_asset_url "$release_json" "$arch")" || {
    wm_warn "Available release assets for ${XUI_REPO} ${tag}:" >&2
    printf '%s' "$release_json" | jq -r '.assets[]? | "  - " + .name + " -> " + .browser_download_url' >&2 || true
    wm_fail "Could not find linux-${arch} asset in ${XUI_REPO} ${tag}"
  }

  wm_info "Selected 3X-UI release ${tag}: ${asset_url}" >&2
  workdir="/tmp/wavemesh-xui-${tag}"
  archive="${workdir}/x-ui-release"
  rm -rf "$workdir"
  mkdir -p "$workdir"
  curl -fL "$asset_url" -o "$archive" || wm_fail "Could not download 3X-UI release asset"

  wm_extract_xui_release_archive "$archive" "$asset_url" "$workdir/extract" || wm_fail "Could not extract 3X-UI release asset"

  echo "$workdir/extract|$tag"
}

wm_install_xui_release_tree() {
  local src_dir="$1" home_real runtime_real bin_real binary binary_real
  rm -rf "$XUI_HOME" || wm_fail "Could not replace 3X-UI release directory"
  # Do not import source modes/ACLs; normalize before checking ownership.
  # The explicit chmod is still needed when parent default ACLs are inherited.
  if ! (umask 0022; mkdir -p "$XUI_HOME" && cp -a --no-preserve=ownership,mode -- "$src_dir"/. "$XUI_HOME"/) ||
      ! chmod -R ug-s,go-w -- "$XUI_HOME" ||
      ! chown -hR 0:0 -- "$XUI_HOME"; then
    rm -rf -- "$XUI_HOME" || wm_fail "Could not remove incomplete 3X-UI release directory"
    wm_fail "Could not establish 3X-UI release custody"
  fi
  # Keep internal binary symlink layouts, without chmod outside the copied tree.
  home_real="$(readlink -f -- "$XUI_HOME")" || wm_fail "Could not resolve 3X-UI release directory"
  runtime_real="$(readlink -f -- "$XUI_RUNTIME_BIN")" || wm_fail "Could not resolve 3X-UI runtime binary"
  case "$runtime_real" in
    "$home_real"/*) [[ -f "$runtime_real" ]] || wm_fail "3X-UI runtime binary is not a regular file" ;;
    *) wm_fail "3X-UI runtime binary is outside installed release directory" ;;
  esac
  chmod +x -- "$runtime_real" || wm_fail "Could not set 3X-UI runtime binary permissions"
  bin_real="$(readlink -f -- "$XUI_HOME/bin" 2>/dev/null)" || bin_real=""
  case "$bin_real" in
    "$home_real"|"$home_real"/*)
      for binary in "$bin_real"/*; do
        [[ -f "$binary" ]] || continue
        binary_real="$(readlink -f -- "$binary")" || wm_fail "Could not resolve 3X-UI binary"
        case "$binary_real" in
          "$home_real"/*) chmod +x -- "$binary_real" || wm_fail "Could not set 3X-UI binary permissions" ;;
        esac
      done
      ;;
  esac
}

wm_install_xui_files_from_release() {
  local extract_dir="$1"
  local tag="$2"
  local src_dir service_file

  src_dir="$(find "$extract_dir" -maxdepth 4 -type f -name x-ui -perm /111 -printf '%h\n' 2>/dev/null | head -n1)"
  [[ -n "$src_dir" ]] || src_dir="$(find "$extract_dir" -maxdepth 4 -type f -name x-ui -printf '%h\n' 2>/dev/null | head -n1)"
  [[ -n "$src_dir" ]] || {
    wm_warn "Archive content:"
    find "$extract_dir" -maxdepth 3 -print | sed 's/^/  /' | head -n 80 || true
    wm_fail "Could not locate x-ui binary in release archive"
  }

  wm_info "Installing 3X-UI files from $src_dir"
  wm_install_xui_release_tree "$src_dir"
  if wm_xui_pinned_requested; then
    wm_assert_xui_pinned_installed
  fi

  service_file="$(find "$extract_dir" -maxdepth 5 -type f \( -name 'x-ui.service' -o -name 'x-ui.service.debian' \) | head -n1)"
  if [[ -n "$service_file" ]]; then
    cp "$service_file" /etc/systemd/system/x-ui.service
    sed -i "s#ExecStart=.*#ExecStart=${XUI_RUNTIME_BIN}#" /etc/systemd/system/x-ui.service || true
    sed -i "s#WorkingDirectory=.*#WorkingDirectory=${XUI_HOME}#" /etc/systemd/system/x-ui.service || true
  else
    cat > /etc/systemd/system/x-ui.service <<EOF
[Unit]
Description=3X-UI Service
After=network.target nss-lookup.target

[Service]
User=root
WorkingDirectory=${XUI_HOME}
ExecStart=${XUI_RUNTIME_BIN}
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
  fi

  cat > "$XUI_MANAGER_BIN" <<EOF
#!/usr/bin/env bash
case "\${1:-}" in
  start) systemctl start x-ui ;;
  stop) systemctl stop x-ui ;;
  restart) systemctl restart x-ui ;;
  status) systemctl status x-ui --no-pager ;;
  settings) ${XUI_RUNTIME_BIN} setting -show 2>/dev/null || ${XUI_RUNTIME_BIN} settings 2>/dev/null || systemctl status x-ui --no-pager ;;
  *) ${XUI_RUNTIME_BIN} "\$@" ;;
esac
EOF
  chmod +x "$XUI_MANAGER_BIN"

  echo "$tag" > "$XUI_HOME/.wavemesh-release"
  wm_success "3X-UI release files installed: ${tag}"
}

wm_seed_xui_initial_config() {
  wm_info "Preparing 3X-UI initial configuration"
  mkdir -p /etc/x-ui "$XUI_HOME/bin"
  systemctl daemon-reload || wm_fail "Could not reload 3X-UI service configuration"

  if systemctl is-active --quiet "$XUI_SERVICE" &&
      wm_assert_xui_settings_applied && wm_xui_local_ready && wm_xui_login; then
    systemctl enable "$XUI_SERVICE" >/dev/null || wm_fail "Could not enable 3X-UI service"
    return 0
  fi

  # The CLI also runs InitDB. Serialize it with the service, and seed both
  # loopback listeners before the first start can expose the default panel.
  systemctl stop "$XUI_SERVICE" || wm_fail "Could not stop 3X-UI for configuration"
  (umask 077; "$XUI_RUNTIME_BIN" setting -port "$PANEL_PORT" \
    -webBasePath "$PANEL_PATH" -listenIP 127.0.0.1) >/dev/null 2>&1 ||
    wm_fail "Could not seed 3X-UI panel settings"
  wm_harden_xui_sqlite_settings || wm_fail "Could not seed 3X-UI subscription settings"
  wm_assert_xui_settings_applied || wm_fail "3X-UI loopback settings did not persist"

  wm_start_xui_locally || wm_fail "3X-UI did not become ready on both loopback listeners"
  if ! wm_xui_login; then
    systemctl stop "$XUI_SERVICE" || wm_fail "Could not stop 3X-UI for credential setup"
    "$XUI_RUNTIME_BIN" setting -username "$PANEL_USERNAME" -password "$PANEL_PASSWORD" \
      >/dev/null 2>&1 || wm_fail "Could not configure 3X-UI credentials"
    wm_assert_xui_settings_applied || wm_fail "3X-UI loopback settings did not persist"
    wm_start_xui_locally || wm_fail "3X-UI did not become ready after credential setup"
    if ! wm_xui_login; then
      systemctl stop "$XUI_SERVICE" || wm_fail "Could not stop 3X-UI after failed login"
      wm_fail "Could not verify configured 3X-UI login"
    fi
  fi
  systemctl enable "$XUI_SERVICE" >/dev/null || wm_fail "Could not enable 3X-UI service"
}

wm_harden_xui_sqlite_settings() {
  local db
  db="$(wm_find_xui_db || true)"
  [[ -n "$db" ]] || return 1
  DOMAIN="$DOMAIN" SUB_PATH="$SUB_PATH" python3 - "$db" <<'PY'
import os
import sqlite3
import sys

db = sys.argv[1]
domain = os.environ["DOMAIN"]
sub_path = os.environ["SUB_PATH"]
conn = sqlite3.connect(db)
try:
    values = {
        "webCertFile": "",
        "webKeyFile": "",
        "subEnable": "true",
        "subJsonEnable": "false",
        "subClashEnable": "false",
        "subListen": "127.0.0.1",
        "subPort": "2096",
        "subPath": sub_path,
        "subDomain": domain,
        "subURI": f"https://{domain}{sub_path}",
        "subShowInfo": "false",
        "remarkModel": "-o",
    }
    for key, value in values.items():
        cur = conn.execute("UPDATE settings SET value=? WHERE key=?", (value, key))
        if cur.rowcount == 0:
            conn.execute("INSERT INTO settings (key, value) VALUES (?, ?)", (key, value))
    conn.commit()
finally:
    conn.close()
PY
}

wm_assert_xui_settings_applied() {
  local db
  db="$(wm_find_xui_db)" && [[ -n "$db" ]] || return 1
  python3 - "$db" "$PANEL_PORT" "$PANEL_PATH" <<'PY'
import sqlite3
import sys
from pathlib import Path

db, port, path = sys.argv[1:]
expected = {"webPort": port, "webBasePath": path, "webListen": "127.0.0.1",
            "webCertFile": "", "webKeyFile": "", "subEnable": "true",
            "subListen": "127.0.0.1", "subPort": "2096"}
try:
    with sqlite3.connect(Path(db).resolve().as_uri() + "?mode=ro", uri=True) as conn:
        rows = conn.execute(
            "SELECT key,value FROM settings WHERE key IN (" + ",".join("?" for _ in expected) + ")",
            tuple(expected),
        ).fetchall()
except sqlite3.Error:
    sys.exit(1)
sys.exit(0 if len(rows) == len(expected) and dict(rows) == expected else 1)
PY
}

wm_xui_port_is_loopback() {
  local port="$1" listeners
  listeners="$(ss -H -ltn "sport = :$port")" || return 1
  awk -v expected="127.0.0.1:$port" '
    { if ($4 != expected) wrong=1 }
    END { exit !(NR == 1 && !wrong) }
  ' <<< "$listeners"
}

wm_xui_local_ready() {
  systemctl is-active --quiet "$XUI_SERVICE" &&
    wm_xui_port_is_loopback "$PANEL_PORT" && wm_xui_port_is_loopback 2096 &&
    curl -fsS --max-time 2 "$(wm_xui_base_url)" >/dev/null 2>&1
}

wm_start_xui_locally() {
  local attempt
  if systemctl start "$XUI_SERVICE"; then
    for (( attempt=1; attempt<=30; attempt++ )); do
      wm_xui_local_ready && return 0
      sleep 1
    done
  fi
  systemctl stop "$XUI_SERVICE" || wm_fail "Could not stop unready 3X-UI service"
  return 1
}

wm_assert_xui_builtin_sub_loopback() {
  wm_xui_port_is_loopback 2096 || wm_fail "3X-UI subscription listener is not loopback-only"
}

wm_update_config_json_xui_installation() {
  local db="$1"
  local status="$2"
  local tag="unknown"
  [[ -f "$XUI_HOME/.wavemesh-release" ]] && tag="$(cat "$XUI_HOME/.wavemesh-release")"
  python3 - <<PY
import json
path = "$WM_CONFIG_JSON"
cfg = json.load(open(path, encoding="utf-8"))
cfg.setdefault("installation", {}).setdefault("xui", {}).update({
  "repo": "$XUI_REPO",
  "release": "$tag",
  "database": "sqlite",
  "database_path": "$db",
  "panel_bind": "127.0.0.1",
  "ssl_mode": "external-nginx",
  "builtin_subscription": "enabled-loopback",
  "service": "$XUI_SERVICE",
  "status": "$status"
})
cfg["panel"]["internal_url"] = "http://127.0.0.1:$PANEL_PORT$PANEL_PATH"
cfg["panel"]["public_url"] = "" if cfg["panel"].get("public_ingress") is False else "https://$DOMAIN$PANEL_PATH"
with open(path, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
    f.write("\n")
PY
  chmod 600 "$WM_CONFIG_JSON"
  wm_export_config_env_from_json
}

wm_install_3xui() {
  if wm_xui_pinned_requested; then
    wm_assert_xui_pinned_request
    wm_info "Installing the pinned local 3X-UI release"
  else
    wm_info "Installing 3X-UI from latest stable release"
  fi

  if wm_xui_panel_installed; then
    if wm_xui_pinned_requested; then
      wm_assert_xui_pinned_installed
    fi
    wm_success "3X-UI panel already installed"
  else
    local result extract_dir tag
    result="$(wm_download_latest_xui_release)"
    [[ "$result" == *"|"* ]] || wm_fail "Internal error while resolving 3X-UI release asset"
    extract_dir="${result%%|*}"
    tag="${result##*|}"
    [[ -d "$extract_dir" ]] || wm_fail "3X-UI release archive was not extracted correctly: $extract_dir"
    wm_install_xui_files_from_release "$extract_dir" "$tag"
  fi

  if [[ "${WM_PRIVATE_LOG_FRESH:-0}" == 1 ]]; then
    wm_prepare_xui_private_log || wm_fail "Private Xray log prerequisites failed before panel start"
  fi
  wm_seed_xui_initial_config
}

wm_private_log_tool() {
  local lib
  lib="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib" || return 1
  python3 -B "$lib/private_log_bootstrap.py" "$@"
}

wm_private_log_install_admission() {
  local need="$WM_STATE_DIR/private-log-required" done="$WM_STATE_DIR/private-log-verified"
  local dispatch="$WM_STATE_DIR/private-log-dispatched"
  WM_PRIVATE_LOG_REQUIRED="${WM_PRIVATE_LOG_FRESH:-0}"
  if [[ ! -e "$need" && ! -L "$need" ]] &&
     [[ -e "$dispatch" || -L "$dispatch" || -e "$done" || -L "$done" ]]; then
    wm_fail "Private log receipt has no matching required marker; stop before writes"
  fi
  if [[ -e "$need" || -L "$need" ]]; then
    WM_PRIVATE_LOG_REQUIRED=1
    [[ -f "$need" && ! -L "$need" && "$(< "$need")" == "$NODE_ROLE:$NODE_ID" ]] ||
      wm_fail "Private log bootstrap marker is unsafe or belongs to another node"
    if [[ -L "$dispatch" || ( -e "$dispatch" && ! -f "$dispatch" ) ]]; then
      wm_fail "Unsafe private log dispatch receipt"
    fi
    if [[ -e "$done" || -L "$done" ]]; then
      [[ -f "$done" && ! -L "$done" && "$(< "$done")" == "$NODE_ROLE:$NODE_ID" ]] ||
        wm_fail "Private log verification receipt is unsafe"
    else
      if [[ -e "$WM_STATE_DIR/private-log-dispatched" || -L "$WM_STATE_DIR/private-log-dispatched" ]]; then
        wm_fail "Prior private log dispatch is unreconciled; no repeat or configuration changes"
      fi
      WM_PRIVATE_LOG_FRESH=1
    fi
  fi
}

wm_private_entry_seed_admission() {
  [[ "${WM_ENTRY_PRIVATE:-0}" == 1 ]] || return 0
  local path="$WM_STATE_DIR/private-entry-seed-dispatched"
  [[ ! -e "$path" && ! -L "$path" ]] || wm_fail "Private Entry seed already admitted; use repair, not reinstall"
  if [[ -e "$WM_CONFIG_JSON" || -L "$WM_CONFIG_JSON" ]]; then
    [[ "${WM_PRIVATE_LOG_REQUIRED:-0}" == 1 && -f "$WM_CONFIG_JSON" && ! -L "$WM_CONFIG_JSON" ]] ||
      wm_fail "Existing private Entry is outside the fresh install contract"
    python3 - "$WM_CONFIG_JSON" "$NODE_ID" <<'PY_ENTRY_SEED' ||
import json, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
node = data.get("node", {})
if (node.get("id") != sys.argv[2] or node.get("role") != "entry" or
    data.get("panel", {}).get("public_ingress") is not False or
    any(data.get(key) != [] for key in ("clients", "routes", "exits", "relay_peers"))):
    raise SystemExit(1)
PY_ENTRY_SEED
      wm_fail "Private Entry already has client or route state; no changes made"
  fi
}

wm_private_entry_seed_intent() {
  [[ "${WM_ENTRY_PRIVATE:-0}" == 1 ]] || return 0
  local path="$WM_STATE_DIR/private-entry-seed-dispatched"
  (umask 077; set -o noclobber; printf '%s\n' PRIVATE_ENTRY_SEED_V1 > "$path") && sync "$path" ||
    wm_fail "Could not record one-shot private Entry seed"
}

wm_record_private_log_bootstrap() {
  [[ "${WM_PRIVATE_LOG_FRESH:-0}" == 1 ]] || return 0
  local path="$WM_STATE_DIR/private-log-required"
  if [[ ! -e "$path" ]]; then
    (umask 077; set -o noclobber; printf '%s:%s\n' "$NODE_ROLE" "$NODE_ID" > "$path") ||
      wm_fail "Could not record required private log policy"
  fi
}

wm_complete_private_log_bootstrap() {
  local path="$WM_STATE_DIR/private-log-verified"
  (umask 077; set -o noclobber; printf '%s:%s\n' "$NODE_ROLE" "$NODE_ID" > "$path") &&
    sync "$path"
}

wm_verify_xui_private_log() (
  umask 077
  local db pid response
  db="$(wm_find_xui_db)" && [[ -n "$db" ]] || return 1
  response="$(mktemp)" || return 1
  trap 'rm -f -- "$response"' EXIT
  wm_xui_request_success POST /panel/api/xray/ json '{}' > "$response" || return 1
  pid="$(systemctl show "$XUI_SERVICE" -p MainPID --value)" || return 1
  wm_private_log_tool verify "$response" "$db" "$XUI_HOME" "$pid"
)

wm_prepare_xui_private_log() {
  wm_private_log_tool prepare || return 1
  systemctl is-active --quiet logrotate.timer || return 1
  logrotate --debug --state /dev/null /etc/logrotate.conf >/dev/null 2>&1
}

wm_bootstrap_xui_private_log() (
  set -e
  umask 077
  local db pid payload response intent before
  db="$(wm_find_xui_db)" && [[ -n "$db" ]] || return 1
  response="$(mktemp)" || return 1
  before=""
  # The subshell owns these temporary files; no raw response is logged.
  trap 'rm -f -- "$response"; [[ -z "$before" ]] || rm -f -- "$before"' EXIT
  wm_private_log_tool empty "$db" || return 1
  wm_xui_request_success POST /panel/api/xray/ json '{}' > "$response" || return 1
  pid="$(systemctl show "$XUI_SERVICE" -p MainPID --value)" || return 1
  if wm_private_log_tool verify "$response" "$db" "$XUI_HOME" "$pid" 2>/dev/null; then
    return 0
  fi
  payload="$(wm_private_log_tool payload "$response")" || return 1
  before="$(mktemp)" || return 1
  cp -- "$response" "$before" || return 1
  intent="$WM_STATE_DIR/private-log-dispatched"
  (set -o noclobber; printf '%s\n' PRIVATE_XRAY_LOG_V1 > "$intent") || {
    wm_warn "Private Xray log change already dispatched; reconcile without repeating"
    return 1
  }
  sync "$intent" || return 1
  wm_xui_request_success POST /panel/api/xray/update form "$payload" >/dev/null || return 1
  systemctl restart "$XUI_SERVICE" || return 1
  wm_xui_wait_ready || return 1
  wm_xui_request_success POST /panel/api/xray/ json '{}' > "$response" || return 1
  wm_private_log_tool compare "$before" "$response" || return 1
  pid="$(systemctl show "$XUI_SERVICE" -p MainPID --value)" || return 1
  # Panel readiness may precede the core opening its sink. Use the same
  # read-back snapshot and PID; do not dispatch the write a second time.
  local attempt
  for ((attempt=1; attempt<12; attempt++)); do
    wm_private_log_tool verify "$response" "$db" "$XUI_HOME" "$pid" 2>/dev/null && return 0
    sleep 1
  done
  wm_private_log_tool verify "$response" "$db" "$XUI_HOME" "$pid"
)

wm_configure_3xui_panel() {
  wm_info "Inspecting 3X-UI panel installation"

  local db=""
  db="$(wm_find_xui_db || true)"
  if [[ -n "$db" ]]; then
    mkdir -p "$WM_STATE_DIR/backups"
    local backup
    backup="$(mktemp "$WM_STATE_DIR/backups/x-ui.$(date +%Y%m%d%H%M%S).XXXXXX.db.bak")" ||
      wm_fail "Could not create a private 3X-UI backup"
    if ! cp -- "$db" "$backup"; then
      rm -f -- "$backup"
      wm_fail "Could not preserve the 3X-UI database backup"
    fi
    echo "XUI_DB=\"${db}\"" >> "$WM_STATE_DIR/config.env"
    wm_success "Detected 3X-UI database: $db"
  else
    wm_warn "Could not detect 3X-UI database automatically"
  fi

  if systemctl is-active --quiet "$XUI_SERVICE"; then
    wm_update_config_json_xui_installation "$db" "running"
    wm_success "3X-UI panel configuration recorded in config.json"
  else
    wm_update_config_json_xui_installation "$db" "not-running"
    wm_fail "3X-UI service is not running"
  fi
}
