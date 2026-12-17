#!/usr/bin/env bash
set -Eeuo pipefail

if ! command -v python3 >/dev/null 2>&1; then
  python3() { python "$@"; }
  export -f python3
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
wm_success() { :; }
wm_warn() { printf '%s\n' "$*" >&2; }
PANEL_PORT=50000
PANEL_PATH=/panel-test/
PANEL_TOKEN=""

# shellcheck source=scripts/lib/xui_api.sh
source "$ROOT_DIR/scripts/lib/xui_api.sh"

printf '{"success":true}' | wm_xui_response_success
if printf '{"success":false,"msg":"expected"}' | wm_xui_response_success; then
  echo "success=false was accepted" >&2
  exit 1
fi

# Exercise the real shell functions after TLS/panel setup, with no network or
# install.sh replay. Only curl is replaced; state is written by the adapter.
csrf_resume_fixture() (
  local mode="$1" work result
  work="$(mktemp -d)"
  trap 'rm -rf -- "$work"' EXIT
  XUI_COOKIE_JAR="$work/cookies"
  XUI_CSRF_TOKEN="synthetic-stale"
  WM_CONFIG_JSON="$work/config.json"
  PANEL_USERNAME=fixture-user
  PANEL_PASSWORD=fixture-login
  PANEL_TOKEN=""
  printf 'fixture TLS, keep\n' > "$work/tls.pem"
  printf '{"panel":{"path":"/panel-test/","untouched":true},"site":{"identity":"fixture"}}\n' > "$WM_CONFIG_JSON"
  cp "$WM_CONFIG_JSON" "$work/config.original"
  wm_export_config_env_from_json() { :; }
  curl() {
    local method=GET url="" status=200 output="" write="" auth="" payload="" body=""
    [[ "$1" == -q ]] || return 2
    shift
    while (( $# )); do
      case "$1" in
        -X|--request) method="$2"; shift ;;
        --output) output="$2"; shift ;;
        --write-out) write="$2"; shift ;;
        -H)
          if [[ "$2" == @- ]]; then IFS= read -r auth || return 2; fi
          shift ;;
        --data-binary)
          [[ "$2" == @/dev/fd/3 ]] || return 2
          IFS= read -r payload <&3 || [[ -n "$payload" ]] || return 2
          shift ;;
        -b|-c) [[ "$2" == "$XUI_COOKIE_JAR" ]] || return 2; shift ;;
        --max-time|--connect-timeout) shift ;;
        http://127.0.0.1:50000/panel-test/*) url="${1#http://127.0.0.1:50000/panel-test}" ;;
        -fsS|--silent|--show-error) ;;
        *) return 2 ;;
      esac
      shift
    done
    printf '%s %s\n' "$method" "$url" >> "$work/events"
    case "$method $url" in
      'GET /csrf-token')
        if [[ "$(cat "$XUI_COOKIE_JAR")" == fixture-cookie ]]; then
          case "$mode" in
            refresh_error) return 22 ;;
            refresh_bad) body='{"success":true,"obj":"synthetic-invalid\r\nInjected: test"}' ;;
            refresh_null) body='{"success":true,"obj":null}' ;;
            refresh_reject) body='{"success":false,"obj":"synthetic-invalid"}' ;;
            refresh_redirect) body='{"success":true,"obj":"fixture-after"}'; status=302 ;;
            *) body='{"success":true,"obj":"fixture-after"}' ;;
          esac
        else
          body='{"success":true,"obj":"fixture-before"}'
        fi ;;
      'POST /login')
        [[ "$auth" == 'X-CSRF-Token: fixture-before' && "$payload" == *fixture-login* ]] || return 2
        printf 'fixture-cookie' > "$XUI_COOKIE_JAR"
        body='{"success":true}' ;;
      'GET /panel/api/openapi.json') body="$(cat "$ROOT_DIR/tests/fixtures/xui-openapi.json")" ;;
      'GET /panel/api/setting/apiTokens')
        if [[ -f "$work/created" ]]; then
          body='{"success":true,"obj":[{"name":"wavemesh-node-builder"}]}'
        else
          body='{"success":true,"obj":[]}'
        fi ;;
      'POST /panel/api/setting/apiTokens/create')
        [[ "$auth" == 'X-CSRF-Token: fixture-after' && "$payload" == *wavemesh-node-builder* ]] || return 2
        : > "$work/created"
        if [[ "$mode" == lost_create ]]; then return 28; fi
        body='{"success":true,"obj":{"token":"fixture-bearer"}}' ;;
      'GET /panel/api/inbounds/list')
        [[ "$auth" == 'Authorization: Bearer fixture-bearer' ]] || return 2
        body='{"success":true,"obj":[]}' ;;
      *) return 2 ;;
    esac
    if [[ -n "$output" ]]; then printf '%s' "$body" > "$output"; else printf '%s' "$body"; fi
    if [[ "$write" == $'\n%{http_code}' ]]; then printf '\n%s' "$status"; else printf '%s' "$status"; fi
  }
  result=0
  wm_xui_bootstrap_api_token >"$work/stdout" 2>"$work/stderr" || result=$?
  case "$mode" in
    success)
      [[ "$result" == 0 && "$PANEL_TOKEN" == fixture-bearer ]]
      [[ "$(head -n 3 "$work/events")" == $'GET /csrf-token\nPOST /login\nGET /csrf-token' ]]
      WM_CONFIG_JSON="$WM_CONFIG_JSON" python3 - <<'PY'
import json, os
from pathlib import Path
data = json.loads(Path(os.environ["WM_CONFIG_JSON"]).read_text())
assert data["panel"]["untouched"] is True and data["panel"]["path"] == "/panel-test/"
assert data["site"] == {"identity":"fixture"}
assert data["panel"]["api_auth"]["mode"] == "bearer"
assert data["installation"]["xui"]["adapter"]["capabilities"]["api_token_create"]
PY
      wm_xui_bootstrap_api_token >>"$work/stdout" 2>>"$work/stderr"
      [[ "$(grep -c '^POST /panel/api/setting/apiTokens/create$' "$work/events")" == 1 ]] ;;
    lost_create)
      [[ "$result" != 0 && -z "$PANEL_TOKEN" ]]
      if wm_xui_bootstrap_api_token >>"$work/stdout" 2>>"$work/stderr"; then return 1; fi
      [[ "$(grep -c '^POST /panel/api/setting/apiTokens/create$' "$work/events")" == 1 ]]
      cmp "$work/config.original" "$WM_CONFIG_JSON" ;;
    *)
      [[ "$result" != 0 && -z "$XUI_CSRF_TOKEN" && ! -e "$XUI_COOKIE_JAR" ]]
      ! grep -q '^POST /panel/api/setting/apiTokens/create$' "$work/events" || return 1
      cmp "$work/config.original" "$WM_CONFIG_JSON" ;;
  esac
  [[ "$(cat "$work/tls.pem")" == 'fixture TLS, keep' ]]
  ! grep -Eqi 'fixture-(before|after|bearer|login|cookie)|synthetic-(invalid|stale)' "$work/stdout" "$work/stderr"
)

for csrf_case in success refresh_error refresh_bad refresh_null refresh_reject refresh_redirect lost_create; do
  csrf_resume_fixture "$csrf_case"
done
printf '%s\n' 'CSRF rotation and one-shot partial-install resume: OK'

wm_xui_request() {
  cat "$ROOT_DIR/tests/fixtures/xui-openapi.json"
}
capabilities="$(wm_xui_discover_capabilities)"
CAPABILITIES="$capabilities" python3 - <<'PY'
import json, os
data=json.loads(os.environ["CAPABILITIES"])
assert data and all(data.values())
PY

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT
token_rows='[]'
wm_xui_login() { return 0; }
wm_xui_discover_capabilities() { printf '{}'; }
wm_export_config_env_from_json() { return 0; }
wm_xui_store_api_state() { printf '%s' "$1" > "$tmp_dir/saved"; }
wm_xui_request_success() {
  case "$1 $2" in
    'GET /panel/api/setting/apiTokens') printf '{"obj":%s}' "$token_rows" ;;
    'GET /panel/api/inbounds/list') [[ "$PANEL_TOKEN" == test-token ]] ;;
    'POST /panel/api/setting/apiTokens/create')
      printf 'create\n' >> "$tmp_dir/creates"
      printf '{"obj":{"token":"test-token"}}'
      ;;
    *) return 1 ;;
  esac
}

wm_xui_bootstrap_api_token
[[ "$PANEL_TOKEN" == test-token && "$(cat "$tmp_dir/saved")" == test-token ]]
wm_xui_bootstrap_api_token
[[ "$(wc -l < "$tmp_dir/creates")" -eq 1 ]]

PANEL_TOKEN=""
token_rows='[{"name":"wavemesh-node-builder"}]'
if wm_xui_bootstrap_api_token; then
  echo "a previous create with no saved bearer was accepted" >&2
  exit 1
fi
[[ "$(wc -l < "$tmp_dir/creates")" -eq 1 ]]

echo "xui api adapter tests: OK"
