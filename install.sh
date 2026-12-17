#!/usr/bin/env bash
set -Eeuo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPTS_DIR="$PROJECT_DIR/scripts"

source "$SCRIPTS_DIR/00_common.sh"
source "$SCRIPTS_DIR/01_preflight.sh"
source "$SCRIPTS_DIR/02_firewall.sh"
source "$SCRIPTS_DIR/03_bbr.sh"
source "$SCRIPTS_DIR/04_web_identity.sh"
source "$SCRIPTS_DIR/05_nginx_ssl.sh"
source "$SCRIPTS_DIR/06_3xui.sh"
source "$SCRIPTS_DIR/07_xhttp_inbound.sh"
source "$SCRIPTS_DIR/08_subscriptions.sh"
source "$SCRIPTS_DIR/09_report.sh"
source "$SCRIPTS_DIR/10_diagnostics.sh"
source "$SCRIPTS_DIR/11_subscription_paths.sh"
source "$SCRIPTS_DIR/lib/native_subscription.sh"
source "$SCRIPTS_DIR/lib/private_entry_repair.sh"
source "$SCRIPTS_DIR/lib/incy_routing.sh"

main() {
  wm_banner
  wm_parse_args "$@"
  wm_ensure_root
  wm_collect_inputs
  # Must run before creating state, changing packages or touching an old panel.
  wm_incy_install_admission
  wm_select_install_ingress_mode /etc/nginx/sites-available/wavemesh-node.conf \
    /etc/nginx/sites-enabled/wavemesh-node.conf /etc/x-ui /usr/local/x-ui \
    /etc/systemd/system/x-ui.service /opt/wavemesh-node-agent
  wm_private_log_install_admission
  wm_private_entry_seed_admission
  wm_prepare_state_dir
  wm_record_private_log_bootstrap
  wm_record_install_ingress_mode
  wm_preflight_os
  if [[ "${WM_ENTRY_PRIVATE:-0}" == 1 ]]; then wm_nginx_assert_private_entry_host; fi
  wm_detect_public_ip
  wm_validate_dns
  wm_generate_random_values
  wm_write_config_env

  if [[ "${WM_ENTRY_PRIVATE:-0}" == 1 ]]; then
    wm_private_entry_prepackage_firewall
  fi
  wm_install_packages
  wm_setup_firewall
  wm_enable_bbr
  wm_generate_web_identity
  wm_configure_nginx_http
  if [[ "${WM_ENTRY_PRIVATE:-0}" == 1 ]]; then
    wm_publish_private_entry_port 80
  fi
  wm_obtain_ssl
  wm_install_3xui
  wm_configure_nginx_https
  wm_configure_3xui_panel
  wm_xui_bootstrap_api_token || wm_fail "Could not establish verified 3X-UI bearer API access"
  if [[ "${WM_PRIVATE_LOG_FRESH:-0}" == 1 ]]; then
    wm_bootstrap_xui_private_log || wm_fail "Private Xray log policy is not verified; no initial client or route was created"
  fi
  if [[ "${WM_PRIVATE_LOG_REQUIRED:-0}" == 1 ]]; then
    wm_verify_xui_private_log || wm_fail "Private Xray log runtime is not verified before subscription setup"
  fi
  wm_incy_prepare_source || wm_fail "Could not prepare validated INCY source"
  wm_native_apply_settings "$WM_CONFIG_JSON" "$INCY_ROUTING_SOURCE" || wm_fail "Could not configure 3X-UI native subscription backend through the API"
  wm_assert_xui_builtin_sub_loopback
  if [[ "${WM_PRIVATE_LOG_REQUIRED:-0}" == 1 ]]; then
    wm_verify_xui_private_log || wm_fail "Private Xray log runtime changed during subscription setup"
    if [[ "${WM_PRIVATE_LOG_FRESH:-0}" == 1 ]]; then
      wm_complete_private_log_bootstrap || wm_fail "Private Xray log verification receipt could not be finalized"
    fi
  fi
  if [[ "${WM_ENTRY_PRIVATE:-0}" == 1 ]]; then
    wm_publish_private_entry_port 443
  fi
  case "$NODE_ROLE" in
    standalone)
      wm_create_clients
      wm_create_xhttp_inbound
      wm_native_validate_public "$WM_CONFIG_JSON" || wm_fail "Native subscription validation failed"
      wm_run_diagnostics
      ;;
    entry)
      if [[ "${WM_ENTRY_PRIVATE:-0}" == 1 ]]; then
        wm_verify_firewall final "${WM_FIREWALL_SSH_PORTS[@]}"
        wm_xui_port_is_loopback "$PANEL_PORT" || wm_fail "Entry panel must listen only on IPv4 loopback"
        wm_xui_local_ready || wm_fail "Entry panel or local subscription endpoint is not ready"
      fi
      wm_private_entry_seed_intent
      wm_create_clients
      wm_info "Entry base installed; add Exit manifests with wavemesh cascade add-exit"
      ;;
    exit)
      wm_verify_firewall final "${WM_FIREWALL_SSH_PORTS[@]}"
      wm_xui_port_is_loopback "$PANEL_PORT" || wm_fail "Exit panel must listen only on IPv4 loopback"
      wm_xui_local_ready || wm_fail "Exit panel or local subscription endpoint is not ready"
      wm_info "Exit base installed; create relay peers with wavemesh exit peer create"
      ;;
  esac
  wm_write_reports
  wm_print_telegram_bot_connection_info
  wm_install_cli

  wm_success "WaveMesh node builder completed. Report: /root/wavemesh-node-report.txt"
}

main "$@"
