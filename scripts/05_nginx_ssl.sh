#!/usr/bin/env bash

# This is an install-time policy, not a migration of existing nodes.
wm_select_install_ingress_mode() {
  local existing saved entry_marker="$WM_STATE_DIR/entry-private-ingress"
  WM_EXIT_PRIVATE=0
  WM_ENTRY_PRIVATE=0
  WM_PRIVATE_LOG_FRESH=0
  if [[ -e "$entry_marker" || -L "$entry_marker" ]]; then
    [[ "$NODE_ROLE" == entry && -f "$entry_marker" && ! -L "$entry_marker" ]] ||
      wm_fail "Existing private Entry ingress belongs to another role or an unsafe marker"
    IFS= read -r saved < "$entry_marker" || wm_fail "Unreadable private Entry ingress marker"
    [[ "$saved" == "$NODE_ID" ]] || wm_fail "Private Entry ingress marker belongs to another node"
    WM_ENTRY_PRIVATE=1
    return 0
  fi
  if [[ "${WM_PRIVATE_ENTRY_REQUESTED:-0}" == 1 ]]; then
    [[ "$NODE_ROLE" == entry ]] || wm_fail "--private-entry-panel requires the Entry role"
    for existing in "$WM_CONFIG_JSON" "$WM_STATE_DIR/config.env" "$@"; do
      [[ ! -e "$existing" && ! -L "$existing" ]] ||
        wm_fail "--private-entry-panel requires a fresh Entry installation"
    done
    WM_ENTRY_PRIVATE=1
    WM_PRIVATE_LOG_FRESH=1
    return 0
  fi
  if [[ "$NODE_ROLE" == entry ]]; then
    for existing in "$WM_CONFIG_JSON" "$WM_STATE_DIR/config.env" "$@"; do
      [[ ! -e "$existing" && ! -L "$existing" ]] || return 0
    done
    WM_ENTRY_PRIVATE=1
    WM_PRIVATE_LOG_FRESH=1
    return 0
  fi
  [[ "$NODE_ROLE" == exit ]] || return 0
  if [[ -f "$WM_STATE_DIR/exit-private-ingress" && ! -L "$WM_STATE_DIR/exit-private-ingress" ]]; then
    WM_EXIT_PRIVATE=1
    return 0
  fi
  for existing in "$WM_CONFIG_JSON" "$WM_STATE_DIR/config.env" "$@"; do
    [[ ! -e "$existing" && ! -L "$existing" ]] || return 0
  done
  WM_EXIT_PRIVATE=1
  WM_PRIVATE_LOG_FRESH=1
}

wm_record_install_ingress_mode() {
  if [[ "${WM_ENTRY_PRIVATE:-0}" == 1 ]]; then
    local entry_marker="$WM_STATE_DIR/entry-private-ingress"
    [[ ! -L "$entry_marker" ]] || wm_fail "Unsafe Entry ingress marker"
    if [[ ! -f "$entry_marker" ]]; then
      (umask 077; set -o noclobber; printf '%s\n' "$NODE_ID" > "$entry_marker") ||
        wm_fail "Could not record private Entry ingress before install"
    fi
    return 0
  fi
  [[ "${WM_EXIT_PRIVATE:-0}" == 1 ]] || return 0
  local marker="$WM_STATE_DIR/exit-private-ingress"
  [[ ! -L "$marker" ]] || wm_fail "Unsafe Exit ingress marker"
  if [[ ! -f "$marker" ]]; then
    (umask 077; set -o noclobber; : > "$marker") ||
      wm_fail "Could not record private Exit ingress before install"
  fi
}

wm_nginx_private_exit_static_locations() {
  # Keep the site's contract without serving an arbitrary file or directory.
  local asset
  printf '%s\n' "    location = / { root ${WM_SITE_DIR}; disable_symlinks on; try_files /index.html =404; }"
  for asset in index.html about.html services.html contact.html favicon.svg robots.txt sitemap.xml \
      assets/style.css assets/site.js assets/img/hero.jpg assets/img/detail.jpg assets/img/hero.svg assets/img/detail.svg; do
    printf '%s\n' "    location = /${asset} { root ${WM_SITE_DIR}; disable_symlinks on; try_files \$uri =404; }"
  done
  printf '%s\n' '    location / { return 404; }'
}

wm_nginx_assert_private_entry_host() {
  [[ "$DOMAIN" =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]] ||
    wm_fail "Private Entry requires a literal lowercase DNS name"
  local path
  # The managed vhost includes exactly one generated file. Do not silently
  # publish unrelated stock/custom vhosts on a new private Entry.
  for path in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
    [[ -e "$path" || -L "$path" ]] || continue
    case "$path" in
      /etc/nginx/sites-enabled/default) ;;
      /etc/nginx/sites-enabled/wavemesh-node.conf)
        [[ -L "$path" && "$(readlink -- "$path")" == /etc/nginx/sites-available/wavemesh-node.conf ]] ||
          wm_fail "Unexpected managed vhost link";;
      *) wm_fail "Unexpected nginx vhost; private Entry will not publish it";;
    esac
  done
}

# Restricted static and ACME paths also protect the temporary HTTP listener.
wm_nginx_private_entry_http_site() {
  local panel_base
  panel_base="$(wm_nginx_private_entry_panel_base)" || return 1
  cat <<EOF
server {
    listen 80;
    listen [::]:80 ipv6only=on;
    server_name ${DOMAIN};
    access_log off;
    error_log /dev/null;

    if (\$host != "${DOMAIN}") { return 404; }
    location = ${panel_base} { return 404; }
    location ^~ ${panel_base}/ { return 404; }
    location ~ ^/\\.well-known/acme-challenge/[A-Za-z0-9_-]+\$ {
        root ${WM_CERTBOT_DIR};
        disable_symlinks on;
        try_files \$uri =404;
    }
EOF
  wm_nginx_private_exit_static_locations
  printf '%s\n' '}'
}

wm_nginx_private_entry_panel_base() {
  [[ "${PANEL_PATH:-}" =~ ^/([A-Za-z0-9_-]+/)+$ ]] || return 1
  printf '%s\n' "${PANEL_PATH%/}"
}

wm_nginx_private_entry_https_site() {
  wm_nginx_private_entry_http_site || return 1
  [[ "${XHTTP_PATH:-}" =~ ^/([A-Za-z0-9_-]+/)+$ ]] || return 1
  [[ "${XHTTP_LOCAL_PORT:-}" =~ ^[1-9][0-9]{0,4}$ ]] &&
    (( XHTTP_LOCAL_PORT >= 1024 && XHTTP_LOCAL_PORT <= 65535 )) || return 1
  cat <<EOF
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2 ipv6only=on;
    server_name ${DOMAIN};
    ssl_certificate /etc/letsencrypt/live/${DOMAIN}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${DOMAIN}/privkey.pem;
    access_log off;
    error_log /dev/null;

    if (\$host != "${DOMAIN}") { return 404; }
    include /etc/nginx/wavemesh-managed-locations.conf;

    location ^~ ${XHTTP_PATH} {
        proxy_pass http://127.0.0.1:${XHTTP_LOCAL_PORT};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-Host \$host;
        proxy_set_header X-Forwarded-Port 443;
        proxy_redirect off;
        proxy_connect_timeout 10s;
        proxy_send_timeout 300s;
        proxy_read_timeout 300s;
        send_timeout 300s;
        proxy_buffering off;
        proxy_request_buffering off;
    }
EOF
  wm_nginx_private_exit_static_locations
  printf '%s\n' '}'
}

wm_nginx_private_exit_http_site() {
  cat <<EOF
server {
    listen 80;
    listen [::]:80 ipv6only=on;
    server_name ${DOMAIN};
    access_log off;
    error_log /dev/null;

    location ~ ^/\.well-known/acme-challenge/[A-Za-z0-9_-]+\$ {
        root ${WM_CERTBOT_DIR};
        disable_symlinks on;
        try_files \$uri =404;
    }
EOF
  wm_nginx_private_exit_static_locations
  printf '%s\n' '}'
}

wm_nginx_private_exit_https_site() {
  wm_nginx_private_exit_http_site
  cat <<EOF
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2 ipv6only=on;
    server_name ${DOMAIN};
    ssl_certificate /etc/letsencrypt/live/${DOMAIN}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${DOMAIN}/privkey.pem;
    access_log off;
    error_log /dev/null;

    include /etc/nginx/wavemesh-managed-locations.conf;
EOF
  wm_nginx_private_exit_static_locations
  printf '%s\n' '}'
}

wm_configure_nginx_http() {
  wm_info "Configuring temporary nginx HTTP site"
  mkdir -p "$WM_CERTBOT_DIR"
  if [[ "${WM_EXIT_PRIVATE:-0}" == 1 ]]; then
    wm_nginx_private_exit_http_site > /etc/nginx/sites-available/wavemesh-node.conf
  elif [[ "${WM_ENTRY_PRIVATE:-0}" == 1 ]]; then
    wm_nginx_assert_private_entry_host
    wm_nginx_private_entry_http_site > /etc/nginx/sites-available/wavemesh-node.conf ||
      wm_fail "Private Entry HTTP configuration refused"
  else
  cat > /etc/nginx/sites-available/wavemesh-node.conf <<EOF
server {
    listen 80;
    server_name ${DOMAIN};
    access_log off;
    error_log /dev/null;

    location /.well-known/acme-challenge/ {
        root ${WM_CERTBOT_DIR};
    }

    location / {
        root ${WM_SITE_DIR};
        index index.html;
        try_files \$uri \$uri/ /index.html;
    }
}
EOF
  fi
  ln -sf /etc/nginx/sites-available/wavemesh-node.conf /etc/nginx/sites-enabled/wavemesh-node.conf
  rm -f /etc/nginx/sites-enabled/default
  nginx -t
  systemctl enable --now nginx
  systemctl reload nginx
  wm_success "Temporary HTTP site ready"
}

wm_obtain_ssl() {
  wm_info "Obtaining Let's Encrypt certificate for ${DOMAIN}"
  local email_args=()
  if [[ -n "${EMAIL}" ]]; then
    email_args=(--email "$EMAIL")
  else
    email_args=(--register-unsafely-without-email)
  fi
  if certbot certonly --webroot -w "$WM_CERTBOT_DIR" -d "$DOMAIN" --agree-tos --non-interactive "${email_args[@]}"; then
    wm_success "SSL certificate obtained"
  else
    wm_check_provider_ports_hint
    wm_fail "SSL certificate request failed"
  fi
}

wm_record_private_entry_vhost() (
  umask 077
  local record digest
  record="$(mktemp "$WM_STATE_DIR/.entry-vhost.XXXXXX")" || return 1
  trap 'rm -f -- "$record"' EXIT
  digest="$(sha256sum < /etc/nginx/sites-available/wavemesh-node.conf)" || return 1
  printf '%s\n' "${digest%% *}" > "$record" &&
    mv -T -- "$record" "$WM_STATE_DIR/entry-private-vhost.sha256"
)

wm_configure_nginx_https() {
  wm_info "Configuring nginx HTTPS reverse proxy"
  local panel_path_no_slash renderer
  panel_path_no_slash="${PANEL_PATH%/}"
  renderer="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/nginx_renderer.py"
  python3 "$renderer" --config "$WM_CONFIG_JSON" --output /etc/nginx/wavemesh-managed-locations.conf
  chmod 0644 /etc/nginx/wavemesh-managed-locations.conf
  if [[ "${WM_EXIT_PRIVATE:-0}" == 1 ]]; then
    wm_nginx_private_exit_https_site > /etc/nginx/sites-available/wavemesh-node.conf
  elif [[ "${WM_ENTRY_PRIVATE:-0}" == 1 ]]; then
    wm_nginx_private_entry_https_site > /etc/nginx/sites-available/wavemesh-node.conf ||
      wm_fail "Private Entry HTTPS configuration refused"
  else
  cat > /etc/nginx/sites-available/wavemesh-node.conf <<EOF
server {
    listen 80;
    server_name ${DOMAIN};
    access_log off;
    error_log /dev/null;

    location /.well-known/acme-challenge/ {
        root ${WM_CERTBOT_DIR};
    }

    location / {
        return 301 https://\$host\$request_uri;
    }
}

server {
    listen 443 ssl http2;
    server_name ${DOMAIN};

    ssl_certificate /etc/letsencrypt/live/${DOMAIN}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${DOMAIN}/privkey.pem;

    root ${WM_SITE_DIR};
    index index.html;

    include /etc/nginx/wavemesh-managed-locations.conf;

    location = ${panel_path_no_slash} {
        return 301 https://\$host${PANEL_PATH};
    }

    location ${PANEL_PATH} {
        proxy_pass http://127.0.0.1:${PANEL_PORT};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-Host \$host;
        proxy_set_header X-Forwarded-Port 443;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_redirect off;
    }

    location / {
        try_files \$uri \$uri/ /index.html;
    }

    location ${XHTTP_PATH} {
        proxy_pass http://127.0.0.1:${XHTTP_LOCAL_PORT};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-Host \$host;
        proxy_set_header X-Forwarded-Port 443;
        proxy_redirect off;
        proxy_connect_timeout 10s;
        proxy_send_timeout 300s;
        proxy_read_timeout 300s;
        send_timeout 300s;
        proxy_buffering off;
        proxy_request_buffering off;
    }

}
EOF
  fi
  nginx -t || wm_fail "Invalid nginx HTTPS configuration"
  systemctl reload nginx || wm_fail "Could not reload nginx HTTPS configuration"
  if [[ "${WM_ENTRY_PRIVATE:-0}" == 1 ]]; then
    wm_record_private_entry_vhost || wm_fail "Could not record private Entry vhost identity"
  fi
  wm_success "nginx HTTPS config ready"
}
