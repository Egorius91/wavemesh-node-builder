#!/usr/bin/env bash

# This is an install-time policy, not a migration of existing nodes.
wm_select_install_ingress_mode() {
  local existing
  WM_EXIT_PRIVATE=0
  [[ "$NODE_ROLE" == exit ]] || return 0
  if [[ -f "$WM_STATE_DIR/exit-private-ingress" && ! -L "$WM_STATE_DIR/exit-private-ingress" ]]; then
    WM_EXIT_PRIVATE=1
    return 0
  fi
  for existing in "$WM_CONFIG_JSON" "$WM_STATE_DIR/config.env" "$@"; do
    [[ ! -e "$existing" && ! -L "$existing" ]] || return 0
  done
  WM_EXIT_PRIVATE=1
}

wm_record_install_ingress_mode() {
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

wm_nginx_private_exit_http_site() {
  cat <<EOF
server {
    listen 80;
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

wm_configure_nginx_https() {
  wm_info "Configuring nginx HTTPS reverse proxy"
  local panel_path_no_slash renderer
  panel_path_no_slash="${PANEL_PATH%/}"
  renderer="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/nginx_renderer.py"
  python3 "$renderer" --config "$WM_CONFIG_JSON" --output /etc/nginx/wavemesh-managed-locations.conf
  chmod 0644 /etc/nginx/wavemesh-managed-locations.conf
  if [[ "${WM_EXIT_PRIVATE:-0}" == 1 ]]; then
    wm_nginx_private_exit_https_site > /etc/nginx/sites-available/wavemesh-node.conf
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
  nginx -t
  systemctl reload nginx
  wm_success "nginx HTTPS config ready"
}
