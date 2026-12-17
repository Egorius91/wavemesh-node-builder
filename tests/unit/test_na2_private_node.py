import copy
import os
import socket
import time
from contextlib import closing
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
from unittest.mock import patch
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import nginx_renderer as renderer
import private_log_bootstrap as log
import private_entry_vhost as guard
import exit_firewall as firewall

PANEL = "/test-private-panel/"
XHTTP = "/api/bootstrap-test/"
SUB = "/abcdefghij/abcdefghijklmnopqr/"
TEMPLATE = {"log": {"loglevel": "info"}, "outbounds": [{"tag": "unchanged"}]}


def entry():
    return {
        "node": {"role": "entry"},
        "server": {"domain": "entry.example.invalid"},
        "panel": {"path": PANEL, "listen_port": 48920, "public_ingress": False},
        "network": {"xhttp": {"path": XHTTP, "port": 24001},
                    "subscription": {"backend": "xui-native", "path": SUB,
                                     "edge_v1": True, "local_port": 2096}},
        "routes": [{"id": "test", "kind": "cascade", "entry": {
            "public_path": "/relay/test-route-123456/", "local_port": 24002}}],
    }


def reply(template):
    return {"obj": {"xraySetting": template, "outboundTestUrl": "https://example.invalid/generate_204"}}


class PrivateEntry(unittest.TestCase):
    def test_includes_keep_real_services_and_only_deny_panel(self):
        rendered = renderer.render(entry())
        self.assertIn(f"location = {PANEL[:-1]} {{ return 404; }}", rendered)
        self.assertIn(f"location ^~ {PANEL} {{ return 404; }}", rendered)
        self.assertIn("proxy_pass http://127.0.0.1:2096;", rendered)
        self.assertIn("proxy_pass http://127.0.0.1:24002;", rendered)
        self.assertIn("add_header X-WM-Route", rendered)
        self.assertNotIn(":48920", rendered)
        cfg = entry()
        cfg["panel"]["public_ingress"] = True
        self.assertNotIn(f"location ^~ {PANEL} {{ return 404; }}", renderer.render(cfg))

    def test_port_collisions_fail(self):
        for port in (48920, 62789, 2096, 80, 443, 0, 65536, True, "024002"):
            with self.subTest(port=port):
                cfg = entry()
                cfg["routes"][0]["entry"]["local_port"] = port
                with self.assertRaises(ValueError):
                    renderer.render(cfg)
        for value in (48920, 24002):
            cfg = entry()
            cfg["network"]["xhttp"]["port"] = value
            with self.assertRaises(ValueError):
                renderer.render(cfg)

    def test_path_collisions_fail(self):
        for path in (PANEL + "longer/", XHTTP + "longer/", "/api/", "/bad;space-here/"):
            with self.subTest(path=path):
                cfg = entry()
                cfg["routes"][0]["entry"]["public_path"] = path
                with self.assertRaises(ValueError):
                    renderer.render(cfg)

    def test_staged_firewall(self):
        def rows(*ports):
            result = ["Status: active"]
            for port, verb in ((48920, "DENY"), (2096, "DENY"), *((x, "ALLOW") for x in ports)):
                result.extend((f"[1] {port}/tcp {verb} IN Anywhere",
                               f"[2] {port}/tcp (v6) {verb} IN Anywhere (v6)"))
            return "\n".join(result)
        firewall.audit(rows(), "fenced", 48920)
        firewall.audit(rows(80), "web80", 48920)
        firewall.audit(rows(80, 443), "web443", 48920)
        with self.assertRaises(ValueError):
            firewall.audit(rows(80), "web443", 48920)
        with self.assertRaises(ValueError):
            firewall.audit(rows() + "\n[3] 48920/tcp ALLOW IN Anywhere", "fenced", 48920)

    def test_private_entry_phase_rules_restrict_443(self):
        acl = "\n".join(("Status: active",
            "[1] 48920/tcp DENY IN Anywhere", "[2] 2096/tcp DENY IN Anywhere",
            "[3] 48920/tcp (v6) DENY IN Anywhere (v6)", "[4] 2096/tcp (v6) DENY IN Anywhere (v6)",
            "[5] 80/tcp ALLOW IN Anywhere", "[6] 80/tcp (v6) ALLOW IN Anywhere (v6)"))
        listeners = "\n".join(
            f'tcp LISTEN 0 128 {host}:{port} *:* users:(("nginx",pid=20,fd=5))'
            for host in ("0.0.0.0", "[::]") for port in (80, 443))
        targets = "198.51.100.10\n2001:db8::1"
        allowed = ("\n[7] 198.51.100.10 443/tcp ALLOW IN Anywhere"
                   "\n[8] 2001:db8::1 443/tcp (v6) ALLOW IN Anywhere (v6)")
        no_http = "\n".join(acl.splitlines()[:-2])
        firewall.audit_private_entry(no_http, "fenced", 48920, listeners, published=targets)
        firewall.audit_private_entry(acl, "pre443", 48920, listeners, published=targets)
        firewall.audit_private_entry(acl + allowed, "web443", 48920, listeners, published=targets)
        for phase in ("before", "fenced", "pre80"):
            with self.assertRaises(ValueError):
                firewall.audit_private_entry(acl, phase, 48920, listeners, published=targets)
        deny = "\n[7] 443/tcp DENY IN Anywhere"
        for phase, rules in (("pre443", acl + deny), ("web443", acl + deny + allowed)):
            with self.assertRaises(ValueError):
                firewall.audit_private_entry(rules, phase, 48920, listeners, published=targets)
        for phase, rule, sockets in (
            ("fenced", allowed, listeners),
            ("web80", allowed, listeners),
            ("web443", "\n[7] 443/tcp ALLOW IN Anywhere", listeners),
            ("web443", allowed.replace("2001:db8::1", "2001:db8::2"), listeners),
            ("web443", allowed, listeners.replace("[::]:443", "[::1]:443")),
            ("fenced", "", listeners),
        ):
            with self.subTest(phase=phase, rule=rule):
                test = acl + rule if phase != "fenced" or rule else acl.replace(
                    "[1] 48920/tcp DENY IN Anywhere", "[0] 48920/tcp REJECT IN Anywhere\n[1] 48920/tcp DENY IN Anywhere")
                with self.assertRaises(ValueError):
                    firewall.audit_private_entry(test, phase, 48920, sockets, published=targets)

    def test_effective_vhost_canonical_and_include(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("requires Linux nginx-style paths")
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            enabled, vhost, managed = map(folder.joinpath, ("enabled", "vhost", "routes"))
            text = f"server {{ include {managed}; }}".replace(" include", "\n include")
            vhost.write_text(text)
            routes = renderer.render(entry())
            managed.write_text(routes)
            raw = f"# configuration file {enabled}:\n{text}\n\n# configuration file {managed}:\n{routes}\n"
            guard.validate(raw, entry(), vhost, enabled, managed)
            for changed in (raw.replace(str(enabled), str(vhost), 1),
                            raw.replace("access_log off;", "access_log on;"),
                            raw + "# configuration file /etc/nginx/extra.conf:\nserver { listen 443; }\n"):
                with self.assertRaises(ValueError):
                    guard.validate(changed, entry(), vhost, enabled, managed)

    def test_seed_retry_does_not_touch_existing_pair(self):
        bash = shutil.which("bash") if sys.platform != "win32" else str(Path("C:/Program Files/Git/usr/bin/bash.exe"))
        if not bash or not Path(bash).is_file():
            self.skipTest("requires Linux/Git Bash")
        commands = """
set -eu
export PATH=/usr/bin:$PATH
source scripts/06_3xui.sh
wm_fail(){ exit 42; }
d="$(mktemp -d)"
trap 'rm -f -- "$d/config.json" "$d/private-entry-seed-dispatched" "$d/private-log-dispatched" "$d/private-log-required" "$d/private-log-verified"; rmdir -- "$d"' EXIT
WM_STATE_DIR="$d"; WM_CONFIG_JSON="$d/config.json"; NODE_ROLE=entry; NODE_ID=entry-test
WM_PRIVATE_LOG_FRESH=0; WM_ENTRY_PRIVATE=1
touch "$d/private-log-dispatched"
if (wm_private_log_install_admission); then exit 1; fi
printf 'entry:entry-test\n' > "$d/private-log-required"
if (wm_private_log_install_admission); then exit 1; fi
printf 'entry:entry-test\n' > "$d/private-log-verified"
wm_private_log_install_admission
[[ "$WM_PRIVATE_LOG_REQUIRED" == 1 && "$WM_PRIVATE_LOG_FRESH" == 0 ]]
printf '{"node":{"role":"entry","id":"entry-test"},"panel":{"public_ingress":false},"clients":[],"routes":[],"exits":[],"relay_peers":[]}\n' > "$d/config.json"
"""+"""
if [[ "$(uname -s)" == Linux ]]; then
  wm_private_entry_seed_admission
  sed -i 's/"routes":\\[\\]/"routes":[{"id":"existing-route"}]/' "$d/config.json"
  if (wm_private_entry_seed_admission); then exit 1; fi
fi
touch "$d/private-entry-seed-dispatched"
if (wm_private_entry_seed_admission); then exit 1; fi
"""
        subprocess.run([bash, "-c", commands], cwd=ROOT, check=True)

    def test_repair_rejects_unverified_vhost(self):
        bash = shutil.which("bash") if sys.platform != "win32" else str(Path("C:/Program Files/Git/usr/bin/bash.exe"))
        if not bash or not Path(bash).is_file():
            self.skipTest("requires Linux/Git Bash")
        commands = """
set -eu
export PATH=/usr/bin:$PATH
source scripts/lib/private_entry_repair.sh
d="$(mktemp -d)"
trap 'rm -f -- "$d/vhost" "$d/entry-private-ingress" "$d/entry-private-vhost.sha256"; rmdir -- "$d"' EXIT
printf 'local entry\\n' > "$d/vhost"
wm_private_entry_repair_guard "$d" "$d/vhost"
printf 'entry-synthetic\\n' > "$d/entry-private-ingress"
if wm_private_entry_repair_guard "$d" "$d/vhost"; then exit 1; fi
sha256sum < "$d/vhost" | cut -d ' ' -f 1 > "$d/entry-private-vhost.sha256"
wm_private_entry_repair_guard "$d" "$d/vhost"
printf 'wrong route\\n' > "$d/vhost"
if wm_private_entry_repair_guard "$d" "$d/vhost"; then exit 1; fi
"""
        subprocess.run([bash, "-c", commands], cwd=ROOT, check=True)

    def vhost(self):
        bash = shutil.which("bash") if sys.platform != "win32" else str(Path("C:/Program Files/Git/usr/bin/bash.exe"))
        if bash and not Path(bash).is_file():
            bash = None
        if not bash:
            self.skipTest("requires Linux/Git Bash")
        commands = """
set -eu
export PATH=/usr/bin:$PATH
source scripts/05_nginx_ssl.sh
DOMAIN=entry.example.invalid
PANEL_PATH=/test-private-panel/
XHTTP_PATH=/api/bootstrap-test/
XHTTP_LOCAL_PORT=24001
WM_SITE_DIR=/var/www/wavemesh-site
WM_CERTBOT_DIR=/var/www/certbot
wm_nginx_private_entry_https_site
"""
        return subprocess.check_output([bash, "-c", commands], cwd=ROOT, text=True)

    def test_vhost_separation(self):
        source = self.vhost()
        for marker in ("listen [::]:80", "listen [::]:443 ssl",
                       "acme-challenge", "disable_symlinks on",
                       "if ($host !=", "location / { return 404; }",
                       "proxy_pass http://127.0.0.1:24001;", "include /etc/nginx/wavemesh-managed-locations.conf;"):
            self.assertIn(marker, source)
        self.assertEqual(source.count("proxy_pass"), 1)
        self.assertNotIn("try_files $uri $uri/", source)

    def test_linux_nginx_dual_stack_closed_panel(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("requires Linux nginx")
        nginx = shutil.which("nginx")
        if not nginx:
            if os.environ.get("WAVEMESH_REQUIRE_NGINX_TESTS") == "1":
                self.fail("required native nginx unavailable")
            self.skipTest("nginx unavailable")
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            sh = folder / "cert"
            subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "ec",
                            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "1",
                            "-subj", "/CN=entry.example.invalid", "-addext",
                            "subjectAltName=DNS:entry.example.invalid", "-keyout", str(sh) + ".key",
                            "-out", str(sh) + ".pem"], check=True, capture_output=True, timeout=30)
            (folder / "static").mkdir()
            (folder / "static/index.html").write_text("synthetic-public-site")
            (folder / "static/unlisted.txt").write_text("synthetic-private-file")
            challenge = folder / "acme/.well-known/acme-challenge"
            challenge.mkdir(parents=True)
            (challenge / "fixture_token").write_text("synthetic-acme")
            (folder / "locations").write_text(renderer.render(entry()))
            def port():
                with socket.socket() as sock:
                    sock.bind(("127.0.0.1", 0))
                    return sock.getsockname()[1]
            http, https = port(), port()
            self.assertNotEqual(http, https)
            source = self.vhost()
            for a, b in (
                ("listen 80;", f"listen 127.0.0.1:{http};"),
                ("listen [::]:80 ipv6only=on;", f"listen [::1]:{http};"),
                ("listen 443 ssl http2;", f"listen 127.0.0.1:{https} ssl;"),
                ("listen [::]:443 ssl http2 ipv6only=on;", f"listen [::1]:{https} ssl;"),
                ("/var/www/wavemesh-site", str(folder / "static")),
                ("/var/www/certbot", str(folder / "acme")),
                ("/etc/nginx/wavemesh-managed-locations.conf", str(folder / "locations")),
                ("/etc/letsencrypt/live/entry.example.invalid/fullchain.pem", str(sh) + ".pem"),
                ("/etc/letsencrypt/live/entry.example.invalid/privkey.pem", str(sh) + ".key"),
            ):
                source = source.replace(a, b)
            conf = folder / "nginx.conf"
            conf.write_text("pid nginx.pid; error_log stderr; events {} http {" + source + "}")
            argv = [nginx, "-p", work + "/", "-c", str(conf)]
            subprocess.run(argv + ["-t"], check=True, capture_output=True, timeout=20)
            server = subprocess.Popen(argv + ["-g", "daemon off;"], stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL)
            def fetch(host, addr, number, scheme, path):
                url = f"{scheme}://entry.example.invalid:{number}{path}"
                response = subprocess.run(["curl", "-q", "--noproxy", "*", "--silent", "--show-error",
                                           "--max-time", "3", "--resolve", f"entry.example.invalid:{number}:{addr}",
                                           "--cacert", str(sh) + ".pem", "-H", f"Host: {host}",
                                           "-w", "|%{http_code}", url],
                                          text=True, capture_output=True, timeout=5)
                return response.returncode, response.stdout
            try:
                for _ in range(25):
                    if fetch("entry.example.invalid", "127.0.0.1", http, "http", "/")[0] == 0:
                        break
                    time.sleep(.2)
                for addr in ("127.0.0.1", "[::1]"):
                    for scheme, number in (("http", http), ("https", https)):
                        with self.subTest(addr=addr, scheme=scheme):
                            expected = fetch("entry.example.invalid", addr, number, scheme, "/")
                            self.assertEqual(expected, (0, "synthetic-public-site|200"))
                            for path in (PANEL, PANEL[:-1], PANEL + "panel/api/server/logs/", "/unlisted.txt"):
                                rc, response = fetch("entry.example.invalid", addr, number, scheme, path)
                                # The legacy native-log deny remains explicit under HTTPS.
                                denied = "|403" if scheme == "https" and path.endswith("/logs/") else "|404"
                                self.assertEqual((rc, response[-4:]), (0, denied), path)
                            rc, response = fetch("other.example.invalid", addr, number, scheme, "/")
                            self.assertEqual((rc, response[-4:]), (0, "|404"))
                    self.assertEqual(fetch("entry.example.invalid", addr, http, "http",
                                           "/.well-known/acme-challenge/fixture_token"), (0, "synthetic-acme|200"))
            finally:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)


class PrivateLog(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "uses POSIX directory modes")
    def test_exact_dropin_mode_with_root_umask_and_no_adoption(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / "dropin"
            def check(path, mode, directory):
                self.assertTrue(directory)
                self.assertEqual(path.stat().st_mode & 0o777, mode)
            saved = os.umask(0o077)
            try:
                with patch.object(log, "custody", side_effect=check):
                    log.owned_directory(folder, 0o755)
                    log.owned_directory(folder, 0o755)
                    folder.chmod(0o750)
                    with self.assertRaises(AssertionError):
                        log.owned_directory(folder, 0o755)
                    self.assertEqual(folder.stat().st_mode & 0o777, 0o750)
            finally:
                os.umask(saved)

    @unittest.skipUnless(sys.platform.startswith("linux"), "uses POSIX proc layout")
    def test_runtime_xray_spawned_by_non_main_thread(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            home, proc, sink = folder / "x-ui", folder / "proc", folder / "sink"
            (home / "bin").mkdir(parents=True)
            sink.touch()
            (home / "x-ui").touch()
            (home / "bin/xray-linux-amd64").touch()
            template, _ = log.candidate(reply(TEMPLATE))
            (home / "bin/config.json").write_text(json.dumps(template))
            panel = proc / "100"
            main, worker = panel / "task/100", panel / "task/101"
            main.mkdir(parents=True)
            worker.mkdir()
            (main / "children").write_text("")
            (worker / "children").write_text("200 ")
            (panel / "exe").symlink_to(home / "x-ui")
            (panel / "environ").write_bytes(b"XUI_LOG_FOLDER=/var/log/wavemesh-node\0")
            core = proc / "200"
            (core / "fd").mkdir(parents=True)
            (core / "fd/4").symlink_to(sink)
            (core / "exe").symlink_to(home / "bin/xray-linux-amd64")
            (core / "cwd").symlink_to(home)
            status = "PPid:\t100\nUid:\t0 0 0 0\nGid:\t0 0 0 0\n"
            (core / "status").write_text(status)
            (core / "cmdline").write_bytes(b"xray\0-c\0bin/config.json\0")
            with patch.object(log, "SINK", sink), patch.object(log, "custody", side_effect=lambda path, _: path.stat()):
                self.assertEqual(log.config_identity(100, home, proc), template["log"])
                (core / "status").write_text(status.replace("100", "999"))
                with self.assertRaises(ValueError):
                    log.config_identity(100, home, proc)

    def test_normalize_preserves_outbounds_and_probe_url(self):
        original = copy.deepcopy(TEMPLATE)
        candidate, url = log.candidate(reply(original))
        self.assertEqual(original, TEMPLATE)
        self.assertEqual(candidate["outbounds"], original["outbounds"])
        self.assertEqual(url, "https://example.invalid/generate_204")
        self.assertEqual(candidate["log"], {
            "error": "/var/log/wavemesh-node/xray-error.log", "access": "none",
            "loglevel": "warning", "dnsLog": False, "maskAddress": "full",
        })
        self.assertIn(b"\nUMask=0077\n", log.UNIT)
        self.assertIn(b"rotate 7", log.RULE)
        self.assertIn(b"copytruncate", log.RULE)

    def test_invalid_runtime_policy_rejected(self):
        for fault in ({"log": {"loglevel": "invalid"}}, {"log": {"loglevel": "warning", "fOO": True}}):
            with self.assertRaises(ValueError):
                log.candidate(reply(fault))

    def test_stored_proof_rejects_duplicate_and_unexpected_inbound(self):
        template, _ = log.candidate(reply(TEMPLATE))
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "fixture.db"
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("CREATE TABLE settings(key,value)")
                db.execute("CREATE TABLE inbounds(id)")
                args = ("xrayTemplateConfig", json.dumps(template))
                db.execute("INSERT INTO settings VALUES(?,?)", args)
            self.assertEqual(log.read_db(path, require_empty=True), template)
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("INSERT INTO inbounds VALUES(1)")
            with self.assertRaises(ValueError):
                log.read_db(path, require_empty=True)
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("INSERT INTO settings VALUES(?,?)", args)
            with self.assertRaises(ValueError):
                log.read_db(path)


if __name__ == "__main__":
    unittest.main()
