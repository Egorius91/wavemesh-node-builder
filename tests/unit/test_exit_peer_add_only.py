from pathlib import Path
import copy
import json
import os
import subprocess
import shutil
import time
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SHELL = "C:/Program Files/Git/usr/bin/bash.exe" if os.name == "nt" else "/bin/bash"
NEW_PATH = "/relay/abcdefghijklmnopqr/"
NEW_PORT = 22222
OLD = {
    "id": 7, "tag": "wm-relay-old", "remark": "--!wm-relay-old", "enable": True,
    "listen": "127.0.0.1", "port": 22007, "protocol": "vless", "expiryTime": 0,
    "settings": {"clients": [{"id": "test-existing", "email": "preserve", "enable": True,
                              "expiryTime": 1700000000000, "totalGB": 4096}]},
    "streamSettings": {"network": "xhttp", "xhttpSettings": {
        "path": "/relay/zzzzzzzzzzzzzzzzzz/", "host": "exit.invalid", "mode": "stream-one"}}
}
CONFIG = {"schema_version": 2, "node": {"id": "fixture-exit", "role": "exit"},
          "server": {"domain": "exit.invalid"}, "panel": {"path": "/fixture-panel/", "listen_port": 40090,
          "public_ingress": False}, "network": {"http_port": 80, "public_port": 443,
          "xhttp": {"path": "/fixture-xhttp/", "port": 32009},
          "subscription": {"path": "/fixture-subscription/", "local_port": 2096}},
          "routes": [], "relay_peers": [{"id": "old", "enabled": True,
              "inbound": {"inbound_tag": "wm-relay-old", "inbound_id": 7, "listen": "127.0.0.1",
                          "local_port": 22007, "public_path": "/relay/zzzzzzzzzzzzzzzzzz/"}}]}
NGINX = r"""# configuration file /fixture/nginx.conf:
http {
    server {
        location / { return 404; }
        location ~ ^/\.well-known/acme-challenge/[A-Za-z0-9_-]+$ { return 404; }
        location /relay/zzzzzzzzzzzzzzzzzz/ { proxy_pass http://127.0.0.1:22007; }
    }
}
"""

# Exercise the stock shell entry point, real builder, renderer and transaction
# state/lock admission. Replace only the OS/service boundary; no ports/network.
HARNESS = r'''set -euo pipefail
export PATH="/usr/bin:/bin:$PATH"
umask 077
export PYTHONDONTWRITEBYTECODE=1
python3() { "$TEST_PYTHON" -B "$@"; }
wm_fail() { printf '%s\n' "$*" >&2; exit 1; }
wm_warn() { printf '%s\n' "$*" >&2; }
wm_success() { :; }
wm_info() { :; }
wm_load_config() { NODE_ROLE=exit; DOMAIN=exit.invalid; }
wm_export_config_env_from_json() { :; }
wm_xray_policy_preflight() { WM_XRAY_PREFLIGHT_FILE=xray.preflight.json; printf '{}\n' > "$WM_XRAY_PREFLIGHT_FILE"; }
wm_xray_assert_log_policy() { :; }
wm_random_port() { printf '22222\n'; }
wm_random_alnum() { printf 'abcdefghijklmnopqr'; }
ss() { command cat sockets.txt; }
nginx() {
  case "$1" in
    -T) command cat nginx.fixture.txt;;
    -t) [[ "$SCENARIO" != "nginx_failure" ]];;
    *) return 9;;
  esac
}
systemctl() { [[ "$*" == "reload nginx" ]]; }
cat() {
  if [[ "$*" == "/proc/sys/kernel/random/uuid" ]]; then
    printf '00000000-0000-4000-8000-000000000001\n'
  else
    command cat "$@"
  fi
}
wm_xui_request_success() { python3 fake_panel.py "$@"; }
WM_STATE_DIR=state
WM_CONFIG_JSON=config.json
WM_SUB_DIR=subscriptions
WM_RUNTIME_JSON=runtime.json
WM_EXIT_PEER_TOOL=candidate/scripts/lib/exit_peer.py
source candidate/scripts/lib/inbound_adapter.sh
source candidate/scripts/lib/nginx_renderer.sh
WM_NGINX_MANAGED_CONF=nginx.managed
source candidate/scripts/lib/transaction.sh
# Windows lacks flock; Linux runs the production lock function with only its
# fixed OS path redirected inside the fixture. The rest of the shell is real.
if [[ "$TEST_USE_NATIVE_FLOCK" == "no" ]]; then
  wm_lock_mutation() { :; }
fi
source candidate/scripts/commands/exit_peer.sh
if [[ "$SCENARIO" == "manual" ]]; then
  wm_transaction_recover --latest
else
  wm_exit_peer_command create --entry-id new --entry-ip 192.0.2.3 --display-name Synthetic --output join.json
fi
'''

PANEL = r'''from pathlib import Path
import json, os, sys, time
method, route, fmt, *body = sys.argv[1:]
def get(k):
    return json.loads(Path(k).read_text(encoding="utf-8"))
def put(k,v):
    Path(k).write_text(json.dumps(v), encoding="utf-8")
mode = os.environ["SCENARIO"]
calls = get("calls.json")
calls.append([method, route])
put("calls.json", calls)
inbounds = get("rows.json")
mutations = [i for i in calls if i[0] == "POST"]
if mode == "concurrent_holder" and method == "GET" and len(calls) == 1:
    Path("first-holds-lock").touch()
    deadline = time.monotonic() + 15
    while not Path("release-lock").exists():
        assert time.monotonic() < deadline
        time.sleep(0.02)
if method == "POST":
    assert route == "/panel/api/inbounds/add"
    journals = list(Path("state/transactions").glob("*/exit-peer.add-intent.json"))
    assert len(journals) == 1
    assert get(journals[0])["state"] == "ADD_MAY_HAVE_BEEN_DISPATCHED"
    assert not get("config.json")["relay_peers"][-1]["id"] == "new"
    if mode == "no_add":
        print('{"success":true}')
        sys.exit(0)
    if mode == "between_recheck_and_add":
        inbounds[0]["settings"]["clients"][0]["enable"] = False
        put("rows.json", inbounds)
    item = json.loads(body[0])
    item["id"] = 8
    client = item["settings"]["clients"][0]
    if mode == "omit_empty_flow":
        assert client.pop("flow") == ""
    elif mode == "null_flow":
        client["flow"] = None
    elif mode == "nonempty_flow":
        client["flow"] = "xtls-rprx-vision"
    elif mode == "typed_field_drift":
        client["enable"] = 1
    elif mode == "wrong_transport_security":
        item["streamSettings"]["security"] = "tls"
    inbounds.append(item)
    put("rows.json", inbounds)
    if mode == "output_race":
        Path("join.json").write_text("foreign", encoding="utf-8")
    if mode == "lost_ack":
        sys.exit(1)
    if mode == "foreign_after":
        inbounds[0]["settings"]["clients"][0]["enable"] = False
        put("rows.json", inbounds)
    print('{"success":true}')
elif method == "GET":
    if mode == "failed_list":
        sys.exit(1)
    if mode == "lost_readback" and mutations:
        sys.exit(1)
    if mode == "race" and len(calls) == 2:
        extra = dict(inbounds[0], id=42, tag="new-other", port=22222)
        inbounds.append(extra)
        put("rows.json", inbounds)
    if mode == "config_race" and len(calls) == 2:
        content = get("config.json")
        content["diagnostics"] = {"other": True}
        put("config.json", content)
    if mode == "nginx_race" and len(calls) == 2:
        with open("nginx.fixture.txt", "a", encoding="utf-8") as o:
            o.write("# changed file snapshot\n")
    if mode in {"after_readback", "typed_old_drift"} and mutations and len(calls) == 5:
        inbounds[0]["settings"]["clients"][0]["enable"] = (
            False if mode == "after_readback" else 1)
        put("rows.json", inbounds)
    if mode == "incomplete":
        print('{"success":true,"obj":null}')
    elif mode == "duplicate_json":
        print('{"success":true,"obj":null,"obj":[]}')
    else:
        items = [dict(x, settings=json.dumps(x["settings"]),
                      streamSettings=json.dumps(x["streamSettings"])) for x in inbounds]
        print(json.dumps({"success":True,"obj":items}))
else:
    raise AssertionError("unexpected method")
'''


class Suite(unittest.TestCase):
    def setup_fixture(self, cfg=None, rows=None, nginx=NGINX, sockets=""):
        self.tmp = tempfile.TemporaryDirectory(prefix="wm-exit-peer-test-")
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        os.mkdir(self.work/"state")
        # No symlink, network, or deployed trees. Use the actual patched bytes.
        (self.work/"candidate").mkdir()
        shutil.copytree(ROOT/"scripts", self.work/"candidate/scripts")
        tx = self.work/"candidate/scripts/lib/transaction.sh"
        tx.write_text(tx.read_text(encoding="utf-8").replace("/run/lock", "./fixture-lock"),
                      encoding="utf-8", newline="\n")
        self.write("config.json", cfg if cfg is not None else CONFIG)
        self.write("rows.json", rows if rows is not None else [OLD])
        self.write("calls.json", [])
        for name, value in (("run.sh", HARNESS), ("fake_panel.py", PANEL),
                            ("nginx.fixture.txt", nginx), ("sockets.txt", sockets)):
            (self.work/name).write_bytes(value.encode())

    def write(self, name, data):
        (self.work/name).write_text(json.dumps(data), encoding="utf-8")

    def get(self, name):
        return json.loads((self.work/name).read_text(encoding="utf-8"))

    def env(self, mode):
        return dict(os.environ, TEST_PYTHON=Path(sys.executable).as_posix(), SCENARIO=mode,
                    TEST_USE_NATIVE_FLOCK="no" if os.name == "nt" else "yes",
                    MSYS2_ARG_CONV_EXCL="/relay/;/panel/api/")

    def run_create(self, mode="normal"):
        env = self.env(mode)
        p = subprocess.run([SHELL, "--noprofile", "--norc", "run.sh"], cwd=self.work,
                           env=env, encoding="utf-8", errors="replace", capture_output=True, timeout=120)
        for value in (NEW_PATH, "test-existing", "1700000000000", "exit.invalid"):
            self.assertNotIn(value, p.stdout + p.stderr)
        return p

    def writes(self):
        return [v for v in self.get("calls.json") if v[0] == "POST"]

    def states(self):
        return [json.loads(p.read_bytes())["status"]
                for p in (self.work/"state/transactions").glob("*/result.json")]

    def assert_clean_stop(self, p):
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(self.writes(), [])
        self.assertEqual(self.states(), ["rolled_back"])
        self.assertFalse((self.work/"join.json").exists())

    def test_create_once_preserve_old_and_repeat_without_manifest(self):
        self.setup_fixture()
        p = self.run_create()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.states(), ["committed"])
        txn, = (self.work/"state/transactions").iterdir()
        self.assertTrue(txn.name.endswith("-exit-peer-add-v1"))
        self.assertEqual(json.loads((txn/"plan.json").read_bytes())["operation"], "exit-peer-create")
        self.assertEqual(self.writes(), [["POST", "/panel/api/inbounds/add"]])
        self.assertEqual(self.get("rows.json")[0], OLD)
        self.assertEqual(self.get("config.json")["relay_peers"][0], CONFIG["relay_peers"][0])
        self.assertEqual(self.get("config.json")["relay_peers"][1]["inbound"]["inbound_id"], 8)
        self.assertEqual(self.get("join.json")["exit"]["relay_path"], NEW_PATH)
        (self.work/"join.json").unlink()
        q = self.run_create()
        self.assertNotEqual(q.returncode, 0)
        self.assertEqual(len(self.writes()), 1)
        self.assertEqual(self.get("rows.json")[0], OLD)
        self.assertFalse((self.work/"join.json").exists())

    def test_tag_collides_even_if_remark_or_port_differs(self):
        self.setup_fixture(rows=[OLD, dict(OLD, id=8, tag="wm-relay-new", remark="other", port=22008)])
        self.assert_clean_stop(self.run_create())
        self.assertEqual(self.get("rows.json")[0], OLD)

    def test_remark_alias_with_generated_tag(self):
        self.setup_fixture(rows=[OLD, dict(OLD, id=8, tag="inbound-generic", remark="--!wm-relay-new", port=22008)])
        self.assert_clean_stop(self.run_create())

    def test_duplicate_panel_id_is_incomplete_inventory(self):
        self.setup_fixture(rows=[OLD, dict(OLD, tag="different", port=22008)])
        self.assert_clean_stop(self.run_create())

    def test_config_peer_id_collision_before_add(self):
        config = copy.deepcopy(CONFIG)
        config["relay_peers"][0]["id"] = "new"
        config["relay_peers"][0]["inbound"]["inbound_tag"] = "wm-relay-new"
        self.setup_fixture(cfg=config)
        self.assert_clean_stop(self.run_create())

    def test_path_collision_with_panel_row(self):
        row = copy.deepcopy(OLD)
        row.update(id=8, tag="existing-panel-only", port=22008)
        row["streamSettings"]["xhttpSettings"]["path"] = NEW_PATH
        self.setup_fixture(rows=[OLD, row])
        self.assert_clean_stop(self.run_create())

    def test_port_collision_with_panel_row(self):
        self.setup_fixture(rows=[OLD, dict(OLD, id=8, tag="existing-panel-only", port=NEW_PORT)])
        self.assert_clean_stop(self.run_create())

    def test_nginx_collision(self):
        nginx = NGINX.replace("location / {", "location ^~ /relay/ {")
        self.setup_fixture(nginx=nginx)
        self.assert_clean_stop(self.run_create())

    def test_nginx_uses_candidate_port_at_unrelated_path(self):
        self.setup_fixture(nginx=NGINX.replace(":22007;", ":22222;"))
        self.assert_clean_stop(self.run_create())

    def test_nginx_unsupported_regex_fails_closed(self):
        self.setup_fixture(nginx=NGINX.replace("location / {", "location ~ ^/(arbitrary) {"))
        self.assert_clean_stop(self.run_create())

    def test_udp_ipv6_wildcard_port_collision(self):
        self.setup_fixture(sockets="udp UNCONN 0 0 [::]:22222 [::]:*\n")
        self.assert_clean_stop(self.run_create())

    def test_incomplete_and_duplicate_key_inventory(self):
        self.setup_fixture()
        self.assert_clean_stop(self.run_create("incomplete"))
        self.assertNotEqual(self.run_create("duplicate_json").returncode, 0)
        self.assertEqual(self.writes(), [])

    def test_malformed_stream_inventory(self):
        row = dict(OLD, streamSettings={"network": "xhttp"})
        self.setup_fixture(rows=[row])
        self.assert_clean_stop(self.run_create())

    def test_stale_saved_peer_binding(self):
        self.setup_fixture(rows=[])
        self.assert_clean_stop(self.run_create())

    def test_between_reads_race_stops_before_post(self):
        self.setup_fixture()
        self.assert_clean_stop(self.run_create("race"))
        self.assertEqual(len(self.get("rows.json")), 2)

    def test_config_drift_does_not_restore_snapshot(self):
        self.setup_fixture()
        self.assert_clean_stop(self.run_create("config_race"))
        self.assertTrue(self.get("config.json")["diagnostics"]["other"])

    def test_nginx_snapshot_drift_does_not_write(self):
        self.setup_fixture()
        self.assert_clean_stop(self.run_create("nginx_race"))

    @unittest.skipIf(os.name == "nt", "Linux flock regression runs in mandatory CI")
    def test_real_builder_lock_rejects_concurrent_builder_before_panel(self):
        self.setup_fixture()
        self.assertIsNotNone(shutil.which("flock"))
        args = [SHELL, "--noprofile", "--norc", "run.sh"]
        with subprocess.Popen(args, cwd=self.work, env=self.env("concurrent_holder"),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as first:
            try:
                until = time.monotonic() + 10
                while not (self.work/"first-holds-lock").exists() and first.poll() is None:
                    self.assertLess(time.monotonic(), until)
                    time.sleep(0.02)
                self.assertEqual(len(self.get("calls.json")), 1)
                second = self.run_create()
                self.assertNotEqual(second.returncode, 0)
                self.assertIn("Another WaveMesh mutation is running", second.stderr)
                self.assertEqual(len(self.get("calls.json")), 1)
            finally:
                (self.work/"release-lock").touch()
                try:
                    _out, err = first.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    first.kill()
                    _out, err = first.communicate()
            self.assertEqual(first.returncode, 0, err)
        self.assertEqual(self.writes(), [["POST", "/panel/api/inbounds/add"]])
        self.assertEqual(self.states(), ["committed"])

    def assert_fenced(self, scenario):
        self.setup_fixture()
        self.assertNotEqual(self.run_create(scenario).returncode, 0)
        self.assertEqual(self.states(), ["rollback_failed"])
        self.assertEqual(self.get("config.json"), CONFIG)
        self.assertNotEqual(self.run_create().returncode, 0)
        self.assertNotEqual(self.run_create("manual").returncode, 0)
        self.assertEqual(self.writes(), [["POST", "/panel/api/inbounds/add"]])
        self.assertEqual(self.states(), ["rollback_failed"])

    def test_lost_add_response_blocks_retry_and_generic_restore(self):
        self.assert_fenced("lost_ack")
        self.assertEqual(self.get("rows.json")[0], OLD)
        self.assertEqual(len(self.get("rows.json")), 2)
        self.assertFalse((self.work/"join.json").exists())

    def test_confirmed_add_with_lost_readback(self):
        self.assert_fenced("lost_readback")
        self.assertEqual(self.get("rows.json")[0], OLD)
        self.assertFalse((self.work/"join.json").exists())

    def test_success_ack_with_missing_row(self):
        self.assert_fenced("no_add")
        self.assertEqual(self.get("rows.json"), [OLD])

    def test_postdispatch_external_drift_not_restored(self):
        self.assert_fenced("foreign_after")
        self.assertFalse(self.get("rows.json")[0]["settings"]["clients"][0]["enable"])

    def test_external_writer_in_last_recheck_to_add_gap_is_detected_not_prevented(self):
        self.assert_fenced("between_recheck_and_add")
        self.assertFalse(self.get("rows.json")[0]["settings"]["clients"][0]["enable"])
        self.assertFalse((self.work/"join.json").exists())
        self.assertEqual(len(self.get("rows.json")), 2)

    def test_second_readback_detects_writer_after_initial_readback(self):
        self.assert_fenced("after_readback")
        self.assertFalse(self.get("rows.json")[0]["settings"]["clients"][0]["enable"])
        self.assertFalse((self.work/"join.json").exists())

    def test_old_client_bool_as_integer_is_drift(self):
        self.assert_fenced("typed_old_drift")
        self.assertIs(type(self.get("rows.json")[0]["settings"]["clients"][0]["enable"]), int)
        self.assertFalse((self.work/"join.json").exists())

    def test_stock_empty_flow_may_be_omitted_but_only_for_new_relay(self):
        self.setup_fixture()
        result = self.run_create("omit_empty_flow")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.writes()), 1)
        self.assertEqual(self.get("rows.json")[0], OLD)
        self.assertTrue((self.work/"join.json").is_file())

    def test_null_flow_fails_closed(self):
        self.assert_fenced("null_flow")

    def test_differing_nonempty_flow_fails_closed(self):
        self.assert_fenced("nonempty_flow")

    def test_explicit_empty_flow_does_not_hide_wrong_stream_security(self):
        self.assert_fenced("wrong_transport_security")

    def test_omitting_requested_nonempty_flow_is_rejected(self):
        sys.path.insert(0, str(ROOT/"scripts/lib"))
        try:
            from exit_peer_admission import actual_rows, verify
            desired = copy.deepcopy(OLD)
            desired["streamSettings"]["security"] = "none"
            desired["settings"]["clients"][0]["flow"] = "xtls-rprx-vision"
            returned = copy.deepcopy(desired)
            returned["id"] = 8
            del returned["settings"]["clients"][0]["flow"]
            with self.assertRaises(ValueError):
                verify(desired, {}, actual_rows({"success": True, "obj": [returned]}))
        finally:
            sys.path.pop(0)

    def test_incorrect_type_of_other_field_fails_closed(self):
        self.assert_fenced("typed_field_drift")

    def test_nginx_failure_after_add_is_fenced(self):
        self.assert_fenced("nginx_failure")
        self.assertEqual(self.get("rows.json")[0], OLD)

    def test_manifest_race_never_overwrites_foreign_file(self):
        self.setup_fixture()
        self.assertNotEqual(self.run_create("output_race").returncode, 0)
        self.assertEqual(self.states(), ["rollback_failed"])
        self.assertEqual((self.work/"join.json").read_text(encoding="utf-8"), "foreign")
        self.assertEqual(self.get("rows.json")[0], OLD)
        self.assertEqual(len(self.writes()), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
