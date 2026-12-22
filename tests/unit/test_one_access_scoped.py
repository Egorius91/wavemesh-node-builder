"""Focused source checks. Native durability/effective collection remains Linux."""
from copy import deepcopy
from contextlib import nullcontext
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "agent"), str(ROOT / "scripts/lib")]
import scoped_auto as scoped
import xray_template as xray
import prepared_channels as channels
import one_access
import one_access_probes as probes
from node_mtls_runtime import NodeMtlsRuntime
from runtime_state import outbound_payload

UUID = "11111111-2222-4333-8444-555555555555"

def view(effective):
    return {"schema_version": 3, "engine_instance": {"boot_id": UUID, "pid": 10, "start_ticks": "123"},
            "effective_config_sha256": channels.digest(effective), "native_generation": UUID,
            "mutation_epoch": "0", "selector_transitions": []}


def fixture():
    cfg = json.loads((ROOT / "tests/fixtures/config-entry-v2.json").read_text())
    cfg["network"]["subscription"]["mode"] = "xui-native"
    cfg["exits"] = []
    for key, country, enabled in (("de", "DE", True), ("dk", "DK", False)):
        cfg["exits"].append({"id": key, "country": country, "enabled": enabled,
            "xray": {"outbound_tag": "wm-exit-" + key}, "endpoint": {"domain": key + ".example.com", "port": 443,
            "relay_uuid": UUID, "relay_path": "/relay/abcdefghijklmnopqr/", "sni": key + ".example.com",
            "host": key + ".example.com", "fingerprint": "chrome"}})
    cfg["routes"] = [{"id": "route-de", "kind": "cascade", "enabled": True, "exit_id": "de", "display_name": "Old A",
        "entry": {"public_path": "/api/old-preserved-route/", "inbound_tag": "wm-route-de", "local_port": 21001},
        "routing": {"outbound_tag": "wm-exit-de", "rule_tag": "wm-rule-de"}}]
    template = json.loads((ROOT / "tests/fixtures/xray-template.json").read_text())
    template = xray.merge(template, outbound_payload(cfg["exits"][0], cfg["routes"][0]),
                          "wm-route-de", "wm-exit-de", "wm-rule-de")
    scope = {"schema_version": 1, "tenant_id": "tenant_fixture", "node_id": "node_fixture", "access_id": "access_fixture",
        "route_id": "route-de", "exit_ids": ["de", "dk"], "public_name": "WaveMesh A Auto", "node_version": 2,
        "config_sha256": "0" * 64}
    return cfg, template, scope


def prepared():
    old, source, scope = fixture()
    cfg, template = scoped.prepare_inventory(old, source, scope)
    scope["config_sha256"] = scoped.digest(cfg)
    state = {"access_id": scope["access_id"], "desired_version": 2, "client_uuid": UUID,
             "panel_email": "client_target", "sub_id": "subscription_fixture"}
    fence = {"schema_version": 2, **{k: scope[k] for k in ("tenant_id", "node_id", "access_id")}, "version": 2,
        "execution_complete": True, "command_id": "command_fixture", "placement_id": "placement_fixture",
        "generation": 1, "entitlement_revision": 3, "plan_hash": "a" * 64}
    effective = deepcopy(template)
    effective["inbounds"].append({"tag": "wm-route-de", "protocol": "vless", "settings": {"clients": [
        {"id": UUID, "email": "client_target"}, {"id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "email": "client_other"}]}})
    candidate, receipt = scoped.prepare(cfg, template, effective, scope, state, fence, view(effective))
    actual = deepcopy(candidate)
    actual["inbounds"] = effective["inbounds"]
    return old, cfg, source, actual, scope, state, fence, receipt


class ScopedSourceTests(unittest.TestCase):
    def test_inventory_precedes_unknown_identity_and_preserves_every_old_path_and_client(self):
        old, source, scope = fixture()
        cfg, template = scoped.prepare_inventory(old, source, scope)
        self.assertEqual(cfg["clients"], old["clients"])
        self.assertEqual(cfg["routes"], old["routes"])
        self.assertEqual(cfg["network"], old["network"])
        self.assertEqual(template["routing"], source["routing"])
        self.assertNotIn("client_uuid", cfg["one_access_auto"])
        self.assertEqual(cfg["one_access_auto"], scoped.metadata(scope))
        self.assertEqual(len(template["outbounds"]), len(source["outbounds"]) + 1)
        self.assertFalse(old["exits"][1]["enabled"])

    def test_target_matches_exact_user_without_changing_inbound_or_other_rules(self):
        old, cfg, source, actual, scope, state, fence, receipt = prepared()
        scoped.verify(cfg, actual, scope, state, fence, receipt, view(actual))
        self.assertEqual(actual["routing"]["rules"][1:], source["routing"]["rules"])
        self.assertEqual(actual["routing"]["rules"][0]["user"], ["client_target"])
        self.assertEqual(actual["routing"]["balancers"][-1]["fallbackTag"], xray.BLOCK_TAG)
        self.assertEqual(cfg["clients"], old["clients"])
        wrong = deepcopy(actual); wrong["routing"]["rules"][0]["user"] = ["client_other"]
        with self.assertRaises(ValueError): scoped.verify(cfg, wrong, scope, state, fence, receipt, view(wrong))

    def test_regex_prefix_collision_direct_missing_peer_and_dormant_reference_refuse(self):
        old, cfg, source, actual, scope, state, fence, receipt = prepared()
        changes = [lambda x: x["routing"]["rules"][0].update(user=["regexp:.*"]),
            lambda x: x["routing"]["balancers"][-1].update(fallbackTag="direct"),
            lambda x: x["outbounds"].append({"tag": "wm-exit-de-shadow", "protocol": "freedom"}),
            lambda x: x["routing"]["balancers"][-1].update(selector=["wm-exit-de"])]
        for change in changes:
            broken = deepcopy(actual); change(broken)
            with self.assertRaises(ValueError): xray.validate_eu_only(broken)
        old, source, scope = fixture()
        old["routes"].append({"id": "disabled-ref", "kind": "cascade", "exit_id": "dk", "enabled": False})
        with self.assertRaisesRegex(ValueError, "SCOPE_DORMANT_REFERENCED"):
            scoped.prepare_inventory(old, source, scope)

    def test_full_native_set_verified_before_scoped_export_and_receipt_not_rebound(self):
        old, cfg, source, actual, scope, state, fence, receipt = prepared()
        params = {"encryption": "none", "security": "tls", "type": "xhttp", "host": cfg["server"]["domain"],
                  "sni": cfg["server"]["domain"], "mode": "stream-one", "path": cfg["routes"][0]["entry"]["public_path"]}
        uri = "vless://" + UUID + "@" + cfg["server"]["domain"] + ":443?" + urlencode(params)
        native = {"success": True, "obj": [uri]}
        result = scoped.public_profile(cfg, actual, scope, state, native, fence, receipt, view(actual))
        self.assertEqual(len(result), 1); self.assertTrue(result[0].endswith("#WaveMesh%20A%20Auto"))
        wrong = deepcopy(native); wrong["obj"].append(uri.replace("old-preserved-route", "foreign-route"))
        with self.assertRaises(ValueError): scoped.public_profile(cfg, actual, scope, state, wrong, fence, receipt, view(actual))
        next_fence = {**fence, "command_id": "next_command"}
        with self.assertRaisesRegex(ValueError, "SCOPE_RECEIPT_BINDING"):
            scoped.verify(cfg, actual, scope, state, next_fence, receipt, view(actual))
        no_client = deepcopy(actual); no_client["inbounds"][-1]["settings"]["clients"].pop(0)
        with self.assertRaisesRegex(ValueError, "SCOPE_EFFECTIVE_IDENTITY"):
            scoped.verify(cfg, no_client, scope, state, fence, receipt, view(no_client))

    def test_actual_probes_distinct_peers_and_drift_do_not_mint_two_successes(self):
        old, cfg, source, actual, scope, state, fence, receipt = prepared()
        calls = []
        class Panel:
            def __init__(self, _): pass
            def outbound(self, outbound, all_outbounds):
                calls.append(outbound["tag"]); return outbound["tag"] == "wm-exit-de"
        obs = probes.collect_health(cfg, scope, lambda: (actual, view(actual)), panel_factory=Panel)
        self.assertEqual(calls, ["wm-exit-de", "wm-exit-dk"])
        self.assertEqual(obs, {"healthy_exits": 1, "total_exits": 2, "node_status": "unhealthy"})
        times = iter([(actual, view(actual)), ({}, view(actual))])
        with self.assertRaisesRegex(ValueError, "SCOPE_ENGINE_DRIFT"):
            probes.collect_health(cfg, scope, lambda: next(times), panel_factory=Panel)
        with self.assertRaises(ValueError): scoped.verify_inventory(cfg, actual, scope, None)

    def test_addressed_route_requires_email_and_allowed_destination(self):
        old, cfg, source, actual, scope, state, fence, receipt = prepared()
        calls = []
        class Panel:
            def __init__(self, _): pass
            def route(self, inbound, email): calls.append((inbound,email)); return {"outboundTag": "direct"}
        with self.assertRaisesRegex(ValueError, "SCOPE_ROUTE_DESTINATION"):
            probes.verify_route(cfg, scope, state, fence, receipt, lambda:(actual,view(actual)), panel_factory=Panel)
        self.assertEqual(calls, [("wm-route-de", "client_target")])

    def test_executor_unknown_does_not_retry_or_use_ordinary_queue(self):
        old, cfg, source, actual, scope, state, fence, receipt = prepared()
        transport = object.__new__(NodeMtlsRuntime)
        transport.config = SimpleNamespace(node_id=scope["node_id"], tenant_id=scope["tenant_id"])
        transport.status = lambda: SimpleNamespace(capability=lambda: {"state": "SHADOW_ACTIVE"})
        transport.api_json = mock.Mock(side_effect=RuntimeError("synthetic loss"))
        agent = SimpleNamespace(mtls_runtime=transport, config=SimpleNamespace(auth_mode="mtls", command_mode="disabled",
            node_id=scope["node_id"], tenant_id=scope["tenant_id"], observed_version=scope["node_version"]))
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            data = {}
            def read(path, **kw): return deepcopy(data[path]) if path in data else cfg
            def write(path, value): data[path] = deepcopy(value); path.touch()
            with mock.patch.object(one_access, "private_directory"), mock.patch.object(one_access, "node_mutation_lock", return_value=nullcontext()), \
                    mock.patch.object(one_access, "read_json", side_effect=read), mock.patch.object(one_access, "write_json", side_effect=write):
                executor = one_access.OneAccessExecutor(agent, scope, root)
                with self.assertRaises(RuntimeError): executor.cycle()
                with self.assertRaisesRegex(RuntimeError, "RECONCILIATION_REQUIRED"): executor.cycle()
            self.assertEqual(transport.api_json.call_count, 1)
            self.assertEqual(transport.api_json.call_args.args[1], "internal/v1/nodes/node_fixture/one-access/commands/next")
            self.assertEqual(data[root / "execution.json"]["phase"], "LEASE_UNKNOWN")

    def test_scoped_profile_blocks_after_unknown_before_collection(self):
        _, _, scope = fixture()
        transport = object.__new__(NodeMtlsRuntime)
        transport.config = SimpleNamespace(node_id=scope["node_id"], tenant_id=scope["tenant_id"])
        agent = SimpleNamespace(mtls_runtime=transport, config=SimpleNamespace(auth_mode="mtls", command_mode="disabled",
            node_id=scope["node_id"], tenant_id=scope["tenant_id"], observed_version=scope["node_version"]))
        executor = one_access.OneAccessExecutor(agent, scope, Path("/synthetic/private"))
        saved = {"scope_sha256": one_access.digest(scope), "phase": "RESULT_UNKNOWN", "commands": [{"command_id": "command_fixture"}]}
        with mock.patch.object(one_access, "read_json", return_value=saved), mock.patch.object(one_access, "collect_profile") as collect:
            with self.assertRaisesRegex(RuntimeError, "RECONCILIATION_REQUIRED"):
                executor.profile(Path("/synthetic/config"), {}, {}, {"command_id": "command_fixture"})
            collect.assert_not_called()

    def test_scope_config_pin_independent_of_future_uuid_and_foreign_view_refused(self):
        old, cfg, source, actual, scope, state, fence, receipt = prepared()
        before = scoped.digest(cfg)
        different = deepcopy(state); different["client_uuid"] = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
        self.assertEqual(before, scoped.digest(cfg))
        with self.assertRaisesRegex(ValueError, "SCOPE_EFFECTIVE_IDENTITY"):
            scoped.verify(cfg, actual, scope, different, fence, receipt, view(actual))
        wrong_view = view(actual); wrong_view["effective_config_sha256"] = "f" * 64
        with self.assertRaises(ValueError):
            scoped.verify_inventory(cfg, actual, scope, wrong_view)

    def test_scoped_executor_uses_existing_envelope_and_leaves_result_unknown(self):
        _, cfg, _, _, scope, _, _, _ = prepared()
        payload = {"access_id": scope["access_id"], "placement_id": "placement_fixture", "generation": 1,
            "entitlement_revision": 3, "plan_hash": "a" * 64, "command_id": "command_fixture", "desired_version": 2,
            "enabled": False, "expires_at": "2030-01-01T00:00:00Z", "device_limit": 0, "quota_bytes": "0"}
        command = {"schema_version": 2, "target_node_id": scope["node_id"], "tenant_id": scope["tenant_id"],
            "command_id": "command_fixture", "type": "access.update_entitlements", "attempt": 1,
            "expected_version": 1, "payload": payload}
        transport = object.__new__(NodeMtlsRuntime)
        transport.config = SimpleNamespace(node_id=scope["node_id"], tenant_id=scope["tenant_id"])
        transport.status = lambda: SimpleNamespace(capability=lambda: {"state": "SHADOW_ACTIVE"})
        transport.api_json = mock.Mock(side_effect=[command, {}, {}, RuntimeError("lost result")])
        agent = SimpleNamespace(mtls_runtime=transport, config=SimpleNamespace(auth_mode="mtls", command_mode="disabled",
            node_id=scope["node_id"], tenant_id=scope["tenant_id"], observed_version=scope["node_version"]),
            placement_runtime_ready=lambda _: True, execute_access_runtime=mock.Mock(return_value={"native": "material"}))
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); data = {}
            def read(path, **kw): return deepcopy(data[path]) if path in data else cfg
            def write(path, value): data[path] = deepcopy(value); path.touch()
            with mock.patch.object(one_access, "private_directory"), mock.patch.object(one_access, "node_mutation_lock", return_value=nullcontext()), \
                    mock.patch.object(one_access, "read_json", side_effect=read), mock.patch.object(one_access, "write_json", side_effect=write):
                executor = one_access.OneAccessExecutor(agent, scope, root)
                with self.assertRaises(RuntimeError): executor.cycle()
                with self.assertRaisesRegex(RuntimeError, "RECONCILIATION_REQUIRED"): executor.cycle()
            paths = [call.args[1] for call in transport.api_json.call_args_list]
            self.assertEqual(paths, ["internal/v1/nodes/node_fixture/one-access/commands/next",
                "internal/v1/nodes/node_fixture/one-access/commands/command_fixture/started",
                "internal/v1/nodes/node_fixture/accesses/access_fixture/placements/placement_fixture/materialize",
                "internal/v1/nodes/node_fixture/one-access/commands/command_fixture/result"])
            self.assertEqual(agent.execute_access_runtime.call_count, 1)
            self.assertEqual(data[root / "execution.json"]["phase"], "RESULT_UNKNOWN")


if __name__ == "__main__": unittest.main()
