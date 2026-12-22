"""Owner-hook regressions. Stock/PID, mTLS, probes and locks are mocked boundaries.

These tests exercise the real executor and serializers; they do not provide a
production owner, native custody, lease-duration or data-plane acceptance.
"""
from contextlib import contextmanager, ExitStack
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "agent"), str(ROOT / "scripts/lib")]
from test_one_access_scoped import fixture
import one_access
import one_access_probes
import node_agent
import stock_cold_start
from node_mtls_runtime import NodeMtlsRuntime
from runtime_findings import digest


class OwnerHookFixture:
    def __init__(self, case, stage="B_PREPARATION"):
        self.case = case
        self.stack = ExitStack()
        case.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.journal = self.root / "executor"
        self.journal.mkdir()
        self.config, _, self.scope = fixture()
        self.scope["config_sha256"] = digest(self.config)
        self.clock = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.events, self.data, self.lock_depth = [], {}, 0
        self.readiness_body = None
        self.result_at = None
        self.fail_readiness = False
        self.wrong_ack = False
        self.probe_age = 0
        self.healthy = True
        self.stage = stage
        self.set_command(stage)
        transport = object.__new__(NodeMtlsRuntime)
        transport.config = SimpleNamespace(node_id=self.scope["node_id"], tenant_id=self.scope["tenant_id"])
        transport.status = lambda: SimpleNamespace(capability=lambda: {"state": "SHADOW_ACTIVE"})
        transport.api_json = mock.Mock(side_effect=self.wire)
        self.transport = transport
        artifact = self.root / "runtime.py"
        artifact.write_bytes(b"not executed: unit ABI boundary")
        self.agent = SimpleNamespace(
            mtls_runtime=transport,
            config=SimpleNamespace(auth_mode="mtls", command_mode="disabled", node_id=self.scope["node_id"],
                tenant_id=self.scope["tenant_id"], observed_version=self.scope["node_version"], access_runtime_path=artifact),
            runtime={}, last_health_state={}, placement_runtime_ready=lambda _: True,
            execute_access_runtime=mock.Mock(side_effect=self.runtime),
            _record_mtls_status=mock.Mock(), build_heartbeat_payload=self.heartbeat_body,
            send_heartbeat=lambda _: self.events.append("heartbeat"),
            collect_and_send_observation=self.observation)
        self.executor = one_access.OneAccessExecutor(self.agent, self.scope, self.journal)
        # Explicit test double for kernel custody; no fake owner is installed in product.
        self.session = object.__new__(stock_cold_start.StockColdSession)
        self.session.scope = deepcopy(self.scope)
        self.session.window = {"purpose": "inventory"}
        self.session.native_verified = True
        self.session.current = mock.Mock(return_value={"unit": "effective"})
        owner = self
        class Clock:
            @staticmethod
            def now(_zone): return owner.clock
        for name, value in [("datetime", Clock), ("NODE_CONFIG_PATH", self.root / "config.json"),
                ("private_directory", mock.Mock()), ("node_mutation_lock", self.lock),
                ("read_json", self.read), ("write_json", self.write)]:
            self.stack.enter_context(mock.patch.object(one_access, name, value))
        self.stack.enter_context(mock.patch.object(one_access_probes, "collect_health_stock", side_effect=self.probe))
        self.stack.enter_context(mock.patch.object(node_agent, "run_json_command", return_value={"unit": "ABI"}))

    def stamp(self, offset=0):
        return (self.clock + timedelta(seconds=offset)).isoformat(timespec="milliseconds").replace("+00:00", "Z")

    def set_command(self, stage):
        self.stage = stage
        enabled = stage == "B_ENABLE"
        version = 2 if enabled else 4 if stage == "A_DENY" else 1
        command_id = "command_enabled" if enabled else "command_preparation"
        payload = {"access_id": self.scope["access_id"], "placement_id": "legacy:" + self.scope["access_id"] if stage == "A_DENY" else "placement_fixture",
            "generation": 1, "entitlement_revision": 5, "plan_hash": "a" * 64, "command_id": command_id,
            "desired_version": version, "enabled": enabled, "expires_at": "2099-01-01T00:00:00.000Z",
            "device_limit": 1, "quota_bytes": "0", "traffic_budget": None, "quota_protocol_version": 2}
        self.command = {"command_id": command_id, "type": "access.provision" if enabled else "access.update_entitlements",
            "schema_version": 3, "target_node_id": self.scope["node_id"], "tenant_id": self.scope["tenant_id"],
            "attempt": 1, "expected_version": version - 1, "payload": payload, "lease_expires_at": "2026-01-01T00:01:00.000Z"}

    @contextmanager
    def lock(self, path):
        self.case.assertEqual(path, self.journal / ".lock")
        self.case.assertEqual(self.lock_depth, 0, "executor lock must not be reacquired")
        self.lock_depth = 1
        self.events.append("lock")
        try: yield
        finally:
            self.lock_depth = 0
            self.events.append("unlock")

    def read(self, path, **_kw):
        return deepcopy(self.data[path]) if path in self.data else deepcopy(self.config)

    def write(self, path, value):
        self.case.assertEqual(self.lock_depth, 1)
        self.data[path] = deepcopy(value)
        path.touch()

    def wire(self, method, path, body, expected):
        self.case.assertEqual(self.lock_depth, 1)
        if path.endswith("/next"):
            self.events.append("lease")
            # Model the separate SaaS AFTER-result gate, not a local replacement for it.
            if self.stage == "B_ENABLE":
                if self.readiness_body is None or node_agent.parse_timestamp(self.readiness_body["probe_receipt"]["sample_started_at"]) < self.result_at:
                    raise RuntimeError("unit B_ENABLE requires post-result probe")
            return deepcopy(self.command)
        if path.endswith("/started"):
            self.events.append("start")
            return None
        if path.endswith("/materialize"):
            self.events.append("material")
            return {"accepted": True}
        if path.endswith("/readiness"):
            self.events.append("readiness")
            self.case.assertEqual(self.data[self.journal / "readiness.json"]["phase"], "UNKNOWN")
            if self.fail_readiness: raise RuntimeError("unit lost readiness reply")
            if self.wrong_ack: return {"accepted": False}
            if (self.clock - node_agent.parse_timestamp(body["probe_receipt"]["sample_started_at"])).total_seconds() > 30:
                raise RuntimeError("unit expired server probe")
            self.readiness_body = deepcopy(body)
            return {"accepted": True, "observation_nonce": body["observation_nonce"], "readiness_sha256": digest(body)}
        if path.endswith("/result"):
            self.events.append("result")
            self.case.assertEqual(self.data[self.journal / "execution.json"]["phase"], "RESULT_UNKNOWN")
            self.result_at = self.clock + timedelta(milliseconds=1)
            return None
        raise AssertionError("unexpected wire operation")

    def runtime(self, kind, payload):
        self.events.append("runtime")
        self.case.assertIsNone(self.executor._last_stock_probe)
        self.case.assertIsNone(self.executor._stock_probe_session)
        return {"unit": "material"}

    def owner(self):
        self.events.append("owner")
        self.case.assertEqual(self.lock_depth, 1)
        self.case.assertEqual(self.data[self.journal / "execution.json"]["phase"], "READINESS_UNKNOWN")
        self.case.assertIn("material", self.events)
        return self.session

    def probe(self, config, scope, session, receipt_sink):
        self.events.append("probe")
        self.case.assertIs(session, self.session)
        session.current()
        receipt_sink({"schema": "wm-stock-exit-probes/1", "scope_sha256": digest(scope),
            "config_sha256": scope["config_sha256"], "exit_ids": scope["exit_ids"],
            "results": [True, True], "sample_started_at": self.stamp(-self.probe_age), "sample_completed_at": self.stamp()})
        return {"healthy_exits": 2 if self.healthy else 1, "total_exits": 2, "node_status": "healthy"}

    def observation(self, one_access_probe):
        self.agent.last_health_state = one_access_probe(self.config)
        self.agent.runtime.update(last_observation_at=self.stamp(), last_observation_hash=node_agent.observation_digest(self.agent.last_health_state),
            last_observation_version=self.scope["node_version"], pending_health_observation=None)

    def heartbeat_body(self, scoped_executor):
        scoped_executor.confirm_heartbeat_scope(self.agent, self.config)
        return {"sent_at": self.stamp(), "capabilities": {"access_placements_v2": True, "access_quota_v3": True,
            "command_polling": False, "command_execution": False}}

    def refresh(self, nonce):
        self.executor.observe_stock(self.session)
        self.executor.heartbeat()
        return self.executor.readiness(nonce)


class OwnerHookTests(unittest.TestCase):
    def test_b_preparation_new_measurement_ack_precedes_result_under_one_lock(self):
        f = OwnerHookFixture(self)
        f.executor._last_stock_probe = {"old": "must be cleared"}
        f.executor._stock_probe_session = object()
        self.assertEqual(f.executor.cycle(preparation_session=f.owner), {"state": "COMMAND_ACCEPTED"})
        self.assertEqual(f.events, ["lock", "lease", "start", "runtime", "material", "owner", "probe", "heartbeat", "readiness", "result", "unlock"])
        self.assertEqual(f.data[f.journal / "readiness.json"]["phase"], "ACCEPTED")
        self.assertEqual(f.data[f.journal / "execution.json"]["phase"], "READY")
        self.assertEqual(f.readiness_body["probe_receipt"]["sample_started_at"], f.stamp())
        f.agent.execute_access_runtime.assert_called_once()

    def test_missing_owner_refuses_bound_b_before_start_and_runtime(self):
        f = OwnerHookFixture(self)
        with self.assertRaisesRegex(one_access.OneAccessError, "PREPARATION_OWNER_REQUIRED"): f.executor.cycle()
        self.assertEqual(f.events, ["lock", "lease", "unlock"])
        f.agent.execute_access_runtime.assert_not_called()

    def test_noncallable_owner_refuses_before_lease(self):
        f = OwnerHookFixture(self)
        with self.assertRaisesRegex(one_access.OneAccessError, "PREPARATION_OWNER_REQUIRED"): f.executor.cycle(preparation_session={})
        f.transport.api_json.assert_not_called()

    def test_invalid_or_lost_owner_never_sends_result_and_cannot_replay(self):
        for fault in ("type", "scope", "purpose", "native", "current", "owner"):
            with self.subTest(fault=fault):
                f = OwnerHookFixture(self)
                owner = f.owner
                if fault == "type": owner = lambda: object()
                elif fault == "scope": f.session.scope = {**f.scope, "node_id": "foreign_node"}
                elif fault == "purpose": f.session.window["purpose"] = "identity"
                elif fault == "native": f.session.native_verified = False
                elif fault == "current": f.session.current.side_effect = ValueError("unit changed core")
                else: owner = mock.Mock(side_effect=ValueError("unit owner lost"))
                with self.assertRaises((ValueError, one_access.OneAccessError)): f.executor.cycle(preparation_session=owner)
                self.assertNotIn("result", f.events)
                self.assertEqual(f.data[f.journal / "execution.json"]["phase"], "READINESS_UNKNOWN")
                count = f.transport.api_json.call_count
                with self.assertRaisesRegex(one_access.OneAccessError, "RECONCILIATION_REQUIRED"): f.executor.cycle(preparation_session=owner)
                self.assertEqual(f.transport.api_json.call_count, count)
                f.agent.execute_access_runtime.assert_called_once()

    def test_probe_or_ack_failure_retains_unknown_without_result_or_retry(self):
        for fault in ("health", "expired_start", "lost_ack", "wrong_ack"):
            with self.subTest(fault=fault):
                f = OwnerHookFixture(self)
                if fault == "health": f.healthy = False
                elif fault == "expired_start": f.probe_age = 31
                elif fault == "lost_ack": f.fail_readiness = True
                else: f.wrong_ack = True
                with self.assertRaises((RuntimeError, one_access.OneAccessError)): f.executor.cycle(preparation_session=f.owner)
                self.assertNotIn("result", f.events)
                self.assertEqual(f.data[f.journal / "execution.json"]["phase"], "READINESS_UNKNOWN")
                count = f.transport.api_json.call_count
                with self.assertRaisesRegex(one_access.OneAccessError, "RECONCILIATION_REQUIRED"): f.executor.cycle(preparation_session=f.owner)
                self.assertEqual(f.transport.api_json.call_count, count)
                if fault != "health": self.assertEqual(f.data[f.journal / "readiness.json"]["phase"], "UNKNOWN")

    def test_a_and_enable_no_hook_paths_do_not_refresh_or_change_command_binding(self):
        for stage in ("A_DENY", "B_ENABLE"):
            with self.subTest(stage=stage):
                f = OwnerHookFixture(self, stage)
                if stage == "B_ENABLE":
                    # Supply the previously accepted server readiness premise at this boundary.
                    f.result_at = f.clock - timedelta(seconds=1)
                    f.readiness_body = {"probe_receipt": {"sample_started_at": f.stamp()}}
                self.assertEqual(f.executor.cycle(), {"state": "COMMAND_ACCEPTED"})
                self.assertEqual(f.events, ["lock", "lease", "start", "runtime", "material", "result", "unlock"])
                payload = f.agent.execute_access_runtime.call_args.args[1]
                self.assertEqual(payload["schema_version"], 3)
                self.assertEqual(payload["expected_version"], f.command["expected_version"])

    def test_public_readiness_acquires_once_and_consumed_probe_cannot_repeat(self):
        f = OwnerHookFixture(self)
        self.assertEqual(f.refresh("1" * 32), {"state": "SCOPED_READINESS_ACCEPTED"})
        self.assertEqual(f.events.count("lock"), 1)
        with self.assertRaisesRegex(one_access.OneAccessError, "READINESS_NOT_CURRENT"): f.executor.readiness("2" * 32)
        self.assertEqual(f.events.count("readiness"), 1)

    def test_b_enable_sequence_still_requires_a_post_result_measurement(self):
        f = OwnerHookFixture(self)
        f.executor.cycle(preparation_session=f.owner)
        self.assertLess(node_agent.parse_timestamp(f.readiness_body["probe_receipt"]["sample_started_at"]), f.result_at)
        f.clock += timedelta(seconds=1)
        f.refresh("3" * 32)
        self.assertGreaterEqual(node_agent.parse_timestamp(f.readiness_body["probe_receipt"]["sample_started_at"]), f.result_at)
        f.set_command("B_ENABLE")
        f.executor.cycle()
        commands = f.data[f.journal / "execution.json"]["commands"]
        self.assertEqual([x["command_id"] for x in commands], ["command_preparation", "command_enabled"])
        with mock.patch.object(one_access, "collect_profile") as collect:
            with self.assertRaisesRegex(one_access.OneAccessError, "RECONCILIATION_REQUIRED"):
                f.executor.profile(Path("unit-config"), None, None, {"command_id": "command_preparation"}, stock_session=f.session)
            collect.assert_not_called()

    def test_pre_result_probe_cannot_be_borrowed_for_b_enable_dispatch(self):
        f = OwnerHookFixture(self)
        f.executor.cycle(preparation_session=f.owner)
        f.set_command("B_ENABLE")
        with self.assertRaisesRegex(RuntimeError, "post-result probe"): f.executor.cycle()
        self.assertEqual(f.agent.execute_access_runtime.call_count, 1)
        self.assertEqual(f.data[f.journal / "execution.json"]["phase"], "LEASE_UNKNOWN")

    def test_unicode_health_uses_real_agent_digest_and_observation_identity(self):
        f = OwnerHookFixture(self)
        original = f.probe
        def unicode_probe(*args, **kwargs):
            return {**original(*args, **kwargs), "detail": "Связь готова 😀", "ratio": 1.5}
        with mock.patch.object(one_access_probes, "collect_health_stock", side_effect=unicode_probe):
            self.assertEqual(f.executor.cycle(preparation_session=f.owner), {"state": "COMMAND_ACCEPTED"})
        state = f.agent.last_health_state
        expected = node_agent.observation_digest(state)
        self.assertNotEqual(expected, digest(state), "regression must exercise different UTF-8 bytes")
        self.assertEqual(f.readiness_body["health_state_sha256"], expected)
        self.assertEqual(f.readiness_body["health_observation_type"], "node.health." +
            node_agent.health_observation_identity({"node_id": f.scope["node_id"], "tenant_id": f.scope["tenant_id"]},
                f.scope["node_version"], expected)[:16])

    def test_wrong_ascii_escaped_health_digest_remains_unacknowledged(self):
        f = OwnerHookFixture(self)
        def observation(one_access_probe):
            f.observation(one_access_probe)
            f.agent.last_health_state["detail"] = "Связь"
            f.agent.runtime["last_observation_hash"] = digest(f.agent.last_health_state)
        f.agent.collect_and_send_observation = observation
        with self.assertRaisesRegex(one_access.OneAccessError, "OBSERVATION_UNACKNOWLEDGED"):
            f.executor.cycle(preparation_session=f.owner)
        self.assertNotIn("result", f.events)
        self.assertEqual(f.data[f.journal / "execution.json"]["phase"], "READINESS_UNKNOWN")

    def test_native_verified_flag_does_not_make_an_unarmed_session_current(self):
        f = OwnerHookFixture(self)
        session = object.__new__(stock_cold_start.StockColdSession)
        session.scope = deepcopy(f.scope)
        session.window = {"purpose": "inventory"}
        session.native_verified = True
        session.closed = False
        session.phase = "NEW"
        session.expected = None
        with self.assertRaisesRegex(ValueError, "COLD_NOT_VERIFIED"):
            f.executor.cycle(preparation_session=lambda: session)
        self.assertNotIn("probe", f.events)
        self.assertNotIn("result", f.events)


if __name__ == "__main__": unittest.main()
