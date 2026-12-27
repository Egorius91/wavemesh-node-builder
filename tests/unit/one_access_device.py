"""Synthetic device and I/O boundary for the single-owner executor.
The real initial dispatcher, deadline narrowing, probes, ACK association, journal
transitions and local handback run here. No native or operational authority.
"""
from contextlib import contextmanager, ExitStack
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import os
import sys
import tempfile
from types import SimpleNamespace
from unittest import mock
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "agent"), str(ROOT / "scripts/lib")]
from test_one_access_scoped import fixture
import one_access
import one_access_probes
import node_agent
import stock_cold_start
import inventory_handback
from inventory_probe_owner import source_snapshot
from scoped_deadline import DeadlineStop, ScopedDeadline, ScopeTimeAuthority
from node_mtls_runtime import NodeMtlsRuntime
from runtime_findings import digest


class SyntheticJournal:
    """Replace only the platform-specific bounded reader/file operations."""
    def __init__(self, executor, session, *, deadline=None, preparing=False):
        self.executor, self.session = executor, session
        self.parent = executor.scoped_deadline
        self.deadline = deadline or self.parent
        self.source = source_snapshot(session)
        self.reader = session._inventory_reader
        self.device = session.device
        self.check()

    def check(self):
        self.deadline.assert_scope(self.session.scope)
        self.deadline.check()
        if self.source != source_snapshot(self.session):
            raise DeadlineStop("UNIT_GENERATION_CHANGED")

    guard = check

    def cold_held(self):
        return (self.read(self.session.journal), (), ({"phase": "HELD_VERIFIED"},))

    def read(self, path, *, missing=False):
        self.check()
        if missing and path not in self.device.data:
            return None
        return deepcopy(self.device.data[path]), self.executor._inventory_journal_identity(path.lstat())

    def write(self, path, value, prior):
        self.device.case.assertEqual(self.read(path, missing=True), prior)
        self.device.write(path, value)
        return self.read(path)

    def close_observers(self):
        for resource in self.reader.resources:
            resource["state"] = "CLOSED"


class OwnerHookFixture:
    def __init__(self, case, stage="B_PREPARATION", *, initialize=True):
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
        self.readiness_body = self.result_at = self.loss = None
        self.fail_readiness = self.wrong_ack = False
        self.probe_age = 0
        self.healthy = True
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
            send_heartbeat=lambda body, *, scoped_deadline: self.events.append("heartbeat"),
            collect_and_send_observation=self.observation)
        authority = ScopeTimeAuthority(digest(self.scope), "unit-window", self.scope["node_id"],
            self.scope["tenant_id"], self.scope["access_id"], self.stamp(-60), self.stamp(900),
            self.stamp(890), self.stamp(870), 1.0, 0.1, 4, 1, 2)
        origin = self.clock
        self.deadline = ScopedDeadline(self.scope, authority, verify_authority=lambda a: case.assertIs(a, authority),
            wall=lambda: self.clock.timestamp(), monotonic=lambda: 100 + (self.clock - origin).total_seconds())
        self.executor = one_access.OneAccessExecutor(self.agent, self.scope, self.journal, scoped_deadline=self.deadline)
        s = self.session = object.__new__(stock_cold_start.StockColdSession)
        s.device = self
        s.scope = deepcopy(self.scope)
        s.window = {k: getattr(authority, k) for k in ("scope_id", "node_id", "access_id", "not_before", "not_after")}
        s.window.update(purpose="inventory", command_binding_sha256=digest({}), identity_receipt_sha256=digest(None),
                        owner_birth={"pid": os.getpid()}, panel_birth={"test": 1}, source_sha256="b" * 64)
        s._expected_identity_sha = None
        s._inventory_active_probe, s._inventory_probe_history = None, ()
        s.phase, s.closed = "HELD_VERIFIED", False
        s.native_verified = s.native_route_verified = s.native_balancer_verified = True
        s.expected, s.core_birth = ({"unit": "effective"}, "a" * 64), {"core": 1}
        s.ledger = SimpleNamespace(events=[])
        s.root = self.root / "cold"
        s.root.mkdir()
        s.journal = s.root / "cold-start.json"
        s.journal.touch()
        self.data[s.journal] = {"phase": "HELD_VERIFIED"}
        s.current = mock.Mock(return_value=s.expected[0])
        reader = s._inventory_reader = SimpleNamespace(state="RUNNING", owner=mock.Mock(), requests=[],
            _active=None, _pending=None, _generation=1, suspended_request=None, quarantine=mock.Mock(),
            thread=SimpleNamespace(is_alive=lambda: reader.state != "OWNER_STOPPED"),
            _stopped=SimpleNamespace(is_set=lambda: reader.state == "OWNER_STOPPED"),
            resources=[dict(kind="observer-original", state="HELD", fd=i, closing=None) for i in range(101, 105)])
        reader._join_owner = lambda io: setattr(reader, "state", "OWNER_STOPPED")
        owner = self
        class Clock:
            @staticmethod
            def now(_zone): return owner.clock
        for name, value in [("datetime", Clock), ("NODE_CONFIG_PATH", self.root / "config.json"),
                ("private_directory", mock.Mock()), ("node_mutation_lock", self.lock),
                ("read_json", self.read), ("write_json", self.write)]:
            self.stack.enter_context(mock.patch.object(one_access, name, value))
        self.stack.enter_context(mock.patch.object(inventory_handback, "OwnerIO", SyntheticJournal))
        self.stack.enter_context(mock.patch.object(one_access_probes, "collect_health_stock", side_effect=self.probe))
        self.stack.enter_context(mock.patch.object(node_agent, "run_json_command", return_value={"unit": "ABI"}))
        if initialize:
            # Trust boundary is test-only. Production refuses this incomplete path.
            self.executor._deadline_gate = self.synthetic_boundary
            self.arm()

    def synthetic_boundary(self, *, command_deadline=None):
        self.executor._phase_deadline(command_deadline).check()

    def arm(self):
        self.case.assertEqual(self.executor._prepare_inventory_owner(self.session), {"state":"INVENTORY_OWNER_PREPARED"})
        self.case.assertEqual(self.executor.refresh_initial_inventory(), {"state":"INITIAL_READINESS_ACCEPTED"})
        self.case.assertEqual(self.events, ["lock", "unlock", "lock", "probe", "heartbeat", "readiness", "unlock"])
        self.case.assertEqual(self.transport.api_json.call_count, 1)
        self.initial_calls = tuple(self.transport.api_json.call_args_list)
        self.initial_events = tuple(self.events)
        self.events.clear()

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

    def wire(self, method, path, body, expected, *, scoped_deadline):
        self.case.assertEqual(self.lock_depth, 1)
        self.case.assertEqual(method, "POST")
        op = path.rsplit("/", 1)[-1]
        self.case.assertEqual(scoped_deadline, self.executor._phase_deadline(
            self.executor._command_lease[0] if self.executor._command_active else None))
        self.case.assertNotEqual(op, "next")
        if op == "initial-check":
            self.case.assertIs(scoped_deadline, self.deadline)
            self.case.assertEqual(self.data[self.journal / "execution.json"]["phase"], "READY")
            self.events.append("check")
            self.proof = deepcopy(body)
            immutable = {k:v for k,v in self.command.items() if k not in ("attempt","lease_expires_at")}
            self.checked = {"stage":self.stage, "request_sha256":digest(body), "command_sha256":digest(immutable),
                            "check_id":str(uuid4())}
            return deepcopy(self.checked)
        if op == "initial-lease":
            self.events.append("lease")
            self.case.assertEqual(body, {**self.proof,"check_sha256":digest(self.checked)})
            self.case.assertEqual(self.data[self.journal / "execution.json"]["phase"], "LEASE_UNKNOWN")
            if self.loss == op: raise RuntimeError("unit lost lease")
            return deepcopy(self.command)
        if op == "started":
            self.case.assertEqual(body, {"attempt":1})
            self.events.append("start")
            return None
        if op == "materialize":
            self.events.append("material")
            return {"accepted":True}
        if op == "readiness":
            self.events.append("readiness")
            self.case.assertEqual(self.data[self.journal / "readiness.json"]["phase"], "UNKNOWN")
            if self.fail_readiness: raise RuntimeError("unit lost readiness reply")
            if self.wrong_ack: return {"accepted":False}
            if (self.clock - node_agent.parse_timestamp(body["probe_receipt"]["sample_started_at"])).total_seconds() > 30:
                raise RuntimeError("unit expired server probe")
            self.readiness_body = deepcopy(body)
            response = {"accepted":True, "observation_nonce":body["observation_nonce"], "readiness_sha256":digest(body)}
            work = self.executor._inventory_probe_work
            if work is not None and work.phase == "prelease":
                response.update(initial_stage=self.stage, owner_receipt=str(uuid4()))
            return response
        if op == "result":
            self.events.append("result")
            self.case.assertEqual(self.data[self.journal / "execution.json"]["phase"], "RESULT_UNKNOWN")
            if self.loss == op: raise RuntimeError("unit lost result")
            self.result_at = self.clock + timedelta(milliseconds=1)
            return None
        raise AssertionError("unexpected wire operation")

    def runtime(self, kind, payload, *, scoped_deadline):
        self.case.assertIs(scoped_deadline, self.executor._command_lease[0])
        scoped_deadline.assert_runtime_payload(payload)
        self.events.append("runtime")
        self.case.assertIsNone(self.executor._last_stock_probe)
        self.case.assertIsNone(self.executor._stock_probe_session)
        return {"unit":"material"}

    def owner(self, *, scoped_deadline):
        self.events.append("owner")
        self.case.assertEqual(self.lock_depth, 1)
        self.case.assertEqual(self.data[self.journal / "execution.json"]["phase"], "READINESS_UNKNOWN")
        self.case.assertIn("material", self.events)
        return self.session.begin_inventory_probe(scoped_deadline=scoped_deadline)

    def probe(self, config, scope, session, receipt_sink, *, scoped_deadline):
        self.events.append("probe")
        self.case.assertIs(session, self.session)
        session.current(scoped_deadline=scoped_deadline)
        work = self.executor._inventory_probe_work
        if work is not None:
            work.fresh_probe(scoped_deadline)
        receipt_sink({"schema":"wm-stock-exit-probes/1", "scope_sha256":digest(scope),
            "config_sha256":scope["config_sha256"], "exit_ids":scope["exit_ids"],
            "window_sha256":stock_cold_start.window_pin(session.window),
            "results":[True,True], "sample_started_at":self.stamp(-self.probe_age), "sample_completed_at":self.stamp()})
        return {"healthy_exits":2 if self.healthy else 1, "total_exits":2, "node_status":"healthy"}

    def observation(self, one_access_probe, *, scoped_deadline):
        scoped_deadline.check()
        self.agent.last_health_state = one_access_probe(self.config)
        self.agent.runtime.update(last_observation_at=self.stamp(), last_observation_hash=node_agent.observation_digest(self.agent.last_health_state),
            last_observation_version=self.scope["node_version"], pending_health_observation=None)

    def heartbeat_body(self, scoped_executor, *, scoped_deadline):
        scoped_deadline.check()
        scoped_executor.confirm_heartbeat_scope(self.agent, self.config)
        return {"sent_at":self.stamp(), "capabilities":{"access_placements_v2":True, "access_quota_v3":True,
            "command_polling":False, "command_execution":False}}

    def refresh(self, nonce):
        self.executor.observe_stock(self.session)
        self.executor.heartbeat()
        return self.executor.readiness(nonce)
