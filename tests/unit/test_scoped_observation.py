"""Synthetic #402 health path. No real CLI, keys, network or platform operations."""
from copy import deepcopy
from datetime import datetime, timedelta
from types import MethodType
import time
import json
from urllib.parse import parse_qs, urlsplit
import unittest
from unittest import mock

import test_scoped_identity as identity
import one_access_device
from one_access_device import SyntheticJournal
import one_access_probes
import node_agent
from scoped_deadline import DeadlineStop, digest
from scoped_io import AbsoluteHttpBackend, EndpointPin
import scoped_observation as obs
import scoped_auto


class ProbeTests(unittest.TestCase):
    def setUp(self):
        original = one_access_device.fixture
        device = identity.OwnerHookFixture
        stock = one_access_probes.collect_health_stock
        def fixture():
            config, template, scope = original()
            config, self.effective = scoped_auto.prepare_inventory(config, template, scope)
            if self._testMethodName == "test_no_external_edge_check":
                config["network"]["subscription"]["edge_v1"] = True
            return config, template, scope
        def prepared(*args, **kw):
            f = device(*args, **kw)
            f.session.expected = (self.effective, "a" * 64)
            f.session.current.return_value = self.effective
            return f
        with mock.patch.object(one_access_device, "fixture", fixture), mock.patch.object(
                identity, "OwnerHookFixture", prepared):
            identity.IdentityTests.setUp(self)
        f = self.f
        self.e, self.agent = f.executor, f.agent
        self.path = self.e.root / "runtime.json"
        self.path.touch()
        self.pending = []
        self.after_write = self.lose = None
        self.cli_calls = []
        f.data[self.path] = {}
        a = self.agent
        a.config.runtime_path = self.path
        a.config.runtime_finding_mode = "disabled"
        a.last_finding_status = {"state": "DISABLED"}
        a.managed_observer = None
        for method in ("collect_and_send_observation", "_record_mtls_status", "build_heartbeat_payload",
                       "send_heartbeat", "api_json"):
            setattr(a, method, MethodType(getattr(node_agent.NodeAgent, method), a))
        a.placement_runtime_ready = self.abi
        self.preclaim = None
        self.e._deadline_gate = f.synthetic_boundary

        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return f.clock
        # Replace the platform layer beneath ProbeIO. Keep its actual guard
        # and path restrictions for all three phases, including readiness.
        def io_init(io, executor, session, *, deadline):
            io.real_end = time.monotonic() + 900
            io.temporaries = set()
            SyntheticJournal.__init__(io, executor, session, deadline=deadline)
        def read(io, path, *, missing=False):
            io.guard()
            if io.stage[0] == "READINESS":
                with self.assertRaises(DeadlineStop):
                    io.write(self.path, {}, ({}, (1, 2)))
                with self.assertRaises(DeadlineStop):
                    io.map_request(mock.Mock(operation="write"))
            if path == obs.NODE_CONFIG_PATH:
                return deepcopy(f.config), (10, 11)
            return SyntheticJournal.read(io, path, missing=missing)
        def write(io, path, value, prior):
            result = SyntheticJournal.write(io, path, value, prior)
            if self.after_write is not None:
                self.after_write(value)
            return result
        for name, value in (("__init__", io_init), ("guard", SyntheticJournal.check), ("read", read),
                            ("write", write), ("check", obs.ProbeIO.guard)):
            f.stack.enter_context(mock.patch.object(obs.OwnerIO, name, value))
        def cli(command, timeout, *, scoped_deadline):
            self.assertIs(scoped_deadline, self.e._inventory_probe_work.deadline)
            self.cli_calls.append(tuple(command))
            if command[-1] == "--capabilities":
                return {"access_command_schemas": [1, 2, 3], "placement_fence": 5, "disable_absent": True,
                        "unknown_effect_barrier": 1, "traffic_budget": 1, "counter_observations": 1,
                        "quota_protocol_version": 2}
            if "auto" in command:
                return {"auto_routes": [dict(id="route-auto-a", enabled=True, published=True, status="healthy",
                                               strategy="leastPing", healthy_exits=2, total_exits=2)]}
            return {"node_status":"healthy", "routes":[dict(route_id="route-de", exit_id="de",
                                                                enabled=True, status="healthy", latency_ms=20)]}
        for obj, name, value in ((obs,"datetime",Clock), (node_agent,"datetime",Clock),
                                 (one_access_probes,"collect_health_stock",stock),
                                 (one_access_probes,"datetime",Clock), (node_agent,"run_json_command",cli)):
            f.stack.enter_context(mock.patch.object(obj, name, value))
        self.runtime.api_json = self.wire
        base = one_access_probes.ScopeProbePanel(f.config).base
        pin = EndpointPin(base, "127.0.0.1", "loopback-panel",
                          self.root.scope_sha256, self.root.window_sha256)
        self.exits = []
        class PanelStream(identity.Stream):
            def connect_ex(stream, address):
                self.assertEqual(address, (pin.address, urlsplit(base).port))
                return 0
            def send(stream, data):
                w = self.e._inventory_probe_work
                w.require_current_deadline(w._fresh_deadline)
                head, body = bytes(data).split(b"\r\n\r\n", 1)
                self.assertIn(b"/panel/api/xray/testOutbound HTTP/1.1", head)
                fields = parse_qs(body.decode("ascii"))
                self.assertEqual(fields["mode"], ["real"])
                self.exits.append((w.phase, json.loads(fields["outbound"][0])["tag"]))
                return len(data)
            def recv(stream, size):
                reply = b'{"success":true,"obj":{"success":true,"delay":15}}'
                return b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(reply) + reply
        self.panel = AbsoluteHttpBackend(pin, verify_pin=lambda supplied: self.assertIs(supplied, pin),
                                         _socket_factory=lambda *_: PanelStream(self))
        f.stack.enter_context(identity.IdentityTests.hold(self))

    def abi(self, schema=2, *, scoped_deadline):
        if self.e._inventory_probe_work is None:
            self.assertIsNone(self.preclaim)
            self.assertIsNone(self.e._command_lease)
            self.assertIs(scoped_deadline._root, self.root)
            self.assertEqual(scoped_deadline.lease_wire_sha256, digest(self.f.lease_copy))
            self.preclaim = scoped_deadline
        else:
            self.assertIs(scoped_deadline, self.e._inventory_probe_work.deadline)
        return node_agent.NodeAgent.placement_runtime_ready(self.agent, schema, scoped_deadline=scoped_deadline)

    def wire(self, method, path, body, expected, *, scoped_deadline, headers=None, **kw):
        f = self.f
        self.assertEqual(f.lock_depth, 1)
        obs.current(scoped_deadline, runtime=self.runtime)
        stage = path.rsplit("/", 1)[-1]
        if stage not in ("observations", "heartbeat"):
            return f.wire(method, path, body, expected, scoped_deadline=scoped_deadline)
        work = self.e._inventory_probe_work
        is_health = stage == "observations"
        self.assertIs(scoped_deadline, work._fresh_deadline if is_health else work.deadline)
        claim = f.data[self.path][obs.PENDING]
        self.assertEqual(claim["status"], "UNKNOWN")
        self.assertEqual(claim["body"], body)
        self.assertEqual(claim["body_sha256"], digest(body))
        self.assertEqual(claim["phase"], work.phase)
        self.assertEqual(claim["lease_sha256"], getattr(work.deadline, "lease_wire_sha256", None))
        self.assertEqual(expected, (202,) if is_health else (204,))
        self.assertEqual(method, "POST")
        if is_health:
            self.assertEqual(headers, {"Idempotency-Key": claim["idempotency_key"]})
            self.assertEqual(len(body["state"]["routes"]), 1)
            self.assertEqual(len(body["state"]["auto_routes"]), 1)
            self.assertEqual(body["state"]["healthy_exits"], 2)
        else:
            self.assertIsNone(headers)
            self.assertTrue(body["capabilities"]["access_quota_v3"])
            self.assertFalse(body["capabilities"]["command_execution"])
        self.pending.append(deepcopy(claim))
        if self.lose == stage:
            raise TimeoutError("synthetic response lost")
        return {}

    def arm(self):
        self.e.bind_initial_probes(self.panel, runtime_sha256=digest(self.agent.runtime))
        self.e._prepare_inventory_owner(self.f.session)

    def test_prelease_preparation_and_consumed_post_result(self):
        f = self.f
        self.arm()
        self.assertEqual(self.e.refresh_initial_inventory(), {"state":"INITIAL_READINESS_ACCEPTED"})
        observed = f.data[self.path]["last_observation_at"]
        f.clock += timedelta(seconds=1)
        self.assertEqual(self.e.cycle(preparation_session=f.owner), {"state":"COMMAND_ACCEPTED"})
        self.assertIs(self.preclaim, self.e._initial_owner.claim[0])
        completion = self.e.pending_inventory_completion()
        f.clock += timedelta(seconds=70)  # Original child expired. Only the consumed completion may use the parent.
        self.assertEqual(self.e.refresh_post_result_inventory(completion), {"state":"POST_RESULT_READINESS_ACCEPTED"})
        self.assertEqual([(c["phase"], c["stage"]) for c in self.pending], [
            ("prelease", "OBSERVATION"), ("prelease", "HEARTBEAT"),
            ("preparation", "HEARTBEAT"), ("post-result", "HEARTBEAT")])
        self.assertTrue(completion.consumed)
        self.assertEqual(f.data[self.path]["last_observation_at"], observed)
        self.assertEqual(f.data[self.path][obs.LAST]["status"], 204)
        self.assertNotIn(obs.PENDING, f.data[self.path])
        self.assertEqual(f.data[f.journal / "execution.json"]["phase"], "LOCAL_CLOSED_EXTERNAL_PENDING")
        self.assertEqual(f.events.count("material"), 1)
        self.assertEqual(f.events.count("result"), 1)
        self.assertEqual(self.exits, [(phase, tag) for phase in ("prelease", "preparation", "post-result")
                                      for tag in ("wm-exit-de", "wm-exit-dk")])
        self.assertEqual(f.events.count("readiness"), 3)
        with self.assertRaises(node_agent.AgentError):
            self.agent.send_heartbeat({"synthetic": True})
        self.assertFalse(self.root.unknown)

    def lost(self, step, count):
        self.arm()
        self.lose = step
        with self.assertRaises(DeadlineStop):
            self.e.refresh_initial_inventory()
        self.assertTrue(self.root.unknown)
        saved = deepcopy(self.f.data[self.path])
        self.assertEqual(saved[obs.PENDING], self.pending[-1])
        self.assertEqual(self.e._inventory_probe_work.state, "UNKNOWN")
        self.assertEqual(self.f.data[self.f.journal/"execution.json"]["phase"], "PREREADY_UNKNOWN")
        with self.assertRaises(DeadlineStop):
            self.e.refresh_initial_inventory()
        with self.assertRaises(node_agent.AgentError):
            self.agent.collect_and_send_observation()
        with self.assertRaises(node_agent.AgentError):
            self.agent.send_heartbeat({"synthetic": True})
        self.assertEqual(len(self.pending), count)
        self.assertEqual(saved, self.f.data[self.path])
        self.assertNotIn("readiness", self.f.events)
        self.assertNotIn("lease", self.f.events)

    def test_observation_reply_lost(self):
        self.lost("observations", 1)

    def test_heartbeat_reply_lost(self):
        self.lost("heartbeat", 2)

    def test_prior_pending_not_sent_by_another_owner(self):
        self.agent.runtime["pending_health_observation"] = {"prior": 1}
        self.f.data[self.path] = deepcopy(self.agent.runtime)
        with self.assertRaises(DeadlineStop):
            self.arm()
        self.assertFalse(self.pending or self.cli_calls)
        self.assertTrue(self.root.unknown)

    def test_file_replaced_after_intent_before_post(self):
        self.arm()
        def replace(value):
            if obs.PENDING in value:
                self.f.data[self.path]["foreign"] = True
        self.after_write = replace
        with self.assertRaises(DeadlineStop):
            self.e.refresh_initial_inventory()
        self.assertTrue(self.root.unknown)
        self.assertTrue(self.f.data[self.path]["foreign"])
        self.assertFalse(self.pending)

    def test_no_external_edge_check(self):
        self.arm()
        self.assertEqual(digest(self.f.config), self.e.scope["config_sha256"])
        with mock.patch.object(node_agent, "subscription_edge_status") as edge:
            with self.assertRaises(DeadlineStop):
                self.e.refresh_initial_inventory()
            edge.assert_not_called()
        self.assertFalse(self.pending or self.cli_calls)
