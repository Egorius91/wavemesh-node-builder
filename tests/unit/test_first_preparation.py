"""Local joined execution. Synthetic clock sources, OS, A/API readers and HTTP."""
from copy import deepcopy
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
import hashlib
import unittest
from unittest import mock

import test_held_inventory as held
import scoped_deadline
import scope_clock_owner as clocks
from primary_return_owner import receipt_pin
from runtime_findings import digest, encoded
from scoped_deadline import DeadlineStop


class FirstTests(unittest.TestCase):
    # Reuse the native custody substitutes, without the fixture's dispatch bypass.
    abi = held.HeldTests.abi

    def issue_inventory_clock(self, f, authority):
        s = f.saas_scope
        a = s["primary"]
        projection = dict(f.scope, node_id=a["nodeId"])
        window = dict(scope_id=s["scopeId"], node_id=a["nodeId"], access_id=s["accessId"],
                      not_before=s["notBefore"], not_after=s["notAfter"])
        trust = dict(schema="wm-primary-return-trust/1", scope_id=s["scopeId"],
                     scope_sha256=digest(projection), window_sha256=digest(window),
                     cold_source_sha256=digest("cold"), sender_holder="sender_mock",
                     receiver_holder="receiver_mock", custody_approval_sha256=digest("approved"),
                     expected_egress_ref=digest("egress"), address_family=4, clock_error_ms=251)
        self.trust = encoded(trust) + b"\n"
        s["primaryReturnTrustSha256"] = hashlib.sha256(self.trust).hexdigest()
        producer = Path(held.one_access.__file__).read_bytes()
        s["readinessProducerSha256"] = hashlib.sha256(producer).hexdigest()
        s["secondary"]["runtimeSha256"] = hashlib.sha256(f.agent.config.access_runtime_path.read_bytes()).hexdigest()
        if self._testMethodName == "test_previous_producer_stops_before_journal":
            s["readinessProducerSha256"] = digest("prior producer")
        origin = f.clock

        class Wall(datetime):
            @classmethod
            def now(cls, tz=None):
                return f.clock

        self.tick = 0

        def reading():
            self.tick += 1
            return round(f.clock.timestamp()) * clocks.NS + self.tick

        def reader(role):
            return SimpleNamespace(
                identity=lambda: ["virtual", role], sample=lambda ticket: (ticket, reading()),
                primary_receipt=lambda ticket, **kw: self.primary(role, ticket, **kw))

        def custody(facts, pins):
            start = round(origin.timestamp()) * clocks.NS
            return clocks.ClockTerms(digest([vars(facts), pins]), start - 60 * clocks.NS,
                start + 900 * clocks.NS, 10, 10, 1, 960 * clocks.NS, 50000000, 200000000,
                authority.grant_expires_at, authority.credential_expires_at)

        mono = lambda: 100 + (f.clock - origin).total_seconds()
        f.stack.enter_context(mock.patch.object(scoped_deadline, "datetime", Wall))
        f.stack.enter_context(mock.patch.object(scoped_deadline, "time", SimpleNamespace(monotonic=mono)))
        f.stack.enter_context(mock.patch.object(clocks, "time", SimpleNamespace(time_ns=reading)))
        self.clock = clocks.ClockOwner(f.scope, f.session.window, s, custody=custody,
            reference=reader("reference"), readers={role: reader(role) for role in clocks.ROLES})
        return self.clock.issue(minimum_start=2, completion=4, journal=1)

    def setUp(self):
        held.HeldTests.setUp(self)
        del self.e._deadline_gate
        self.fault = None

    def primary(self, role, ticket, *, after_ms, limit):
        f = self.f
        limit.timeout()
        self.assertIs(limit.budget, self.root)
        if after_ms is None:
            self.assertEqual(role, "A")
            self.assertTrue(self.s.closed)
            f.events.append("retained")
            if self.fault == "final":
                raise TimeoutError("lost handback witness")
        elif role == "A":
            self.assertEqual(f.events[-1], "check")
            self.assertEqual(f.data[f.journal / "execution.json"]["phase"], "READY")
            f.events.append("A")
            f.clock += timedelta(seconds=2)
            j = {"phase": "HELD_VERIFIED"}
            c = dict(j, purpose="identity", node_id="other_node", access_id=f.scope["access_id"],
                     tenant_id=f.scope["tenant_id"], allow_add_b=False, external_window_released=False,
                     journal_sha256=digest(j))
            self.packet = dict(cold=c, held_journal=j, current_journal=deepcopy(j),
                               owner_readback=dict(held_current=True, receipt_raw_sha256=digest(c),
                                   journal_sha256=digest(j), observed_at=f.stamp(-2 if self.fault == "stale" else 0)))
        else:
            self.assertEqual(role, "API")
            f.events.append("API")
        packet = deepcopy(self.packet)
        if role == "API" and self.fault == "mismatch":
            packet["sender"] = "foreign"
        return ticket, receipt_pin(f.saas_scope, packet)

    def wire(self, method, path, *args, **kwargs):
        result = held.HeldTests.wire(self, method, path, *args, **kwargs)
        if path.endswith("/result"):
            self.f.clock += timedelta(seconds=1)
        return result

    def start(self, clock=None):
        flow = self.e.prepare_first_secondary(clock=self.clock if clock is None else clock,
            trust=self.trust, panel_backend=self.panel, runtime_sha256=digest(self.agent.runtime))
        self.assertEqual(flow.phase, "READY")
        self.f.clock += timedelta(seconds=1)
        return flow

    def no_replay(self, flow):
        before = tuple(self.f.events)
        with self.assertRaises(DeadlineStop):
            flow.complete()
        self.assertEqual(before, tuple(self.f.events))

    def test_from_held_owner_to_single_local_return(self):
        flow = self.start()
        result = flow.complete()
        self.assertEqual(result, dict(state="LOCAL_INVENTORY_CLOSED", external_window_released=False,
            held_receipt_sha256=digest(self.receipt),
            local_record_sha256=digest(self.f.data[self.e.root / "inventory-handback.json"])))
        self.assertEqual([x for x in self.f.events if x not in ("lock", "unlock")],
            ["readiness", "check", "A", "API", "lease", "start", "runtime", "material",
             "readiness", "result", "readiness", "retained"])
        self.assertEqual(self.holder.state, "TAKEN")
        self.assertCountEqual(self.closed_observers, [101, 102, 103, 104, 111, 112, 114])
        self.assertIs(flow.child, self.preclaim)
        self.assertLess(flow.child._end, self.root._end)
        self.assertEqual([w.deadline for w in self.s._inventory_probe_history],
                         [self.root, flow.child, self.root])
        self.assertTrue(self.clock._closed)
        self.assertFalse(self.root.unknown)
        self.no_replay(flow)

    def test_stale_primary_stops_before_lease_intent(self):
        self.fault = "stale"
        self.refuse_lease()

    def test_api_receipt_must_match(self):
        self.fault = "mismatch"
        self.refuse_lease()

    def refuse_lease(self):
        flow = self.start()
        with self.assertRaises(DeadlineStop):
            flow.complete()
        self.assertTrue(self.root.unknown)
        self.assertNotIn("lease", self.f.events)
        self.assertEqual(self.f.data[self.e.root / "execution.json"]["phase"], "READY")
        self.no_replay(flow)

    def test_result_ack_unknown_no_second_command_or_return(self):
        flow = self.start()
        self.f.loss = "result"
        with self.assertRaisesRegex(RuntimeError, "lost result"):
            flow.complete()
        self.assertTrue(self.root.unknown)
        self.assertEqual(self.f.events.count("result"), 1)
        self.assertEqual(self.f.data[self.e.root / "execution.json"]["phase"], "RESULT_UNKNOWN")
        self.assertIsNone(self.e._inventory_terminal)
        self.no_replay(flow)

    def test_no_return_if_original_primary_lost_after_local_close(self):
        flow = self.start()
        self.fault = "final"
        with self.assertRaisesRegex(TimeoutError, "lost handback"):
            flow.complete()
        self.assertTrue(self.root.unknown)
        self.assertTrue(self.s.closed)
        self.assertEqual(self.holder.state, "BOUND")
        self.no_replay(flow)

    def test_different_clock_rejected_before_journal(self):
        with self.assertRaises(DeadlineStop):
            self.start(clock=object())
        self.assertTrue(self.root.unknown)
        self.assertNotIn(self.e.root / "execution.json", self.f.data)
        self.assertFalse(self.f.events)

    def test_previous_producer_stops_before_journal(self):
        with self.assertRaisesRegex(DeadlineStop, "SOURCE_MISMATCH"):
            self.start()
        self.assertNotIn(self.e.root / "execution.json", self.f.data)
        self.assertFalse(self.f.events)


if __name__ == "__main__":
    unittest.main()
