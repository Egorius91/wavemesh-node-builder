"""Owner regressions, maintaining the command and no-replay guarantees under
the new pre-lease admission. Platform and external transport are synthetic.
"""
from datetime import timedelta
from pathlib import Path
import unittest
from unittest import mock

from one_access_device import OwnerHookFixture
import one_access
import one_access_probes
import node_agent
from scoped_deadline import DeadlineStop
from runtime_findings import digest


class OwnerHookTests(unittest.TestCase):
    def assert_no_replay(self, f, owner):
        counts = (f.transport.api_json.call_count, f.agent.execute_access_runtime.call_count)
        self.assertTrue(f.executor._command_active)
        self.assertTrue(f.deadline.unknown)
        with self.assertRaisesRegex(DeadlineStop, "^DEADLINE_COMMAND_LEASE_LOST_NO_REPLAY$"):
            f.executor.cycle(preparation_session=owner)
        self.assertEqual((f.transport.api_json.call_count, f.agent.execute_access_runtime.call_count), counts)
        self.assertTrue(f.deadline.unknown)

    def test_device_authority_still_cannot_open_an_unverified_native_chain(self):
        f = OwnerHookFixture(self, initialize=False)
        e = f.executor
        e.scoped_deadline = None
        with self.assertRaisesRegex(DeadlineStop, "AUTHORITY_REQUIRED"):
            e.cycle(preparation_session=f.owner)
        e.scoped_deadline = f.deadline
        f.transport.assert_scoped_deadline_supported = mock.Mock()
        with self.assertRaisesRegex(DeadlineStop, "FULL_SCOPED_CHAIN_REQUIRED"):
            e.cycle(preparation_session=f.owner)
        f.transport.assert_scoped_deadline_supported.assert_called_once_with(f.deadline)
        self.assertFalse((f.journal / "execution.json").exists())
        f.transport.api_json.assert_not_called()
        f.agent.execute_access_runtime.assert_not_called()

    def test_b_preparation_new_measurement_ack_precedes_result_under_one_lock(self):
        f = OwnerHookFixture(self)
        f.executor._last_stock_probe = {"old": "must be cleared"}
        f.clock += timedelta(seconds=1)
        self.assertEqual(f.executor.cycle(preparation_session=f.owner), {"state": "COMMAND_ACCEPTED"})
        self.assertEqual(f.events, ["lock", "check", "lease", "start", "runtime", "material", "owner",
                                    "probe", "heartbeat", "readiness", "result", "unlock"])
        self.assertEqual(f.data[f.journal / "readiness.json"]["phase"], "ACCEPTED")
        self.assertEqual(f.data[f.journal / "execution.json"]["phase"], "INVENTORY_HANDBACK_PENDING")
        self.assertEqual(f.readiness_body["probe_receipt"]["sample_started_at"], f.stamp())
        f.agent.execute_access_runtime.assert_called_once()
        child = f.agent.execute_access_runtime.call_args.kwargs["scoped_deadline"]
        self.assertIsNot(child, f.deadline)
        self.assertIs(f.executor._inventory_result_completion.work.deadline, child)
        for call in f.transport.api_json.call_args_list[3:]:
            self.assertIs(call.kwargs["scoped_deadline"], child)

    def test_missing_owner_refuses_bound_b_before_lease_start_and_runtime(self):
        f = OwnerHookFixture(self)
        with self.assertRaisesRegex(one_access.OneAccessError, "PREPARATION_OWNER_REQUIRED"):
            f.executor.cycle()
        self.assertEqual(f.events, ["lock", "check", "unlock"])
        self.assertEqual(f.data[f.journal / "execution.json"]["commands"], [])
        f.agent.execute_access_runtime.assert_not_called()

    def test_noncallable_or_old_abi_owner_refuses_before_check(self):
        f = OwnerHookFixture(self)
        for owner in ({}, lambda: f.session):
            with self.assertRaisesRegex(one_access.OneAccessError, "OWNER_REQUIRED"):
                f.executor.cycle(preparation_session=owner)
        self.assertEqual(tuple(f.transport.api_json.call_args_list), f.initial_calls)
        f.agent.execute_access_runtime.assert_not_called()

    def test_invalid_or_lost_owner_never_sends_result_and_cannot_replay(self):
        for fault in ("type", "scope", "purpose", "native", "current", "owner"):
            with self.subTest(fault=fault):
                f = OwnerHookFixture(self)
                def owner(*, scoped_deadline):
                    if fault == "type": return object()
                    if fault == "scope": f.session.scope = {**f.scope, "node_id": "foreign_node"}
                    if fault == "purpose": f.session.window["purpose"] = "identity"
                    if fault == "native": f.session.native_verified = False
                    if fault == "current": f.session.current.side_effect = ValueError("unit changed core")
                    if fault == "owner": raise ValueError("unit owner lost")
                    return f.owner(scoped_deadline=scoped_deadline)
                with self.assertRaisesRegex(DeadlineStop, "CONTINUATION_UNKNOWN_NO_REPLAY"):
                    f.executor.cycle(preparation_session=owner)
                self.assertNotIn("result", f.events)
                self.assertEqual(f.data[f.journal / "execution.json"]["phase"], "READINESS_UNKNOWN")
                self.assert_no_replay(f, owner)
                f.agent.execute_access_runtime.assert_called_once()

    def test_probe_or_ack_failure_retains_unknown_without_result_or_retry(self):
        for fault in ("health", "expired_start", "lost_ack", "wrong_ack"):
            with self.subTest(fault=fault):
                f = OwnerHookFixture(self)
                if fault == "health": f.healthy = False
                elif fault == "expired_start": f.probe_age = 31
                elif fault == "lost_ack": f.fail_readiness = True
                else: f.wrong_ack = True
                with self.assertRaisesRegex(DeadlineStop, "CONTINUATION_UNKNOWN_NO_REPLAY"):
                    f.executor.cycle(preparation_session=f.owner)
                self.assertNotIn("result", f.events)
                self.assertEqual(f.data[f.journal / "execution.json"]["phase"], "READINESS_UNKNOWN")
                self.assert_no_replay(f, f.owner)
                if fault != "health": self.assertEqual(f.data[f.journal / "readiness.json"]["phase"], "UNKNOWN")

    def test_a_no_hook_keeps_command_binding_and_initial_owner_until_handback(self):
        f = OwnerHookFixture(self, "A_DENY")
        self.assertEqual(f.executor.cycle(), {"state":"COMMAND_ACCEPTED"})
        self.assertEqual(f.events, ["lock", "check", "lease", "start", "runtime", "material", "result", "unlock"])
        payload = f.agent.execute_access_runtime.call_args.args[1]
        self.assertEqual(payload["schema_version"], 3)
        self.assertEqual(payload["expected_version"], f.command["expected_version"])
        self.assertFalse(payload["enabled"])
        self.assertIs(f.executor._retained_stock_probe_sessions[0][0], f.session)
        self.assertTrue(f.session._retired_for_runtime)
        self.assertEqual(f.data[f.journal / "execution.json"]["phase"], "PRIMARY_HANDBACK_PENDING")

    def test_only_a_deny_or_b_preparation_can_be_first(self):
        f = OwnerHookFixture(self)
        f.set_command("B_ENABLE")
        with self.assertRaisesRegex(DeadlineStop, "INITIAL_DISPATCH_UNVERIFIED"):
            f.executor.cycle()
        self.assertEqual(f.events, ["lock", "check", "unlock"])
        f.agent.execute_access_runtime.assert_not_called()

    def test_public_readiness_acquires_once_and_consumed_probe_cannot_repeat(self):
        f = OwnerHookFixture(self, initialize=False)
        f.executor._deadline_gate = f.synthetic_boundary
        self.assertEqual(f.refresh("1" * 32), {"state": "SCOPED_READINESS_ACCEPTED"})
        self.assertEqual(f.events.count("lock"), 1)
        with self.assertRaisesRegex(one_access.OneAccessError, "READINESS_NOT_CURRENT"):
            f.executor.readiness("2" * 32)
        self.assertEqual(f.events.count("readiness"), 1)

    def test_b_enable_needs_new_post_result_measurement_and_external_handback(self):
        f = OwnerHookFixture(self)
        f.executor.cycle(preparation_session=f.owner)
        self.assertLess(node_agent.parse_timestamp(f.readiness_body["probe_receipt"]["sample_started_at"]), f.result_at)
        completion = f.executor.pending_inventory_completion()
        f.clock += timedelta(seconds=1)
        self.assertEqual(f.executor.refresh_post_result_inventory(completion), {"state":"POST_RESULT_READINESS_ACCEPTED"})
        self.assertGreaterEqual(node_agent.parse_timestamp(f.readiness_body["probe_receipt"]["sample_started_at"]), f.result_at)
        self.assertTrue(f.session.closed)
        self.assertEqual(f.data[f.journal / "execution.json"]["phase"], "LOCAL_CLOSED_EXTERNAL_PENDING")
        self.assertFalse(f.executor._inventory_terminal.receipt["external_window_released"])
        f.set_command("B_ENABLE")
        count = f.transport.api_json.call_count
        with mock.patch.object(one_access, "collect_profile") as collect:
            with self.assertRaisesRegex(one_access.OneAccessError, "RECONCILIATION_REQUIRED"):
                f.executor.profile(Path("unit-config"), None, None, {"command_id": "command_preparation"}, stock_session=f.session)
            collect.assert_not_called()
        with self.assertRaisesRegex(one_access.OneAccessError, "^ONE_ACCESS_LOCAL_INVENTORY_OWNER_PENDING$"):
            f.executor.cycle()
        self.assertEqual(count, f.transport.api_json.call_count)
        self.assertEqual([x["command_id"] for x in f.data[f.journal / "execution.json"]["commands"]], ["command_preparation"])
        f.agent.execute_access_runtime.assert_called_once()

    def test_pre_result_probe_cannot_be_borrowed_for_b_enable_dispatch(self):
        f = OwnerHookFixture(self)
        f.executor.cycle(preparation_session=f.owner)
        f.set_command("B_ENABLE")
        count = f.transport.api_json.call_count
        with self.assertRaisesRegex(one_access.OneAccessError, "LOCAL_INVENTORY_OWNER_PENDING"):
            f.executor.cycle()
        self.assertEqual(count, f.transport.api_json.call_count)
        self.assertEqual(f.agent.execute_access_runtime.call_count, 1)
        self.assertEqual(f.data[f.journal / "execution.json"]["phase"], "INVENTORY_HANDBACK_PENDING")
        self.assertFalse(f.deadline.unknown)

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
        def observation(one_access_probe, *, scoped_deadline):
            f.observation(one_access_probe, scoped_deadline=scoped_deadline)
            f.agent.last_health_state["detail"] = "Связь"
            f.agent.runtime["last_observation_hash"] = digest(f.agent.last_health_state)
        f.agent.collect_and_send_observation = observation
        with self.assertRaisesRegex(DeadlineStop, "CONTINUATION_UNKNOWN_NO_REPLAY") as failed:
            f.executor.cycle(preparation_session=f.owner)
        self.assertRegex(str(failed.exception.__context__), "OBSERVATION_UNACKNOWLEDGED")
        self.assertNotIn("result", f.events)
        self.assertEqual(f.data[f.journal / "execution.json"]["phase"], "READINESS_UNKNOWN")

    def test_native_verified_flag_does_not_make_an_unarmed_session_current(self):
        f = OwnerHookFixture(self)
        def not_armed(*, scoped_deadline):
            f.session.phase = "NEW"
            f.session.expected = None
            self.assertTrue(f.session.native_verified)
            return f.owner(scoped_deadline=scoped_deadline)
        with self.assertRaisesRegex(DeadlineStop, "CONTINUATION_UNKNOWN_NO_REPLAY"):
            f.executor.cycle(preparation_session=not_armed)
        self.assertNotIn("probe", f.events)
        self.assertNotIn("result", f.events)
        self.assert_no_replay(f, not_armed)


if __name__ == "__main__": unittest.main()
