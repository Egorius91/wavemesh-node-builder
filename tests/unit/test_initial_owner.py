"""Initial command under synthetic platform edges. Never a native admission."""
from copy import deepcopy
from datetime import timedelta
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

from one_access_device import OwnerHookFixture
from one_access_owner import InitialOwner, inspect_material_unknown
from runtime_findings import digest
from scoped_deadline import DeadlineStop


class InitialOwnerTests(unittest.TestCase):
    def assert_held(self, f, phase):
        journal = f.data[f.journal / "execution.json"]
        self.assertEqual(journal["phase"], phase)
        self.assertTrue(f.deadline.unknown)
        self.assertNotIn("result", f.events)
        before = (list(f.events), f.agent.execute_access_runtime.call_count, f.transport.api_json.call_count)
        with self.assertRaises(DeadlineStop):
            f.executor.cycle(preparation_session=f.owner)
        self.assertEqual(before, (f.events, f.agent.execute_access_runtime.call_count, f.transport.api_json.call_count))
        self.assertEqual(journal, f.data[f.journal / "execution.json"])

    def test_loss_after_acceptance_real_local_child_and_passive_receipt(self):
        f = OwnerHookFixture(self)
        processes, applied = [], []
        def launch(owner, request, output):
            # Real handle, synthetic payload, no panel or network on either side.
            process = subprocess.Popen(
                [sys.executable, "-I", "-B", "-S", str(Path(__file__).with_name("one_access_child.py")),
                 str(request), str(output), str(f.root)],
                executable=sys.executable, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env={k: os.environ[k] for k in ("SystemRoot", "SYSTEMROOT", "WINDIR") if k in os.environ})
            processes.append(process)
            self.addCleanup(process.wait, timeout=10)
            return process

        def wire(method, path, body, *args, **kwargs):
            result = f.wire(method, path, body, *args, **kwargs)
            if path.endswith("/materialize"):
                self.assertEqual(f.material_journal["phase"], "MATERIAL_UNKNOWN")
                self.assertEqual(f.material_journal["material_binding"]["material_sha256"], digest(body))
                applied.append(deepcopy(body))
                raise TimeoutError("unit response lost after recording")
            return result
        f.transport.api_json.side_effect = wire
        with mock.patch.object(InitialOwner, "_launch", new=launch):
            with self.assertRaisesRegex(TimeoutError, "response lost"):
                f.executor.cycle(preparation_session=f.owner)
        owner = f.executor._initial_owner
        self.assertEqual(len(processes), 1)
        self.assertIs(owner.process, processes[0])
        self.assertEqual(owner.process.returncode, 0)
        self.assertFalse(Path(owner.directory.name).exists())
        self.assertIs(owner.claim[0], f.executor._command_lease[0])
        self.assertIs(owner.claim[0]._root, f.deadline)
        self.assertLess(owner.claim[0]._end, f.deadline._end)
        self.assertEqual(f.events, ["lock", "check", "lease", "start", "runtime", "material", "unlock"])
        self.assertEqual(len(applied), 1)
        self.assertEqual(len(f.material_journal["commands"]), 1)
        self.assertEqual(f.material_journal["commands"][0]["attempt"], 1)
        self.assertNotIn("owner_receipt", json.dumps(f.material_journal))
        self.assertNotIn("traffic_counters", json.dumps(f.material_journal))
        self.assertNotIn("owner", f.events)
        self.assert_held(f, "MATERIAL_UNKNOWN")
        pin = f.held_pin["journal_sha256"]
        self.assertEqual(pin, owner.journal_sha256)
        original = deepcopy(f.data)
        calls = f.transport.api_json.call_count
        fence = json.loads(owner.fence_path.read_text(encoding="utf-8"))
        self.assertEqual(inspect_material_unknown(f.scope, f.lease_copy, f.material_journal, fence, journal_sha256=pin),
                         {"local_execution": "MATCHED", "material_sha256": digest(applied[0]),
                          "delivery": "UNKNOWN", "completion": "UNKNOWN", "replay_allowed": False})
        for subject, field, value in (("journal", "phase", "RESULT_UNKNOWN"),
                                      ("command", "attempt", 2),
                                      ("command", "lease_expires_at", f.stamp(50)),
                                      ("fence", "execution_complete", False),
                                      ("fence", "placement_payload_hash", "a" * 64),
                                      ("fence", "version", 2)):
            with self.subTest(subject=subject, field=field):
                records = deepcopy(dict(journal=f.material_journal, command=f.command, fence=fence))
                records[subject][field] = value
                with self.assertRaisesRegex(DeadlineStop, "UNVERIFIED_NO_REPLAY"):
                    inspect_material_unknown(f.scope, **records, journal_sha256=pin)
        self.assertEqual(f.data, original)
        self.assertEqual(f.transport.api_json.call_count, calls)
        self.assertEqual(f.agent.execute_access_runtime.call_count, 1)
        self.assertTrue(f.deadline.unknown)

    def test_bound_local_owner_is_not_native_admission(self):
        f = OwnerHookFixture(self, initialize=False)
        f.executor.bind_initial_owner(f.session, saas_scope=f.saas_scope, retain_pin=f.retain)
        self.assertIs(f.executor._initial_owner.root, f.deadline)
        with self.assertRaisesRegex(DeadlineStop, "DEADLINE_FULL_SCOPED_CHAIN_REQUIRED"):
            f.executor._prepare_inventory_owner(f.session)
        self.assertNotIn(f.journal / "execution.json", f.data)
        f.transport.api_json.assert_not_called()

    def test_wrong_birth_stops_before_owner_journal(self):
        f = OwnerHookFixture(self, initialize=False)
        f.session.window["owner_birth"]["start_ticks"] = "43"
        with self.assertRaises(DeadlineStop):
            f.executor.bind_initial_owner(f.session, saas_scope=f.saas_scope, retain_pin=f.retain)
        f.transport.api_json.assert_not_called()
        self.assertNotIn(f.journal / "execution.json", f.data)
        self.assertTrue(f.deadline.unknown)

    def test_changed_authority_or_saas_scope_stops_before_check(self):
        for changed in ("time", "scope"):
            with self.subTest(changed=changed):
                f = OwnerHookFixture(self)
                if changed == "time":
                    f.deadline._end += 1
                else:
                    f.saas_scope["secondary"]["credentialId"] = "other"
                with self.assertRaises(DeadlineStop):
                    f.executor.cycle(preparation_session=f.owner)
                self.assertEqual(f.transport.api_json.call_count, len(f.initial_calls))
                self.assertTrue(f.deadline.unknown)

    def test_unknown_child_keeps_exact_handle_and_channel(self):
        f = OwnerHookFixture(self, "A_DENY")
        child = mock.Mock(pid=500, returncode=None)
        child.wait.side_effect = subprocess.TimeoutExpired("synthetic", 10)
        with mock.patch.object(InitialOwner, "_launch", return_value=child) as launch:
            with self.assertRaises(subprocess.TimeoutExpired):
                f.executor.cycle()
            self.assert_held(f, "RUNTIME_UNKNOWN")
            launch.assert_called_once()
        owner = f.executor._initial_owner
        self.assertIs(owner.process, child)
        child.wait.assert_called_once()
        child.kill.assert_not_called()
        child.terminate.assert_not_called()
        self.assertTrue((Path(owner.directory.name) / "request.json").exists())
        self.assertEqual(f.events.count("material"), 0)
        self.assertIs(f.executor._retained_stock_probe_sessions[0][0], f.session)

    def test_expired_budget_or_changed_fence_prevents_material(self):
        for fault in ("time", "fence", "child"):
            with self.subTest(fault=fault):
                f = OwnerHookFixture(self, "A_DENY")
                def runtime(*args, **kwargs):
                    result = f.runtime(*args, **kwargs)
                    if fault == "time":
                        f.clock += timedelta(seconds=56)
                    elif fault == "fence":
                        f.executor._initial_owner.fence_path.write_text("{}", encoding="utf-8")
                    else:
                        kwargs["scoped_deadline"]._end += 10
                    return result
                f.agent.execute_access_runtime.side_effect = runtime
                with self.assertRaises(DeadlineStop):
                    f.executor.cycle()
                self.assert_held(f, "MATERIAL_UNKNOWN" if fault == "fence" else "RUNTIME_UNKNOWN")
                self.assertNotIn("material", f.events)

    def test_loss_of_witness_or_replaced_journal_blocks_before_send(self):
        for stage in ("A_DENY", "B_PREPARATION"):
            for fault in ("no_ack", "changed"):
                with self.subTest(stage=stage, fault=fault):
                    f = OwnerHookFixture(self, stage, initialize=False)
                    f.executor._deadline_gate = f.synthetic_boundary
                    retain = f.retain
                    def capture(pin, *, scoped_deadline):
                        receipt = retain(pin, scoped_deadline=scoped_deadline)
                        if fault == "no_ack":
                            return None
                        f.data[f.journal / "execution.json"]["commands"][0]["attempt"] = 2
                        return receipt
                    f.retain = capture
                    f.arm()
                    with self.assertRaises(DeadlineStop):
                        f.executor.cycle(preparation_session=f.owner)
                    self.assertNotIn("material", f.events)
                    self.assert_held(f, "MATERIAL_UNKNOWN")

    def test_ambiguous_or_duplicate_ack_does_not_authorize_result(self):
        for ack in (None, {}, {"accepted": False}, {"accepted": True, "already_processed": True}):
            with self.subTest(ack=ack):
                f = OwnerHookFixture(self, "A_DENY")
                def wire(method, path, body, *args, **kwargs):
                    result = f.wire(method, path, body, *args, **kwargs)
                    return ack if path.endswith("/materialize") else result
                f.transport.api_json.side_effect = wire
                with self.assertRaisesRegex(RuntimeError, "MATERIAL_ACK_UNKNOWN"):
                    f.executor.cycle()
                self.assert_held(f, "MATERIAL_UNKNOWN")
                self.assertEqual(f.events.count("material"), 1)


if __name__ == "__main__":
    unittest.main()
