"""Private checkpoint, threaded inventory handback and synthetic kernel calls."""
from copy import deepcopy
from datetime import timedelta
from types import MethodType, SimpleNamespace
import time
import unittest
from unittest import mock

import test_scoped_observation as probes
import inventory_handback
import inventory_reader
from one_access_device import SyntheticJournal, one_access, stock_cold_start as cold
from held_inventory import HeldInventory
from scoped_deadline import DeadlineStop, digest


class HeldTests(unittest.TestCase):
    arm = probes.ProbeTests.arm
    wire = probes.ProbeTests.wire
    abi = probes.ProbeTests.abi

    def setUp(self):
        original = one_access.OneAccessExecutor.bind_initial_owner
        real_io = inventory_handback.OwnerIO

        def start(executor, s, **kwargs):
            f, reader = s.device, s._inventory_reader
            s._inventory_reader = None
            s.phase = "NEW"
            self.assertEqual(s.window["expected_effective_sha256"], digest(s.expected[0]))
            self.holder = HeldInventory(s, f.deadline)
            # Platform substitutes the four native observers and proof input.
            # No stop/save/start, no operation on an actual descriptor.
            s.fd, s.core_fd, s.old_core_fd, s.panel_fd, s.wd = 101, 102, 103, 104, 444
            s.phase = "NATIVE_VERIFIED"
            s.native_route_verified = s.native_balancer_verified = False
            def checkpoint_write(path, data):
                self.assertEqual(path.parent, s.root)
                self.assertEqual(f.lock_depth, 0)
                f.data[path] = deepcopy(data)
                path.touch()
            with mock.patch.object(cold, "write_json", checkpoint_write):
                self.receipt = s.checkpoint({}, None)
            f.stack.enter_context(mock.patch.object(SyntheticJournal, "cold_held", real_io.cold_held))
            if self._testMethodName in {"test_missing_live_holder", "test_self_consistent_rewrite",
                                         "test_substitute_after_readiness",
                                         "test_substitute_parent_same_values"}:
                s._inventory_reader = reader
                reader.parent = f.deadline
                return original(executor, s, **kwargs)

            active = {i: i for i in range(101, 105)}
            self.closed_observers = []
            def kernel(op, args, options, *, guard):
                guard()
                fd, = args
                self.assertIn(fd, active)
                if op == "dup":
                    active[fd + 10] = active[fd]
                    return fd + 10
                if op == "fstat":
                    return SimpleNamespace(st_dev=1, st_ino=active[fd], st_mode=1, st_uid=0)
                self.assertEqual(op, "close")
                self.closed_observers.append(fd)
                del active[fd]
            def cleanup():
                r = s._inventory_reader
                if r and r.thread.is_alive():
                    r.stop()
                if r:
                    self.assertFalse(r.thread.is_alive())
            f.stack.enter_context(mock.patch.object(inventory_reader, "_RETAINED_READERS", []))
            self.addCleanup(cleanup)
            with mock.patch.object(inventory_reader, "_linux_inventory_kernel",
                                   return_value=SimpleNamespace(call=kernel)):
                reader = s.prepare_inventory_reader(f.deadline)
            self.assertTrue(reader.thread.is_alive())

            def close(io):
                io.phase, io.real_end, io.fds = "FINALIZING", time.monotonic() + 5, set()
                for method in ("remaining", "call", "map_request"):
                    setattr(io, method, MethodType(getattr(real_io, method), io))
                real_io.close_observers(io)
                self.assertFalse(active)
            f.stack.enter_context(mock.patch.object(SyntheticJournal, "close_observers", close))
            return original(executor, s, **kwargs)

        with mock.patch.object(one_access.OneAccessExecutor, "bind_initial_owner", start):
            probes.ProbeTests.setUp(self)
        self.s = self.f.session

    def refused(self, reason="INVENTORY_ORIGINAL_HOLDER_REQUIRED"):
        with self.assertRaisesRegex(DeadlineStop, reason) as stopped:
            self.arm()
        self.assertTrue(self.root.unknown)
        self.assertFalse(any(path.parent == self.e.root and path.name != "runtime.json" for path in self.f.data))
        self.assertFalse(self.pending)
        self.assertFalse(self.s.closed)
        return stopped.exception

    def test_self_consistent_rewrite(self):
        h = self.f.data[self.s.root / "held-receipt.json"]
        j = self.f.data[self.s.root / "held-journal.json"]
        h["allow_add_b"] = True
        j["facts_sha256"] = digest({k: v for k, v in h.items() if k != "journal_sha256"})
        h["journal_sha256"] = digest(j)
        self.f.data[self.s.journal] = deepcopy(j)
        self.refused()

    def test_missing_live_holder(self):
        del self.s._held_inventory
        outer = self.refused("DEADLINE_PROBE_ADMISSION_REQUIRED")
        self.assertEqual(str(outer.__context__), "DEADLINE_MTLS_BINDING_LOST_NO_REPLAY")
        self.assertEqual(str(outer.__context__.__context__), "INITIAL_OWNER_BINDING_LOST_NO_REPLAY")

    def test_substitute_after_readiness(self):
        import copy
        self.arm()
        self.e.refresh_initial_inventory()
        events = tuple(self.f.events)
        prior = deepcopy(self.f.data)
        self.s._held_inventory = copy.copy(self.holder)
        with self.assertRaisesRegex(DeadlineStop, "INITIAL_OWNER_BINDING_LOST_NO_REPLAY"):
            self.e.cycle(preparation_session=self.f.owner)
        self.assertTrue(self.root.unknown)
        self.assertEqual(self.f.data, prior)
        self.assertEqual(tuple(self.f.events), events)
        self.assertIsNone(self.e._command_lease)
        self.assertFalse(self.s.closed)

    def test_substitute_parent_same_values(self):
        import copy
        self.s._inventory_reader.parent = copy.copy(self.root)
        self.refused()

    def run_to_completion(self):
        self.arm()
        self.e.refresh_initial_inventory()
        self.f.clock += timedelta(seconds=1)
        self.e.cycle(preparation_session=self.f.owner)
        completion = self.e.pending_inventory_completion()
        self.f.clock += timedelta(seconds=70)
        return completion

    def verify_pending(self):
        self.assertEqual(self.f.data[self.e.root / "execution.json"]["phase"], "LOCAL_CLOSED_EXTERNAL_PENDING")
        self.assertIs(self.f.data[self.e.root / "inventory-handback.json"]["external_window_released"], False)
        self.assertEqual(self.f.events.count("material"), 1)
        self.assertEqual(self.f.events.count("result"), 1)

    def test_single_local_return_lost_to_receiver(self):
        self.e.refresh_post_result_inventory(self.run_to_completion())
        reader = self.s._inventory_reader
        self.assertFalse(reader.thread.is_alive())
        self.assertNotIn(reader, inventory_reader._RETAINED_READERS)
        self.assertCountEqual(self.closed_observers, [101, 102, 103, 104, 111, 112, 114])
        result = self.holder.take_local_return()
        self.assertEqual(result, {"state": "LOCAL_INVENTORY_CLOSED", "external_window_released": False,
                                  "held_receipt_sha256": digest(self.receipt),
                                  "local_record_sha256": digest(self.f.data[self.e.root / "inventory-handback.json"])})
        self.assertFalse(self.root.unknown)
        with self.assertRaisesRegex(DeadlineStop, "RETURN_UNAVAILABLE"):
            self.holder.take_local_return()
        self.verify_pending()

    def test_loss_of_join_confirmation(self):
        completion = self.run_to_completion()
        reader = self.s._inventory_reader
        join = reader._join_owner
        def loss(io):
            join(io)
            raise TimeoutError
        reader._join_owner = loss
        with self.assertRaises(TimeoutError):
            self.e.refresh_post_result_inventory(completion)
        self.assertFalse(reader.thread.is_alive())
        self.assertIn(reader, inventory_reader._RETAINED_READERS)
        self.assertIsNone(self.e._inventory_terminal)
        self.assertFalse(self.s.closed)
        self.assertTrue(self.root.unknown)
        with self.assertRaises(DeadlineStop):
            self.holder.take_local_return()
        self.assertEqual(self.holder.state, "RETURN_UNKNOWN")
        self.verify_pending()

    def test_closed_record_does_not_replace_original_terminal(self):
        import copy
        self.e.refresh_post_result_inventory(self.run_to_completion())
        self.e._inventory_terminal = copy.copy(self.e._inventory_terminal)
        with self.assertRaises(DeadlineStop):
            self.holder.take_local_return()
        self.assertTrue(self.root.unknown)
        self.verify_pending()


if __name__ == "__main__":
    unittest.main()
