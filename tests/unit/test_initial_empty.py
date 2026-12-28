"""Whole first B path with synthetic I/O boundaries. No network or spawned code."""
from contextlib import ExitStack, nullcontext
from datetime import timedelta
import json
import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "agent"), str(ROOT / "scripts/lib")]

import access_runtime as runtime
import initial_empty as empty
import one_access_owner as owners
import test_scoped_identity as identity
import test_scoped_observation as probes
from scoped_deadline import DeadlineStop, digest


class EmptyBTests(unittest.TestCase):
    arm = probes.ProbeTests.arm
    wire = probes.ProbeTests.wire
    abi = probes.ProbeTests.abi

    def setUp(self):
        real_device = identity.OwnerHookFixture
        def device(*args, **kw):
            device = real_device(*args, **kw)
            device.agent.config.access_runtime_path.write_bytes(Path(runtime.__file__).read_bytes())
            self.store = device.root / "access-store"
            self.store.mkdir(mode=0o700)
            device.agent.config.access_state_root = self.store
            return device
        with mock.patch.object(identity, "OwnerHookFixture", device):
            probes.ProbeTests.setUp(self)
        self.e = self.f.executor
        self.f.launch = self.drive
        self.fence = self.store / "access_fixture.fence"
        self.sent, self.controls, self.writes = [], [], []
        self.rows = [{"email": "other_client"}]
        self.drop = False
        self.fault = None
        self.arm()
        self.assertEqual(self.e.refresh_initial_inventory(), {"state":"INITIAL_READINESS_ACCEPTED"})

    def drive(self, owner, request, output):
        f = self.f
        operation = owner._runtime_operation
        self.assertIs(operation.budget, self.preclaim)
        self.assertEqual(operation.budget.lease_wire_sha256, digest(f.lease_copy))
        fake_clock = SimpleNamespace(monotonic=f.deadline._mono, time=f.deadline._wall)
        with mock.patch.object(empty, "time", fake_clock):
            raw = empty.child_limit(owner, operation, request, output)
        self.controls.append(raw)
        self.assertEqual(json.loads(raw)["end"], self.preclaim._end - f.deadline.authority.completion_reserve_seconds)
        class Stream:
            def __enter__(stream): return stream
            def __exit__(stream, *args): pass
            def connect(stream, address):
                self.assertEqual(address, ("127.0.0.1", f.config["panel"]["listen_port"]))
            def settimeout(stream, timeout): self.assertTrue(0 < timeout <= 20)
            def setblocking(stream, flag): self.assertFalse(flag)
            def sendall(stream, packet):
                line = packet.split(b"\r\n")[0]
                self.sent.append(line.startswith(b"GET /") and line.endswith(b"/panel/api/clients/list HTTP/1.1"))
            def recv(stream, size):
                data = json.dumps(dict(success=True, obj=self.rows)).encode()
                if self.fault == "lost_parent" and len(self.sent) == 2:
                    self.drop = True
                return b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(data) + data
        def read(fd, n):
            self.assertEqual(fd, 0)
            if n == 4097:
                return raw
            if self.drop:
                return b""
            raise BlockingIOError()
        os_stub = SimpleNamespace(name=os.name, fstat=lambda _: SimpleNamespace(st_mode=stat.S_IFIFO, st_dev=11, st_ino=12),
            getppid=lambda: f.birth["pid"], get_blocking=lambda _: False, read=read)
        if os.name == "posix":
            os_stub.geteuid = os.geteuid  # Keep the actual store ownership check.
        system = SimpleNamespace(platform="linux")
        sockets = SimpleNamespace(AF_INET=2, SOCK_STREAM=1, socket=lambda *a: Stream())
        paths = Path.read_text
        def load(path, *args, **kw):
            if path == Path("/etc/wavemesh-node/config.json"):
                return json.dumps(f.config)
            return paths(path, *args, **kw)
        original_replace = runtime.os.replace
        original_chmod = runtime.os.chmod
        def replace(src, dst):
            self.writes.append(Path(dst).name)
            original_replace(src, dst)
        def chmod(path, mode):
            original_chmod(path, mode)
            if self.fault == "deadline" and "access_fixture.fence" in str(path):
                f.clock += timedelta(seconds=56)
        if self.fault == "change":
            body = json.loads(request.read_bytes())
            body["enabled"] = True
            request.write_text(json.dumps(body), encoding="utf-8")
        if self.fault == "missing":
            self.assertEqual(self.store, f.root / "access-store")
            self.store.rmdir()  # empty test fixture only, after admission
        argv = [str(runtime.__file__), "--request",str(request),"--state-root",str(self.store),
                "--output",str(output),"--require-empty-secondary"]
        with ExitStack() as stack:
            for obj, key, value in ((empty,"time",fake_clock), (empty,"os",os_stub), (empty,"sys",system),
                    (empty,"socket",sockets), (empty,"birth",lambda _: (f.birth,0)),
                    (Path,"read_text",load), (runtime.sys,"argv",argv),
                    (runtime,"node_mutation_lock",nullcontext), (runtime,"assert_no_pending_node_transaction",lambda _:[]),
                    (runtime.os,"replace",replace), (runtime.os,"chmod",chmod)):
                stack.enter_context(mock.patch.object(obj, key, value))
            restart = stack.enter_context(mock.patch.object(runtime,"quiesce_placement_panel"))
            mutate = stack.enter_context(mock.patch.object(runtime,"reconcile_entitlements"))
            result = runtime.main()
            restart.assert_not_called()
            mutate.assert_not_called()
        return SimpleNamespace(pid=4321, returncode=result, wait=lambda *,timeout: result)

    def rejected(self):
        with self.assertRaises(DeadlineStop):
            self.e.cycle(preparation_session=self.f.owner)
        self.assertTrue(self.root.unknown)
        saved = self.f.data[self.f.journal/"execution.json"]
        self.assertEqual(saved["phase"], "RUNTIME_UNKNOWN")
        self.assertNotIn("material", self.f.events)
        self.assertNotIn("result", self.f.events)
        self.assertIsNotNone(self.e._initial_owner.process)
        with self.assertRaises(DeadlineStop):
            self.e.cycle(preparation_session=self.f.owner)
        self.assertEqual(len(self.controls), 1)
        self.assertEqual(self.f.events.count("lease"), 1)
        self.assertEqual(self.f.events.count("runtime"), 1)

    def test_store_loss_does_not_create_empty_state(self):
        self.fault = "missing"
        self.rejected()
        self.assertFalse(self.writes or self.sent or self.store.exists())

    def test_prior_local_identity(self):
        prior = self.store / "access_fixture.1.json"
        prior.write_bytes(b'{"synthetic":"prior"}')
        self.rejected()
        self.assertEqual(prior.read_bytes(), b'{"synthetic":"prior"}')
        self.assertFalse(self.writes or self.sent or self.fence.exists())

    def test_target_in_panel(self):
        self.rows.append({"email":"wm_access_fixture_1"})
        self.rejected()
        self.assertEqual(self.sent, [True])
        self.assertFalse(self.writes or self.fence.exists())

    def test_different_request(self):
        self.fault = "change"
        self.rejected()
        self.assertFalse(self.writes or self.sent or self.fence.exists())

    def test_parent_closed_before_commit_keeps_incomplete_fence(self):
        self.fault = "lost_parent"
        self.rejected()
        self.assertEqual(self.sent, [True, True])
        self.assertEqual(self.writes, [self.fence.name])
        self.assertIs(json.loads(self.fence.read_bytes())["execution_complete"], False)

    def test_expiry_after_fsync_before_replace(self):
        self.fault = "deadline"
        self.rejected()
        self.assertLess(self.root._mono(), self.preclaim._end)
        self.assertGreater(self.root._mono(), json.loads(self.controls[0])["end"])
        self.assertEqual(self.sent, [True])
        self.assertFalse(self.writes or self.fence.exists())

    def test_real_runtime_retains_material_on_ack_loss(self):
        f = self.f
        f.loss = "materialize"
        with self.assertRaisesRegex(RuntimeError, "unit lost material reply"):
            self.e.cycle(preparation_session=f.owner)
        self.assertTrue(self.root.unknown)
        self.assertEqual(self.sent, [True, True])
        self.assertEqual(self.writes, [self.fence.name] * 3 + ["material.json"])
        self.assertEqual(f.events.count("material"), 1)
        self.assertNotIn("result", f.events)
        fence = json.loads(self.fence.read_bytes())
        self.assertEqual(fence["quota_material"], f.material)
        self.assertIs(f.material["client_exists"], False)
        self.assertIs(f.material["enabled"], False)
        self.assertEqual(f.material["disabled_identity_count"], 0)
        self.assertEqual(f.material["traffic_counters"], [])
        before = self.fence.read_bytes()
        proof = owners.inspect_material_unknown(f.scope, f.lease_copy, f.material_journal, fence,
                                               journal_sha256=f.held_pin["journal_sha256"])
        self.assertEqual(proof, dict(local_execution="MATCHED", material_sha256=digest(f.material),
                                    delivery="UNKNOWN", completion="UNKNOWN", replay_allowed=False))
        with self.assertRaises(DeadlineStop):
            self.e.cycle(preparation_session=f.owner)
        self.assertEqual(before, self.fence.read_bytes())
        self.assertEqual(f.events.count("material"), 1)
        self.assertEqual(len(self.controls), 1)


if __name__ == "__main__":
    unittest.main()
