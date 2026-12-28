"""One original local owner, one lease, one material attempt.

No clock issuer, native admission, network retry or recovery authority here.
The caller already holds a qualified inventory session and the checked SaaS
manifest. Disk evidence never constructs a new owner or resumes an attempt.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import threading

from access_runtime import parse_time, placement_binding, quota_counters, quota_epochs
from inventory_probe_owner import source_snapshot, timing_pin
from runtime_findings import digest, read_json, write_json
from scope_time_inputs import bind_temporal_inputs
from scoped_deadline import DeadlineStop, ScopedDeadline
from scoped_enable_completion import PrivateRuntimeDirectory
from stock_cold_start import StockColdSession, birth


def require(ok):
    if not ok:
        raise DeadlineStop("INITIAL_OWNER_BINDING_LOST_NO_REPLAY")


def _runtime_hash(value):
    # The runtime writer uses sorted JSON with spaces, not the journal codec.
    return hashlib.sha256(json.dumps(value, sort_keys=True, allow_nan=False).encode()).hexdigest()


def _verify_fence(payload, material, fence):
    from node_agent import validate_placement_material
    require(payload["schema_version"] == 3 and payload["enabled"] is False
            and payload["generation"] == 1 and payload["quota_bytes"] == "0"
            and payload["traffic_budget"] is None and payload["device_limit"] in (0, 1))
    validate_placement_material(material, payload)
    if payload["expected_version"] == 0:
        require(not payload["placement_id"].startswith("legacy:") and payload["desired_version"] == 1
                and material["client_exists"] is False and material["disabled_identity_count"] == 0
                and material["quota_history_complete"] is True and material["traffic_counters"] == []
                and fence["quota_epochs"] == {})
    binding = placement_binding(payload)
    canonical = {
        "operation": "access.update_entitlements", "access_id": payload["access_id"],
        "version": payload["desired_version"], "enabled": False,
        "expires_at_ms": int(parse_time(payload["expires_at"]).timestamp() * 1000),
        "device_limit": payload["device_limit"], "quota_bytes": 0, **binding,
    }
    quota_epochs(fence["quota_epochs"])
    quota_counters(fence["quota_counters"])
    expected = {
        **binding, "access_id": payload["access_id"], "version": payload["desired_version"],
        "placement_payload_hash": _runtime_hash(canonical), "execution_complete": True,
        "quota_epochs": fence["quota_epochs"], "quota_counters": material["traffic_counters"],
        "quota_history_complete": material["quota_history_complete"],
        "quota_material": material, "quota_material_hash": _runtime_hash(material),
    }
    require(digest(expected) == digest(fence))


def inspect_material_unknown(scope, command, journal, fence, *, journal_sha256):
    """Pure check of already captured facts against an independent journal pin.

    Does not open files, call the agent, advance the journal or assert delivery.
    The original pin must not be derived from the submitted records on readback.
    """
    from node_agent import validate_access_command
    try:
        require(digest(journal) == journal_sha256 and type(journal) is dict
                and set(journal) == {"schema_version", "phase", "commands", "scope_sha256", "material_binding"}
                and type(journal["schema_version"]) is int and journal["schema_version"] == 1
                and journal["phase"] == "MATERIAL_UNKNOWN" and journal["scope_sha256"] == digest(scope))
        cid, attempt, kind, payload = validate_access_command(command, scope["node_id"], scope["tenant_id"])
        require(attempt == 1 and kind == "access.update_entitlements"
                and payload["access_id"] == scope["access_id"]
                and digest(journal["commands"]) == digest([{"command_id": cid, "attempt": 1,
                                                            "payload_sha256": digest(payload)}]))
        material = fence["quota_material"]
        _verify_fence(payload, material, fence)
        proof = journal["material_binding"]
        require(set(proof) == {"owner_sha256", "lease_sha256", "material_sha256", "fence_sha256"}
                and proof["lease_sha256"] == digest(command)
                and proof["material_sha256"] == digest(material) and proof["fence_sha256"] == digest(fence)
                and re.fullmatch(r"[a-f0-9]{64}", proof["owner_sha256"]))
        return {"local_execution": "MATCHED", "material_sha256": proof["material_sha256"],
                "delivery": "UNKNOWN", "completion": "UNKNOWN", "replay_allowed": False}
    except Exception:
        raise DeadlineStop("INITIAL_MATERIAL_UNKNOWN_UNVERIFIED_NO_REPLAY") from None


class InitialOwner:
    """Live parent, followed by its one exact command child. Never transferable."""
    def __init__(self, executor, session, saas_scope, retain_pin):
        self.executor, self.session, self.saas_scope = executor, session, saas_scope
        self.agent, self.root = executor.agent, executor.scoped_deadline
        self.transport, self.config = self.agent.mtls_runtime, self.agent.config
        self.retain_pin = retain_pin
        require(callable(retain_pin) and type(session) is StockColdSession and type(self.root) is ScopedDeadline
                and self.root._root is self.root and self.root.command_id is None and not self.root._used
                and getattr(executor, "_initial_owner", None) is None)
        self.root.assert_scope(executor.scope)
        self.root_pin = timing_pin(self.root)
        self.reader = session._inventory_reader
        self.held = getattr(session, "_held_inventory", None)
        self.thread = threading.current_thread()
        self.owner_birth = birth(os.getpid())[0]
        self.source = source_snapshot(session)
        self.temporal = bind_temporal_inputs(executor.scope, session.window, saas_scope)
        authority = self.root.authority
        # Matching the five public window fields alone would let a different
        # paid period or primary-return trust file inherit this clock.
        require(authority.temporal_inputs_sha256 == digest(vars(self.temporal)))
        require(session.phase == "HELD_VERIFIED" and self.owner_birth == session.window["owner_birth"]
                and self.root.window_sha256 == self.temporal.native_window_sha256
                and all(getattr(authority, key) == getattr(self.temporal, key)
                        for key in ("scope_sha256", "scope_id", "tenant_id", "access_id", "node_id",
                                    "not_before", "not_after")))
        self.stage = "A_DENY" if saas_scope["primary"]["nodeId"] == executor.scope["node_id"] else "B_PREPARATION"
        # Match the already parsed operator scope. The server checks these
        # independently in OneAccessInitial.verify. No dates from the lease
        # may supply missing paid-period facts.
        limit, legacy = saas_scope.get("deviceLimit"), saas_scope.get("legacyRevision")
        require(type(limit) is int and limit in (0, 1)
                and type(legacy) is int and 1 <= legacy <= 2147483645)
        if self.stage == "B_PREPARATION":
            from initial_empty import storage_pin
            self.storage = storage_pin(self.config.access_state_root)
        self.locations = (executor.root, self.config.access_state_root, self.config.access_runtime_path,
                          self.config.env_path)
        self.runtime_hash = hashlib.sha256(self.config.access_runtime_path.read_bytes()).hexdigest()
        self.claim = self.child_pin = self.process = self.directory = self.journal_sha256 = None
        self.state = "PREPARING"

    def check(self, deadline):
        e, s = self.executor, self.session
        try:
            require(e._initial_owner is self and e.agent is self.agent and e.scoped_deadline is self.root
                    and threading.current_thread() is self.thread and self.owner_birth["pid"] == os.getpid()
                    and self.owner_birth == s.window["owner_birth"] and self.reader is s._inventory_reader
                    and self.transport is e.agent.mtls_runtime and self.config is self.agent.config
                    and self.config.command_mode == "disabled" and self.config.auth_mode == "mtls"
                    and (self.config.node_id, self.config.tenant_id, self.config.observed_version)
                    == (e.scope["node_id"], e.scope["tenant_id"], e.scope["node_version"])
                    and self.locations == (e.root, self.config.access_state_root, self.config.access_runtime_path,
                                           self.config.env_path)
                    and self.root_pin == timing_pin(self.root) and deadline._root is self.root)
            # The first cold_held() requires and binds the live holder before
            # any journal write. Keep that exact link through LEASE and RESULT.
            require(self.held is getattr(s, "_held_inventory", None))
            if self.held is not None:
                from held_inventory import HeldInventory
                h = self.held
                require(type(h) is HeldInventory and h.session is s and h.parent is self.root
                        and h.pin == self.root_pin and h.source == self.source and h.thread is self.thread)
                if e._inventory_prepared_owner is None:
                    require(h.state == "HELD" and h.prepared is None)
                else:
                    require(h.state == "BOUND" and h.owner is self and h.reader is self.reader
                            and h.prepared is s._inventory_initial_claim is e._inventory_prepared_owner
                            and h.held_sha == digest(h.prepared.held[2][0]))
            if self.stage == "B_PREPARATION":
                from initial_empty import storage_pin
                require(self.storage == storage_pin(self.config.access_state_root))
            self.reader.owner()
            require(self.reader.state == "READY" and self.reader.thread.is_alive()
                    and self.reader._active is None and self.reader._pending is None
                    and self.reader.suspended_request is None)
            self.temporal.assert_unchanged(e.scope, s.window, self.saas_scope)
            require(digest(s.scope) == self.temporal.scope_sha256)
            if self.claim is None:
                require(deadline is self.root and not self.root._used and not e._command_active and e._command_lease is None
                        and self.source == source_snapshot(s))
            elif deadline is self.root:
                # Only the existing single post-RESULT inventory can outlive
                # the child. Never extend or re-authorize the command.
                from inventory_probe_owner import InventoryProbeCompletion, InventoryProbeWork
                completion, work = e._inventory_result_completion, e._inventory_probe_work
                require(self.stage == "B_PREPARATION" and self.state == "MATERIAL_ACKNOWLEDGED"
                        and type(completion) is InventoryProbeCompletion and completion.issued and completion.consumed
                        and type(work) is InventoryProbeWork and work is completion.post_work
                        and work.predecessor is completion and work.phase == "post-result"
                        and work.session is s and work.executor is e and work.state == "RUNNING"
                        and work.pending is not None and work.pending[0] in ("OBSERVATION", "HEARTBEAT", "READINESS")
                        and completion.work.executor_claim[2] is self.claim
                        and timing_pin(self.claim[0]) == self.child_pin
                        and self.root._used == {self.claim[0].command_id} and self.source == source_snapshot(s))
                completion.history(e)
                work.require()
            else:
                require(e._command_active and self.claim is e._command_lease and deadline is self.claim[0]
                        and self.child_pin == timing_pin(deadline)
                        and self.root._used == {deadline.command_id})
                if getattr(s, "_retired_for_runtime", False):
                    require(self.stage == "A_DENY" and any(session is s and lease is self.claim
                            for session, lease in e._retained_stock_probe_sessions))
                else:
                    require(self.source == source_snapshot(s))
            deadline.assert_scope(e.scope)
            if hasattr(self, "_initial_identity") or hasattr(self.root, "_initial_identity"):
                identity = self._initial_identity
                require(identity is not None and identity is self.root._initial_identity and identity.owner is self)
                identity.assert_stable(deadline)
            # Never initiate a new effect against the completion reserve.
            deadline.slice(90).timeout()
        except BaseException:
            self.root.mark_unknown()
            raise

    def bind(self, deadline, payload):
        e = self.executor
        require(self.claim is None and self.state == "PREPARING" and e._command_lease[0] is deadline
                and deadline is not self.root and e._inventory_prepared_owner.session is self.session
                and type(payload["device_limit"]) is int and type(payload["expected_version"]) is int
                and payload["expires_at"] == self.saas_scope["periodExpiresAt"]
                and payload["device_limit"] == self.saas_scope["deviceLimit"]
                and payload["expected_version"] == (self.saas_scope["legacyRevision"] if self.stage == "A_DENY" else 0))
        self.claim = e._command_lease
        self.child_pin = timing_pin(deadline)
        self.check(deadline)
        deadline.assert_runtime_payload(payload)
        self.state = "LEASED"

    def _launch(self, request, output):
        # A denial can require a real service restart. It cannot inherit B's
        # empty-inventory admission or fall through to an unbounded launch.
        require(os.name == "posix" and self.stage == "B_PREPARATION")
        from initial_empty import child_limit
        raw = child_limit(self, self._runtime_operation, request, output)
        reader, self._runtime_link = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            require(os.write(self._runtime_link, raw) == len(raw))
            self._runtime_operation.timeout()
            self.process = subprocess.Popen([
                "/usr/bin/python3", str(self.config.access_runtime_path), "--request", str(request),
                "--state-root", str(self.config.access_state_root), "--output", str(output),
                "--require-empty-secondary"], stdin=reader, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True, close_fds=True, env={**os.environ, "LC_ALL": "C.UTF-8"})
            return self.process
        finally:
            os.close(reader)

    def run(self, agent, kind, payload, deadline):
        """Keep the original process and private channel on every uncertain exit."""
        try:
            self.check(deadline)
            deadline.assert_runtime_payload(payload)
            require(self.state == "LEASED" and self.agent is agent and self.process is None
                    and self.executor._execution_predecessor[0]["phase"] == "RUNTIME_UNKNOWN"
                    and kind == "access.update_entitlements" and payload["schema_version"] == 3
                    and payload["enabled"] is False and self.claim is not None
                    and self.runtime_hash == hashlib.sha256(self.config.access_runtime_path.read_bytes()).hexdigest())
            self.state = "RUNTIME_UNKNOWN"
            operation = deadline.slice(90)
            self.directory = PrivateRuntimeDirectory(self.config.env_path.parent)
            request, output = (Path(self.directory.name) / n for n in ("request.json", "material.json"))
            write_json(request, {**payload, "operation": kind})
            self.check(deadline)
            operation.timeout()
            self._runtime_operation = operation
            self._runtime_link = None
            try:
                self.process = self._launch(request, output)
                process = self.process
                code = process.wait(timeout=operation.timeout())
            finally:
                # Withdraw only the private liveness signal. Keep the handle,
                # directory and UNKNOWN journal even on an uncertain wait.
                if self._runtime_link is not None:
                    link, self._runtime_link = self._runtime_link, None
                    os.close(link)
            self.check(deadline)
            require(self.process is process and code == 0 and process.returncode == 0)
            material = read_json(output)
            require(self.runtime_hash == hashlib.sha256(self.config.access_runtime_path.read_bytes()).hexdigest())
            self.fence_path = self.config.access_state_root / (payload["access_id"] + ".fence")
            fence = read_json(self.fence_path)
            _verify_fence(payload, material, fence)
            deadline.assert_runtime_payload(payload)
            self.proof = {
                "owner_sha256": digest([self.owner_birth, process.pid, self.runtime_hash,
                                        self.temporal.full_window_sha256, self.temporal.saas_scope_sha256,
                                        digest(vars(self.root.authority)), deadline._end]),
                "lease_sha256": deadline.lease_wire_sha256, "fence_sha256": digest(fence),
                "material_sha256": digest(material),
            }
            self.process_pin = (process, process.pid)
            self.check(deadline)
            operation.confirm()
            self.directory.cleanup()
            operation.confirm()
            self.state = "LOCAL_COMPLETE"
            return material
        except BaseException:
            self.root.mark_unknown()
            raise

    def preserve(self, deadline, tracked):
        # A separate, pre-admitted local holder must already have the exact
        # original wire. No command, receipt token or customer data crosses here.
        # Loss of the holder's ACK is terminal for this attempt, before POST.
        self.check(deadline)
        require(self.state == "LOCAL_COMPLETE" and self.journal_sha256 is None)
        self.journal_sha256 = digest(tracked[0])
        pin = {"journal_sha256": self.journal_sha256, "lease_sha256": deadline.lease_wire_sha256}
        expected = digest(pin)
        self.state = "WITNESS_UNKNOWN"
        ack = self.retain_pin(pin, scoped_deadline=deadline)
        self.check(deadline)
        require(type(ack) is str and ack == expected)
        self.state = "WITNESSED"

    def verify_material(self, deadline, material, tracked):
        self.check(deadline)
        journal, identity = tracked
        require(self.state == "WITNESSED" and self.process is self.process_pin[0]
                and self.process.pid == self.process_pin[1] and self.process.returncode == 0
                and journal["phase"] == "MATERIAL_UNKNOWN" and journal["material_binding"] == self.proof
                and digest(journal) == self.journal_sha256
                and digest(material) == self.proof["material_sha256"]
                and digest(read_json(self.fence_path)) == self.proof["fence_sha256"])
        # Verify the durable predecessor, not just the in-process copy. A
        # retired cold observer must not be re-used for a fresh native read.
        e = self.executor
        path = e.root / "execution.json"
        if self.stage == "A_DENY":
            require(e._inventory_journal_identity(path.lstat()) == identity)
            actual = read_json(path)
            current = e._inventory_journal_identity(path.lstat())
        else:
            from inventory_handback import OwnerIO
            actual, current = OwnerIO(e, self.session, deadline=deadline).read(path)
        require(current == identity and digest(actual) == self.journal_sha256)
        self.check(deadline)
