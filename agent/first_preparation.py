"""Single-use B_PREPARATION for an already admitted private operator.

No CLI, RPC, clock creation, ADD, A mutation or external window release.
A and API custody readers are the independently pinned live readers of the
clock admission. No packet, credentials or command come from these readers.
"""
from __future__ import annotations

import math
import re
import secrets
import threading

from held_inventory import HeldInventory
from inventory_probe_owner import InventoryProbeWork, timing_pin
from one_access_owner import InitialOwner
from primary_return_owner import read_trust
from runtime_findings import digest
from scope_clock_owner import ClockOwner
from scoped_deadline import DeadlineStop
from scoped_identity import current
from scoped_observation import ProbeLedger


def require(ok):
    if not ok:
        raise DeadlineStop("FIRST_PREPARATION_UNVERIFIED_NO_REPLAY")


class FirstPreparation:
    """Keep this instance, owner and mTLS context alive across assignment."""

    def __init__(self, executor, *, clock, trust):
        self.executor = e = executor
        self.root = root = e.scoped_deadline
        self.owner = o = e._initial_owner
        require(type(clock) is ClockOwner and clock.deadline is root
                and type(o) is InitialOwner and o.root is root and o.executor is e
                and o.stage == "B_PREPARATION" and e._first_preparation is None
                and type(o.held) is HeldInventory and o.held.state == "HELD"
                and e._inventory_prepared_owner is None and not o.session._inventory_probe_history)
        self.clock, self.holder = clock, o.held
        self.identity = current(root, runtime=o.transport)
        e._check_secondary_sources()
        self.ledger = e._probe_ledger
        self.begin_probe = o.session.begin_inventory_probe
        self.readers = clock._readers["A"], clock._readers["API"]
        require(self.readers[0] is not self.readers[1]
                and all(callable(getattr(r, "primary_receipt", None)) for r in self.readers))
        t, sha = read_trust(trust)
        s = o.saas_scope
        primary = s["primary"]
        projection = dict(e.scope, node_id=primary["nodeId"], route_id=primary["routeId"],
                          exit_ids=primary["exitIds"], config_sha256=primary["configSha256"],
                          node_version=primary["nodeVersion"], public_name=primary["publicName"])
        require(s["primaryReturnTrustSha256"] == sha and s["scopeId"] == t["scope_id"]
                and digest(projection) == t["scope_sha256"] != root.scope_sha256
                and t["window_sha256"] == digest(dict(scope_id=s["scopeId"], node_id=primary["nodeId"],
                    access_id=s["accessId"], not_before=s["notBefore"], not_after=s["notAfter"]))
                and t["window_sha256"] != root.window_sha256)
        self.error_ms = t["clock_error_ms"]
        self.child = self.receipt = self.channel = None
        self.phase = "NEW"
        e._first_preparation = self
        try:
            self._bound(root)
        except BaseException:
            self._unknown()
            raise

    def _unknown(self):
        self.phase = "UNKNOWN"
        self.root.mark_unknown()

    def _bound(self, deadline):
        e, o, clock = self.executor, self.owner, self.clock
        require(threading.current_thread() is o.thread and e._first_preparation is self
                and e._initial_owner is o and o.executor is e and o.stage == "B_PREPARATION"
                and o.held is self.holder is o.session._held_inventory
                and o.reader is o.session._inventory_reader and o.reader.parent is self.root
                and o.root is e.scoped_deadline is clock.deadline is self.root is deadline._root
                and timing_pin(self.root) == o.root_pin and clock._issued is self.root.authority
                and self.root._verify == clock._verify and clock._facts == o.temporal
                and clock._readers["A"] is self.readers[0] and clock._readers["API"] is self.readers[1]
                and o.agent is e.agent and e.agent.mtls_runtime is o.transport
                and self.identity is o._initial_identity is self.root._initial_identity
                and self.identity.owner is o and type(self.ledger) is ProbeLedger
                and self.ledger is self.identity.probes is e._probe_ledger is e.agent._scoped_probe_owner
                and self.ledger.held is self.identity and self.ledger.panel.pin is self.ledger.pin)
        o.temporal.assert_unchanged(e.scope, o.session.window, o.saas_scope)
        self.identity.assert_stable(deadline)

    def enter(self, step, deadline):
        # Only the regular inventory calls inside this run. Observe/profile,
        # ordinary commands and a second invocation have no admissible phase.
        try:
            self._bound(deadline)
            if step in ("OBSERVATION", "HEARTBEAT", "READINESS"):
                w = self.executor._inventory_probe_work
                require(type(w) is InventoryProbeWork and w.executor is self.executor
                        and w.session is self.owner.session and w.deadline is deadline
                        and w.phase == self.phase and w.state == "RUNNING"
                        and w.pending is not None and w.pending[0] == step)
                w.require()
            else:
                require(step == self.phase and step in ("prepare", "prelease", "cycle", "material", "post-result"))
                if step == "material":
                    self.phase = "preparation"
                elif step == "cycle":
                    self.phase = "checking"
            require(deadline is (self.child if self.phase == "preparation" else self.root))
        except BaseException:
            self._unknown()
            raise

    def prepare(self):
        """One original inventory before assignment, without taking a lease."""
        require(self.phase == "NEW")
        try:
            self.phase = "prepare"
            require(self.executor._prepare_inventory_owner(self.owner.session) ==
                    {"state": "INVENTORY_OWNER_PREPARED"})
            self.phase = "prelease"
            require(self.executor.refresh_initial_inventory() == {"state": "INITIAL_READINESS_ACCEPTED"})
            self.phase = "READY"
        except BaseException:
            self._unknown()
            raise

    def _read(self, reader, after_ms):
        self._bound(self.root)
        ticket = secrets.token_hex(24)
        limit = self.root.slice(30)
        echo, receipt = reader.primary_receipt(ticket, after_ms=after_ms, limit=limit)
        limit.confirm()
        self._bound(self.root)
        require(echo == ticket and type(receipt) is tuple and len(receipt) == 3
                and receipt[0] == self.owner.temporal.saas_scope_sha256
                and type(receipt[1]) is str and re.fullmatch("[a-f0-9]{64}", receipt[1])
                and type(receipt[2]) is int)
        return receipt

    def before_lease(self, channel, producer):
        require(self.phase == "checking" and producer is self.begin_probe
                and self.owner.stage == "B_PREPARATION" and channel._stage == self.owner.stage
                and channel._phase == "CHECKED" and channel is self.holder.prepared.initial_dispatch)
        self.phase = "A_READBACK"
        self.channel, self.check_pin = channel, channel._checked
        self.owner.check(self.root)
        self.executor._check_secondary_sources()
        # SaaS issues CHECK only after committed ADD + readback + journal.
        # Its private confirmedAt cannot be supplied by a caller. Bound it
        # above by the local receipt plus the already admitted pair margin.
        self.margin_ms = math.ceil(self.root._clock_margin * 1000)
        after = math.ceil(self.root._wall() * 1000) + self.margin_ms + 2 * self.error_ms
        self.receipt = self._read(self.readers[0], after)
        require(self.receipt[2] > after)
        require(self._read(self.readers[1], after) == self.receipt)
        self.phase = "CONFIRMED"
        self._fresh(channel)

    def _fresh(self, channel):
        self._bound(self.root)
        require(channel is self.channel is self.holder.prepared.initial_dispatch
                and channel._checked is self.check_pin and self.phase == "CONFIRMED")
        now = self.root._wall() * 1000
        observed = self.receipt[2]
        require(math.ceil(now) + self.margin_ms - 30000 <= observed <= math.floor(now) - self.margin_ms + 1000)

    def confirm(self, channel):
        self._fresh(channel)
        self.phase = "LEASING"

    def leased(self, channel, child):
        self._bound(child)
        require(self.phase == "LEASING" and channel is self.channel and channel._checked is self.check_pin
                and self.owner.claim is self.executor._command_lease and self.owner.claim[0] is child
                and child is not self.root and child._end <= self.root._end)
        self.child = child
        self.phase = "material"

    def complete(self):
        """Call once after ADD. No new observation of traffic, lease retry or B_ENABLE."""
        require(self.phase == "READY")
        try:
            e = self.executor
            self.phase = "cycle"
            require(e.cycle(preparation_session=self.begin_probe) == {"state": "COMMAND_ACCEPTED"})
            require(self.phase == "preparation" and self.child is self.owner.claim[0])
            self.phase = "post-result"
            completion = e.pending_inventory_completion()
            require(e.refresh_post_result_inventory(completion) == {"state": "POST_RESULT_READINESS_ACCEPTED"})
            self.phase = "HAND_BACK"
            require(self._read(self.readers[0], None) == self.receipt)
            result = self.holder.take_local_return()
            self.root.check()
            self.phase = "CLOSED"
            self.clock.close()
            return result
        except BaseException:
            self._unknown()
            raise
