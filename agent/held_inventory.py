"""Passive local custody of a separately admitted stock window.

This witness neither starts a cold operation nor grants time or writer rights.
There is no disk constructor, recovery by reattachment, or release operation.
"""
import os
import threading

from inventory_probe_owner import source_snapshot, timing_pin
from scoped_deadline import DeadlineStop, ScopedDeadline, digest


def require(ok):
    if not ok:
        raise DeadlineStop("INVENTORY_ORIGINAL_HOLDER_REQUIRED")


class HeldInventory:
    def __init__(self, session, parent):
        from stock_cold_start import StockColdSession, window_pin
        require(type(session) is StockColdSession and type(parent) is ScopedDeadline
                and parent._root is parent and parent.command_id is None and not parent._used
                and session.phase == "NEW" and not session.closed
                and session.window["purpose"] == "inventory"
                and parent.window_sha256 == window_pin(session.window)
                and getattr(session, "_held_inventory", None) is None
                and getattr(session, "_inventory_reader", None) is None
                and getattr(session, "_inventory_parent_budget", None) is None)
        parent.assert_scope(session.scope)
        parent.check()
        self.session, self.parent = session, parent
        self.thread = threading.current_thread()
        self.pid = os.getpid()
        require(self.pid == session.window["owner_birth"]["pid"])
        self.pin = timing_pin(parent)
        self.window = digest(session.window)
        self.locations = (session.root, session.journal)
        self.prepared = self.source = self.held_sha = None
        self.state = "TRACKING"
        session._held_inventory = self

    def _check(self, s):
        require(s is self.session and s._held_inventory is self
                and self.thread is threading.current_thread() and self.pid == os.getpid()
                and self.window == digest(s.window) and (s.root, s.journal) == self.locations
                and timing_pin(self.parent) == self.pin)
        self.parent.assert_scope(s.scope)
        self.parent.check()

    def before_checkpoint(self, s):
        self._check(s)
        require(self.state == "TRACKING" and s.phase == "NATIVE_VERIFIED"
                and not self.parent._used and getattr(s, "_inventory_reader", None) is None)
        self.source = source_snapshot(s)
        self.state = "CHECKPOINT_PENDING"

    def after_checkpoint(self, s, receipt):
        self._check(s)
        require(self.state == "CHECKPOINT_PENDING" and s.phase == "HELD_VERIFIED"
                and self.source == source_snapshot(s) and not self.parent._used
                and receipt["effective_sha256"] == s.window["expected_effective_sha256"]
                and receipt["observation_sha256"] == digest(s.ledger.events)
                and receipt["external_window_released"] is False
                and receipt["allow_add_b"] is False and receipt["physical_access_verified"] is False)
        self.held_sha = digest(receipt)
        self.state = "HELD"

    def match(self, io, receipt):
        s, e = io.session, io.executor
        self._check(s)
        require(self.source == source_snapshot(s) == io.source and self.held_sha == digest(receipt)
                and receipt["observation_sha256"] == digest(s.ledger.events)
                and receipt["native_route_verified"] is s.native_route_verified
                and receipt["native_balancer_verified"] is s.native_balancer_verified
                and io.reader is s._inventory_reader and io.reader.parent is io.parent is self.parent
                and io.parent is e.scoped_deadline and s._inventory_initial_claim is e._inventory_prepared_owner)
        if self.state == "HELD":
            require(io is s._inventory_initial_claim and not self.parent._used
                    and e._initial_owner.session is s and e._initial_owner.reader is io.reader)
            self.prepared, self.owner, self.reader = io, e._initial_owner, io.reader
            self.state = "BOUND"
        else:
            require(self.state == "BOUND" and self.prepared is s._inventory_initial_claim
                    and self.owner is e._initial_owner and self.reader is io.reader
                    and io is e._inventory_local_handback and io.claim is not None)

    def take_local_return(self):
        """One local read by the original holder. Lost delivery cannot be reissued."""
        if self.state != "BOUND":
            raise DeadlineStop("INVENTORY_LOCAL_RETURN_UNAVAILABLE")
        self.state = "RETURN_UNKNOWN"
        try:
            s, r, owner = self.session, self.reader, self.owner
            self._check(s)
            e = self.prepared.executor
            from inventory_handback import LocalInventoryTerminal
            token = e._inventory_terminal
            require(type(token) is LocalInventoryTerminal and token.consumed
                    and token.io is e._inventory_local_handback and token is token.io.terminal
                    and token.io.executor is e and token.io.session is s and token.io.reader is r
                    and e._inventory_prepared_owner is s._inventory_initial_claim is self.prepared
                    and e._initial_owner is owner and owner.executor is e and owner.session is s
                    and owner.reader is s._inventory_reader is r and r.parent is e.scoped_deadline is self.parent
                    and owner.stage == "B_PREPARATION" and owner.state == "MATERIAL_ACKNOWLEDGED"
                    and owner.root is self.parent and owner.child_pin == timing_pin(owner.claim[0])
                    and s.closed and s.phase == "CLOSED_VERIFIED" and not self.parent.unknown
                    and e._inventory_probe_work is None and e._inventory_work_claim is None
                    and all(getattr(s, name) is None for name in ("fd", "core_fd", "old_core_fd", "panel_fd")))
            claim = e._inventory_post_journal_claim
            require(type(claim) is tuple and len(claim) == 5 and claim[-1] is token
                    and claim[0] is e._inventory_result_completion and claim[0].consumed
                    and claim[0].work.executor_claim[2] is owner.claim)
            token.verify_closed()
            record = token.receipt
            require(record["held_receipt_sha256"] == self.held_sha
                    and record["binding"]["command_id"] == owner.claim[0].command_id
                    and record["binding"]["lease_wire_sha256"] == owner.claim[0].lease_wire_sha256
                    and record["external_window_released"] is False
                    and record["phase"] == "LOCAL_RESOURCES_CLOSED"
                    and record["cold_receipt_sha256"] == digest(token.pair[1][0]))
            proof = record["resource_proof"]
            require(len(proof) == len({p["fd"] for p in proof}) == len({p["close_request"] for p in proof}) == 7
                    and sum(p["kind"] == "observer-original" for p in proof) == 4
                    and sum(p["kind"] == "observer-dup" for p in proof) == 3
                    and all(p["state"] == "CLOSED" and type(p["close_request"]) is int for p in proof))
            requests = {q.number: q for q in r.requests}
            require(len(requests) == len(r.requests) and not r._open and r.suspended_request is None)
            for entry in proof:
                q = requests.get(entry["close_request"])
                require(q is not None and q.reader is r and q.context is token.io and q.operation == "close"
                        and q.args == (entry["fd"],) and q.dispatched and not q.abandoned
                        and q.resource is not None and q.resource["closing"] is q
                        and q.resource["kind"] == entry["kind"] and q.resource["fd"] == entry["fd"]
                        and any(item is q.resource for item in r.resources))
            result = {"state": "LOCAL_INVENTORY_CLOSED", "external_window_released": False,
                      "held_receipt_sha256": self.held_sha, "local_record_sha256": digest(record)}
            self.parent.check()
            self.state = "TAKEN"
            return result
        except BaseException:
            self.parent.mark_unknown()
            raise
