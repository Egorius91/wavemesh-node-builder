"""First scoped command. No queue poll, reconstruction from disk or automatic retry."""
from __future__ import annotations

import os
import re
from runtime_findings import digest
from scoped_deadline import DeadlineStop

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_SHA = re.compile(r"[0-9a-f]{64}")


def _require(ok):
    if not ok:
        raise DeadlineStop("INITIAL_DISPATCH_UNVERIFIED_NO_REPLAY")


class InitialDispatch:
    """Held only by the live, original inventory owner under the execution lock."""
    def __init__(self, executor, prepared):
        self._executor = executor
        self._owner = prepared
        self._parent = executor.scoped_deadline
        self._session = prepared.session
        self._transport = executor.agent.mtls_runtime
        self._source = prepared.source
        self._scope = digest(executor.scope)
        self._window = digest(self._session.window)
        self._pid = os.getpid()
        self._samples = ()
        self._stage = None
        self._checked = None
        self._phase = "OBSERVING"

    def _live(self, executor):
        owner = self._owner
        _require(executor is self._executor and executor._inventory_prepared_owner is owner
                 and owner.initial_dispatch is self and owner.executor is executor
                 and self._transport is executor.agent.mtls_runtime
                 and executor.prefix == f"internal/v1/nodes/{executor.scope['node_id']}/one-access/commands"
                 and owner.session is self._session and self._session._inventory_initial_claim is owner
                 and self._session.window["owner_birth"]["pid"] == self._pid == os.getpid()
                 and digest(self._session.window) == self._window and digest(executor.scope) == self._scope
                 and owner.source == self._source and self._parent is executor.scoped_deadline
                 and owner.parent is self._parent and not self._parent._used and not executor._command_active
                 and executor._command_lease is None and not getattr(self._session, "_retired_for_runtime", False))
        owner.check()

    def acknowledge(self, executor, work, claim, acknowledgement):
        self._live(executor)
        receipt, stage = acknowledgement.get("owner_receipt"), acknowledgement.get("initial_stage")
        _require(self._phase == "OBSERVING" and work.phase == "prelease"
                 and stage in ("A_DENY", "B_PREPARATION") and (self._stage is None or self._stage == stage)
                 and acknowledgement.get("accepted") is True
                 and acknowledgement.get("observation_nonce") == claim[3]["nonces"][-1]
                 and acknowledgement.get("readiness_sha256") == claim[3]["body_sha256"]
                 and work is executor._inventory_probe_work and work.session is self._session
                 and work.deadline is self._parent and work.executor is executor
                 and type(receipt) is str and _UUID.fullmatch(receipt)
                 and len(self._samples) < 14 and all(w is not work and r != receipt for w, _, r in self._samples))
        # Never put this value in execution.json or readiness.json.
        self._stage = stage
        self._samples += ((work, claim, receipt),)

    def _proof(self, executor):
        from inventory_handback import preready_history
        from stock_cold_start import window_pin
        self._live(executor)
        works = preready_history(self._owner, executor, freshness=True)
        _require(works and len(works) == len(self._samples)
                 and all(w is work and claim is work.readiness_claim
                         for work, (w, claim, _) in zip(works, self._samples)))
        record = works[-1].readiness_claim[3]
        window = window_pin(self._session.window)
        _require(works[-1].probe_receipt["window_sha256"] == window and record["scope_sha256"] == self._scope)
        return {"observation_nonce": record["nonces"][-1], "readiness_sha256": record["body_sha256"],
                "window_sha256": window, "scope_sha256": self._scope,
                "owner_sha256": digest([receipt for _, _, receipt in self._samples])}

    def check(self, executor):
        _require(self._phase == "OBSERVING")
        proof = self._proof(executor)
        self._phase = "CHECK_SENT"
        verdict = self._transport.api_json("POST", executor.prefix + "/initial-check", proof,
                                           expected=(200,), scoped_deadline=self._parent)
        _require(proof == self._proof(executor) and type(verdict) is dict
                 and set(verdict) == {"stage", "request_sha256", "command_sha256", "check_id"}
                 and verdict["stage"] == self._stage and verdict["stage"] in ("A_DENY", "B_PREPARATION")
                 and verdict["request_sha256"] == digest(proof)
                 and type(verdict["command_sha256"]) is str and _SHA.fullmatch(verdict["command_sha256"])
                 and type(verdict["check_id"]) is str and _UUID.fullmatch(verdict["check_id"]))
        self._checked = (verdict["stage"], verdict["request_sha256"], verdict["command_sha256"], digest(verdict))
        self._phase = "CHECKED"
        return verdict["stage"]

    def lease(self, executor, stage):
        _require(self._phase == "CHECKED" and self._checked and self._checked[0] == stage)
        proof = self._proof(executor)
        _require(digest(proof) == self._checked[1])
        self._phase = "LEASE_UNKNOWN"
        command = self._transport.api_json("POST", executor.prefix + "/initial-lease",
                                          {**proof, "check_sha256": self._checked[3]},
                                          expected=(200,), scoped_deadline=self._parent)
        _require(proof == self._proof(executor) and type(command) is dict
                 and type(command.get("attempt")) is int and command["attempt"] == 1
                 and type(command.get("lease_expires_at")) is str
                 and digest({k: v for k, v in command.items() if k not in ("attempt", "lease_expires_at")})
                 == self._checked[2])
        self._phase = "LEASE_MATCHED"
        return command

    def verify_before_start(self, executor, stage, kind, payload):
        _require(self._phase == "LEASE_MATCHED" and self._checked[0] == stage and executor is self._executor
                 and executor._inventory_prepared_owner is self._owner and self._owner.initial_dispatch is self
                 and os.getpid() == self._pid and self._transport is executor.agent.mtls_runtime
                 and self._scope == digest(executor.scope) and kind == "access.update_entitlements"
                 and payload["access_id"] == executor.scope["access_id"] and payload["enabled"] is False
                 and payload["schema_version"] == 3 and payload["generation"] == 1
                 and payload["quota_bytes"] == "0" and payload["traffic_budget"] is None)
        expected = payload["expected_version"]
        if stage == "A_DENY":
            _require(payload["placement_id"] == "legacy:" + executor.scope["access_id"]
                     and expected >= 1 and payload["desired_version"] == expected + 1)
        elif stage == "B_PREPARATION":
            _require(not payload["placement_id"].startswith("legacy:") and expected == 0
                     and payload["desired_version"] == 1)
        else:
            _require(False)
        self._phase = "VALIDATED"

    def confirm_start(self, executor, command_deadline, wire):
        _require(self._phase == "VALIDATED" and self._executor is executor
                 and executor._inventory_prepared_owner is self._owner and self._owner.initial_dispatch is self
                 and self._owner.session is self._session and self._transport is executor.agent.mtls_runtime
                 and self._pid == os.getpid() and digest(self._session.window) == self._window
                 and executor.scoped_deadline is self._parent and command_deadline._root is self._parent
                 and command_deadline.lease_wire_sha256 == digest(wire)
                 and self._scope == digest(executor.scope))
        command_deadline.check()
        self._phase = "START_UNKNOWN"
