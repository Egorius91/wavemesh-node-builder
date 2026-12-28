"""Observation and heartbeat in the single live owner window.

Only an existing, separately admitted sidecar state file is writable. Never
install a sender, alter the ordinary agent's queue, or replay a saved intent.
The caller owns writer exclusion; the digest is a binding, not authority.
"""
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
import math
import time

from inventory_handback import OwnerIO
from inventory_probe_owner import InventoryProbeWork, timing_pin
from node_agent import (NODE_CONFIG_PATH, assert_redacted, format_timestamp, health_observation_identity,
                        observation_digest, parse_timestamp, validate_health_observation)
from scoped_deadline import DeadlineStop, digest
from scoped_identity import current
from scoped_io import AbsoluteHttpBackend

PENDING = "scoped_probe_pending"
LAST = "scoped_probe_accepted"


def need(ok):
    if not ok:
        raise DeadlineStop("DEADLINE_PROBE_BINDING_LOST_NO_REPLAY")


class ProbeIO(OwnerIO):
    """Use the prepared reader and its original request handles, never a new worker."""
    def __init__(self, ledger, work):
        self.ledger, self.work, self.stage = ledger, work, work.pending
        super().__init__(ledger.executor, work.session, deadline=work.deadline)
        self.paths = {str(NODE_CONFIG_PATH), str(ledger.path)}
        self.roots = {str(NODE_CONFIG_PATH.parent), str(ledger.path.parent)}
        self.narrow(work.deadline)

    def narrow(self, deadline):
        # The operator's completion reserve must survive the last fsync/readback.
        op = deadline.slice(deadline._end - deadline.check())
        self.real_end = min(self.real_end, time.monotonic() + op.timeout())
        self.check()

    def guard(self):
        super().guard()
        # Called on both threads. No caller-only verifier/reader operation here.
        w = self.work
        w.check_claim_values()
        need(w.executor is self.executor and w.session is self.session and w.deadline is self.deadline
             and w.state == "RUNNING" and w.pending is self.stage
             and self.stage[0] in ("OBSERVATION", "HEARTBEAT", "READINESS")
             and self.executor._inventory_probe_work is w and self.session._inventory_active_probe is w
             and self.ledger.path == self.executor.root / "runtime.json" == self.ledger.agent.config.runtime_path)
        now = self.deadline._root._mono()
        need(math.isfinite(now) and now < self.deadline._end - self.deadline.authority.completion_reserve_seconds)
        if w._fresh_deadline is not None:
            need(timing_pin(w._fresh_deadline) == w._fresh_pin and now < w._fresh_deadline._end)

    def map_request(self, q):
        if self.stage[0] == "READINESS":
            need(q.operation in ("open", "lstat", "read", "fstat", "close") and not self.temporaries)
        if q.operation == "replace":
            need(q.args[1] == str(self.ledger.path))
        if q.operation == "open" and q.args[0] in self.temporaries:
            need(Path(q.args[0]).parent == self.ledger.path.parent)
        super().map_request(q)

    def write(self, path, value, expected):
        need(self.stage[0] in ("OBSERVATION", "HEARTBEAT") and path == self.ledger.path and expected is not None)
        return super().write(path, value, expected)


def bind(executor, panel_backend, runtime_sha256):
    root = executor.scoped_deadline
    try:
        held = current(root)
        need(held.owner.executor is executor and held.owner.claim is None
             and not hasattr(held, "probes") and not hasattr(executor, "_probe_ledger")
             and not hasattr(executor.agent, "_scoped_probe_owner")
             and executor._inventory_probe_work is None and not held.owner.session._inventory_probe_history)
        ledger = ProbeLedger(held, panel_backend, runtime_sha256)
        held.probes = executor._probe_ledger = executor.agent._scoped_probe_owner = ledger
    except BaseException:
        root.mark_unknown()
        raise DeadlineStop("DEADLINE_PROBE_ADMISSION_REQUIRED") from None


def require_ledger(agent, deadline, stage):
    try:
        held = current(deadline)
        ledger = held.probes
        need(type(ledger) is ProbeLedger and ledger.agent is agent and ledger.held is held
             and ledger.executor._probe_ledger is agent._scoped_probe_owner is ledger)
        ledger.require(stage, deadline)
        return ledger
    except BaseException:
        deadline.mark_unknown()
        raise DeadlineStop("DEADLINE_PROBE_OWNER_REQUIRED") from None


class ProbeLedger:
    def __init__(self, held, panel_backend, runtime_sha256):
        self.held, self.executor, self.agent = held, held.owner.executor, held.owner.agent
        self.path = self.executor.root / "runtime.json"
        need(self.path.is_absolute() and ".." not in self.path.parts and self.path == self.agent.config.runtime_path
             and digest(self.agent.runtime) == runtime_sha256 and type(self.agent.runtime) is dict
             and not any(k in self.agent.runtime for k in (
                 PENDING, "pending_health_observation", "pending_health_observation_scope", "pending_health_observation_key")))
        need(type(panel_backend) is AbsoluteHttpBackend and panel_backend is not held.backend)
        self.panel, self.pin = panel_backend, panel_backend.pin
        panel_backend.require_bound(self.pin.base_url, held.root, "loopback-panel")
        self.runtime_sha = runtime_sha256
        self.runtime_pin = self.config_pin = self.work = self.io = None
        self.phase = "NEW"

    def require(self, stage, deadline):
        w = self.executor._inventory_probe_work
        need(type(w) is InventoryProbeWork and w.executor is self.executor and w.session is self.held.owner.session
             and w.state == "RUNNING" and w.pending is not None and w.pending[0] == stage
             and w.deadline is deadline and self.panel.pin is self.pin
             and self.agent.config.runtime_path == self.path and self.agent.managed_observer is None
             and getattr(self.agent.config, "managed_observation_manifest", None) is None)
        w.require()
        if stage == "OBSERVATION":
            need(w.steps == ("CURRENT_BEFORE",))
        elif stage == "HEARTBEAT":
            need(w is self.work and w.steps == ("CURRENT_BEFORE", "OBSERVATION"))
        else:
            need(stage == "READINESS" and w is self.work and w.steps == w.STAGES[:3])
        if w is self.work and w._fresh_deadline is not None:
            need(timing_pin(w._fresh_deadline) == w._fresh_pin and deadline.check() < w._fresh_deadline._end)

    def read(self):
        w = self.work
        need(require_ledger(self.agent, w.deadline, w.pending[0]) is self)
        config, mark = self.io.read(NODE_CONFIG_PATH)
        need(digest(config) == self.executor.scope["config_sha256"]
             and (self.config_pin is None or self.config_pin == mark)
             and (config.get("node") or {}).get("role") == "entry"
             and "edge_v1" not in ((config.get("network") or {}).get("subscription") or {}))
        self.config_pin = mark
        runtime, mark = self.io.read(self.path)
        need(digest(runtime) == self.runtime_sha == digest(self.agent.runtime)
             and (self.runtime_pin is None or self.runtime_pin == mark))
        self.runtime_pin = mark
        need(require_ledger(self.agent, w.deadline, w.pending[0]) is self)
        return config

    def begin(self, collector):
        w = self.executor._inventory_probe_work
        need(self.phase in ("NEW", "READY") and w is not self.work and callable(collector)
             and self.executor._stock_collector is collector and self.executor._stock_collector_work is w)
        self.work, self.phase = w, "COLLECTING"
        self.io = ProbeIO(self, w)
        config = self.read()
        from one_access_probes import ScopeProbePanel
        panel = ScopeProbePanel(config, scoped_backend=self.panel)
        self.panel.require_bound(panel.base, w.deadline, "loopback-panel")
        self.executor.confirm_heartbeat_scope(self.agent, config)
        self._status(self.agent.mtls_runtime.status().capability())
        return config

    def _status(self, status):
        assert_redacted(status)
        need(status == self.agent.mtls_runtime.status().capability() and status.get("state") == "SHADOW_ACTIVE")
        self.agent.last_mtls_status = deepcopy(status)

    def _write(self, value):
        prior = (deepcopy(self.agent.runtime), self.runtime_pin)
        need(digest(prior[0]) == self.runtime_sha)
        self.intent = (prior, deepcopy(value))
        row, mark = self.io.write(self.path, value, prior)
        need(digest(row) == digest(value))
        self.runtime_sha, self.runtime_pin = digest(value), mark
        self.agent.runtime = deepcopy(value)
        self.read()

    def _post(self, kind, body, accepted, *, key=None):
        w = self.work
        is_health = kind == "OBSERVATION"
        need(w.pending[0] == kind and self.phase == ("COLLECTING" if is_health else "SENDING")
             and PENDING not in self.agent.runtime)
        deadline = w._fresh_deadline if is_health else w.deadline
        if is_health:
            w.require_current_deadline(deadline)
        self.io.narrow(deadline)
        assert_redacted(body)
        self.read()
        receipt = dict(stage=kind, scope_sha256=deadline.scope_sha256, window_sha256=deadline.window_sha256,
                       phase=w.phase, sequence=len(w.session._inventory_probe_history),
                       lease_sha256=getattr(deadline, "lease_wire_sha256", None),
                       body_sha256=digest(body), predecessor_sha256=self.runtime_sha)
        self.phase = kind + "_UNKNOWN"
        pending = dict(receipt, status="UNKNOWN", body=deepcopy(body), idempotency_key=key)
        self._write({**self.agent.runtime, PENDING: pending})
        need(digest(body) == receipt["body_sha256"])
        path = "observations" if is_health else "heartbeat"
        status = 202 if is_health else 204
        self.agent.api_json("POST", f"internal/v1/nodes/{self.agent.config.node_id}/{path}", body,
                            expected=(status,), headers={"Idempotency-Key": key} if is_health else None,
                            scoped_deadline=deadline)
        self.read()
        need(digest(body) == receipt["body_sha256"])
        self._write({**accepted, LAST: dict(receipt, status=status)})
        self.phase = "OBSERVED" if is_health else "HEARTBEAT_ACCEPTED"

    def observe(self, state):
        w, a = self.work, self.agent
        self.read()
        need(self.phase == "COLLECTING" and w._fresh_deadline is not None and not w._fresh_retired)
        w.require_current_deadline(w._fresh_deadline)
        scope = {"node_id": a.config.node_id, "tenant_id": a.config.tenant_id}
        version, h = a.config.observed_version, observation_digest(state)
        identity = health_observation_identity(scope, version, h)
        existing = a.runtime
        if (existing.get("last_observation_hash") == h and existing.get("last_observation_scope") == scope
                and existing.get("last_observation_version") == version):
            # Preserve the original timestamp. Only the two exit probes are fresh.
            need(parse_timestamp(existing["last_observation_at"]) <= datetime.now(timezone.utc))
            self.phase = "OBSERVED"
        else:
            body = dict(type="node.health." + identity[:16], schema_version=1, observed_version=version,
                        state=state, observed_at=format_timestamp(datetime.now(timezone.utc)))
            validate_health_observation(body, scope)
            accepted = dict(existing, last_observation_hash=h, last_observation_scope=scope,
                            last_observation_version=version, last_observation_at=body["observed_at"])
            self._post("OBSERVATION", body, accepted, key=f"node-health-{a.config.node_id}-{identity[:32]}")
        self.health_sha = h
        a.last_health_state = deepcopy(state)

    def status(self, value):
        need(self.phase == "OBSERVED")
        self.io = ProbeIO(self, self.work)
        self.read()
        self._status(value)
        self.phase = "STATUS"

    def heartbeat_config(self, executor):
        need(self.phase == "STATUS" and executor is self.executor
             and observation_digest(self.agent.last_health_state) == self.health_sha
             and self.agent.runtime["last_observation_hash"] == self.health_sha)
        self.phase = "BUILDING"
        return self.read()

    def remember(self, body):
        caps = body["capabilities"]
        need(self.phase == "BUILDING" and body["status"] == "active"
             and caps["access_placements_v2"] is True and caps["access_quota_v3"] is True
             and caps["command_polling"] is caps["command_execution"] is False
             and caps["mtls_shadow"] == self.agent.mtls_runtime.status().capability()
             and caps["healthy_exits"] == caps["total_exits"] == 2
             and parse_timestamp(body["sent_at"]) >= parse_timestamp(self.work.probe_receipt["sample_completed_at"]))
        self.heartbeat_sha = digest(body)
        self.phase = "BUILT"

    def heartbeat(self, body):
        need(self.phase == "BUILT" and digest(body) == self.heartbeat_sha)
        self.phase = "SENDING"
        self._post("HEARTBEAT", body, self.agent.runtime)

    def readiness(self):
        need(self.phase == "HEARTBEAT_ACCEPTED" and self.agent.runtime[LAST]["body_sha256"] == self.heartbeat_sha)
        self.io = ProbeIO(self, self.work)
        self.read()
        self.phase = "READY"
