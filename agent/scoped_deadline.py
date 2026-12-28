"""Scoped-only timing primitive; NOT an authority/clock-evidence producer.

A trusted local owner must supply verify_authority; a hash/flag from a request
is insufficient. No default issuer or launch mode exists. Real urllib HTTP is
explicitly unsupported for absolute deadlines until an audited backend exists.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import json
import math
import re
import time


class DeadlineStop(RuntimeError):
    pass


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()).hexdigest()


def stamp(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z",value):
        raise DeadlineStop("DEADLINE_TIME_INVALID")
    try:
        result = datetime.fromisoformat(value[:-1] + "+00:00").timestamp()
    except (ValueError, OverflowError):
        raise DeadlineStop("DEADLINE_TIME_INVALID") from None
    if not math.isfinite(result):
        raise DeadlineStop("DEADLINE_TIME_INVALID")
    return result


def positive(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


@dataclass(frozen=True)
class ScopeTimeAuthority:
    scope_sha256: str
    scope_id: str
    node_id: str
    tenant_id: str
    access_id: str
    not_before: str
    not_after: str
    grant_expires_at: str
    credential_expires_at: str
    clock_error_seconds: float
    drift_limit_seconds: float
    completion_reserve_seconds: float
    journal_reserve_seconds: float
    minimum_start_seconds: float
    # Non-dispatch clocks need no manifest. Initial ownership requires the
    # complete input pin from the issuer, never a later reconstruction.
    temporal_inputs_sha256: str | None = None


class ScopedDeadline:
    """One fixed monotonic expiry; derivatives can only narrow it.

    verify_authority(authority) must validate immutable scope/grant/clock proof
    and raise on missing/drift/stale facts. Its real producer is NOT implemented
    here. Test validators are explicit injected boundaries, not runtime proof.
    """
    def __init__(self, scope, authority, *, verify_authority=None, wall=None, monotonic=None):
        if type(authority) is not ScopeTimeAuthority or not callable(verify_authority):
            raise DeadlineStop("DEADLINE_AUTHORITY_REQUIRED")
        self.authority, self._verify = authority, verify_authority
        self._wall = wall or (lambda: datetime.now(timezone.utc).timestamp())
        self._mono = monotonic or time.monotonic
        self._root = self; self.unknown = False; self._used = set()
        self.scope_sha256 = digest(scope)
        self.assert_scope(scope)
        a = authority
        if (not all(positive(v) for v in (a.clock_error_seconds, a.drift_limit_seconds, a.completion_reserve_seconds, a.journal_reserve_seconds, a.minimum_start_seconds))
                or a.journal_reserve_seconds > a.completion_reserve_seconds
                or Fraction(a.clock_error_seconds)+Fraction(a.drift_limit_seconds) > 5 or a.drift_limit_seconds > a.clock_error_seconds
                or not 0 < stamp(a.not_after)-stamp(a.not_before) <= 3600):
            raise DeadlineStop("DEADLINE_ADMISSION_INVALID")
        self._origin_wall, self._origin_mono = self._wall(), self._mono()
        self._last_mono = self._origin_mono
        if not math.isfinite(self._origin_wall) or not math.isfinite(self._origin_mono):
            raise DeadlineStop("DEADLINE_CLOCK_INVALID")
        # Compare exact represented inputs above, then round their sum upward.
        # A rounded-to-nearest sum can hide >5s or understate the allowance.
        exact_margin = Fraction(a.clock_error_seconds)+Fraction(a.drift_limit_seconds)
        self._clock_margin = float(exact_margin)
        if Fraction(self._clock_margin) < exact_margin:
            self._clock_margin = math.nextafter(self._clock_margin, math.inf)
        if self._origin_wall-self._clock_margin < stamp(a.not_before):
            raise DeadlineStop("DEADLINE_SCOPE_NOT_STARTED")
        self._end = self._origin_mono + min(stamp(a.not_after), stamp(a.grant_expires_at), stamp(a.credential_expires_at))-self._origin_wall-self._clock_margin
        self.window_sha256 = digest({"scope_id":a.scope_id,"node_id":a.node_id,"access_id":a.access_id,"not_before":a.not_before,"not_after":a.not_after})
        self.command_id = None
        if self._end-self.check() <= a.minimum_start_seconds+a.completion_reserve_seconds:
            raise DeadlineStop("DEADLINE_ADMISSION_BUDGET")

    def assert_scope(self, scope):
        try:
            a = self.authority
            self._attest()
            if (digest(scope) != a.scope_sha256 or any(scope.get(k) != getattr(a,k) for k in ("node_id","tenant_id","access_id"))):
                raise DeadlineStop("DEADLINE_SCOPE_BINDING")
        except Exception:
            self.mark_unknown(); raise

    def _attest(self):
        try:
            if self._verify(self.authority) is not None:
                raise DeadlineStop("DEADLINE_AUTHORITY_UNVERIFIED")
        except Exception:
            raise DeadlineStop("DEADLINE_AUTHORITY_UNVERIFIED") from None

    def check(self):
        r = self._root
        if r.unknown:
            raise DeadlineStop("DEADLINE_UNKNOWN_NO_REPLAY")
        try:
            r._attest()
            now, wall = r._mono(), r._wall()
            if (not math.isfinite(now) or not math.isfinite(wall) or now < r._last_mono
                    or abs((wall-r._origin_wall)-(now-r._origin_mono)) > r.authority.drift_limit_seconds):
                raise DeadlineStop("DEADLINE_CLOCK_DRIFT")
            r._last_mono = now
            if now >= self._end:
                raise DeadlineStop("DEADLINE_EXPIRED")
            return now
        except Exception:
            r.unknown = True
            raise

    def mark_unknown(self):
        self._root.unknown = True

    def slice(self, cap, *, keep=None):
        if not positive(cap):
            raise DeadlineStop("DEADLINE_CAP_INVALID")
        keep = self.authority.completion_reserve_seconds if keep is None else keep
        if type(keep) not in (int,float) or not math.isfinite(keep) or keep < self.authority.journal_reserve_seconds:
            raise DeadlineStop("DEADLINE_RESERVE_INVALID")
        now = self.check(); available = self._end-now-keep
        if available <= 0:
            raise DeadlineStop("DEADLINE_RESERVE_EXHAUSTED")
        return DeadlineSlice(self, min(now+cap, self._end-keep))

    def _child(self, end, command_id):
        child = object.__new__(ScopedDeadline)
        child.__dict__.update(self.__dict__)
        child._end = min(self._end,end); child._root = self._root; child.command_id = command_id
        child.check(); return child

    def command(self, wire):
        # Invoke only on the authenticated lease response, never request/env input.
        try:
            a = self.authority; self.check()
            if (self.command_id is not None or not isinstance(wire,dict) or wire.get("attempt") != 1
                    or type(wire.get("attempt")) is not int or wire.get("tenant_id") != a.tenant_id or wire.get("target_node_id") != a.node_id
                    or type(wire.get("schema_version")) is not int or wire["schema_version"] not in (2,3)
                    or not isinstance(wire.get("payload"),dict) or wire["payload"].get("access_id") != a.access_id
                    or not isinstance(wire.get("command_id"),str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,128}",wire["command_id"])
                    or wire["command_id"] in self._root._used):
                raise DeadlineStop("DEADLINE_LEASE_BINDING")
            now = self.check()
            end = self._root._origin_mono+stamp(wire.get("lease_expires_at"))-self._root._origin_wall-self._clock_margin
            child = self._child(end,wire["command_id"])
            if child._end-now <= a.minimum_start_seconds+a.completion_reserve_seconds:
                raise DeadlineStop("DEADLINE_START_BUDGET")
            normalized = {**wire["payload"],"schema_version":wire["schema_version"],"tenant_id":a.tenant_id,"node_id":a.node_id,"expected_version":wire.get("expected_version")}
            child._runtime_payload_sha256 = digest(normalized)
            child.lease_wire_sha256 = digest(wire)
            self._root._used.add(wire["command_id"])
            return child
        except Exception:
            self.mark_unknown(); raise

    def assert_runtime_payload(self, payload):
        try:
            self.check()
            if self.command_id is None or digest(payload) != self._runtime_payload_sha256:
                raise DeadlineStop("DEADLINE_RUNTIME_BINDING")
        except Exception:
            self.mark_unknown(); raise

    def fresh_probe(self):
        # Server sample-age criterion remains 30s. Account for bounded UTC error.
        return self._child(self.check()+30-self._clock_margin,self.command_id)


@dataclass(frozen=True)
class DeadlineSlice:
    budget: ScopedDeadline
    end: float

    def timeout(self):
        now = self.budget.check()
        if now >= self.end:
            raise DeadlineStop("DEADLINE_SLICE_EXPIRED")
        return self.end-now

    def confirm(self):
        if self.budget.check() > self.end:
            self.budget.mark_unknown()
            raise DeadlineStop("DEADLINE_CALL_OVERRUN_UNKNOWN")
