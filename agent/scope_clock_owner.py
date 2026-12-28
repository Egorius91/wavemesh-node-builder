"""Private, retained measurement boundary. No default issuer, RPC or CLI.

A trusted local owner supplies live private readers, never caller JSON. Each
reader must pin its original process, host, boot, clock correction mode and
source. Only the admission owner can vouch for the reference's UTC accuracy,
holdover rate and lifetime, the grant and the authenticated credential. The
isolated bench supplies a model of those external facts, not an installed issuer.
"""
from dataclasses import dataclass
from fractions import Fraction
import math
import os
import secrets
import time

from scope_time_inputs import bind_temporal_inputs, ErrorEnvelope, required_error_components
from scoped_deadline import DeadlineStop, ScopeTimeAuthority, ScopedDeadline, digest, stamp

NS = 1_000_000_000
ROLES = ("A", "B", "API", "DB", "sender", "receiver")


def require(ok):
    if not ok:
        raise DeadlineStop("CLOCK_CUSTODY_LOST")


def integer(value):
    require(type(value) is int and 0 < value < 2**63)
    return value


@dataclass(frozen=True)
class ClockTerms:
    # Separate from any sample. Values are upper bounds from the retained
    # authority, in nanoseconds except rate (parts per billion).
    binding: str
    valid_from: int
    valid_until: int
    uncertainty: int
    resolution: int
    rate_ppb: int
    coverage: int
    drift: int
    ceiling: int
    grant_expires_at: str
    credential_expires_at: str


class ClockOwner:
    """One admission, one measurement generation, one non-renewable deadline."""

    def __init__(self, scope, window, saas, *, custody, reference, readers):
        self._closed = True
        self._pid = os.getpid()
        self._inputs = (scope, window, saas)
        self._facts = bind_temporal_inputs(*self._inputs)
        self._custody, self._ref = custody, reference
        require(set(readers) == set(ROLES))
        self._readers = dict(readers)
        self._pins = self._identities()
        require(len(set(self._pins.values())) == 1 + len(ROLES))
        self._terms = t = custody(self._facts, dict(self._pins))
        require(type(t) is ClockTerms and t.binding == digest([vars(self._facts), self._pins]))
        for field in (t.valid_from, t.valid_until, t.uncertainty, t.resolution,
                      t.rate_ppb, t.coverage, t.drift, t.ceiling):
            integer(field)
        require(t.rate_ppb < NS and t.ceiling <= NS and t.drift < t.ceiling)
        self._last = {}
        self._last_ref = 0
        self._start = round(stamp(self._facts.not_before) * 1000) * 1_000_000
        self._end = round(stamp(self._facts.not_after) * 1000) * 1_000_000
        require(t.valid_from <= self._start < self._end <= t.valid_until)
        self._sampled = {}
        self.highest_bound_ns = 0
        self._generation = secrets.token_hex(32)
        self.check_count = 0
        self._measure(initial=True)
        self._closed = False
        self._issued = None

    def _identities(self):
        require(os.getpid() == self._pid)
        return {k: digest(v.identity()) for k, v in
                {"reference": self._ref, **self._readers}.items()}

    def _current(self):
        self._facts.assert_unchanged(*self._inputs)
        require(self._pins == self._identities())
        require(self._terms == self._custody(self._facts, dict(self._pins)))

    def _sample(self, name, reader):
        ticket = digest([self._generation, name, secrets.token_hex(24)])
        echo, reading = reader.sample(ticket)
        require(echo == ticket)
        return integer(reading)

    def _reference(self):
        value = self._sample("reference", self._ref)
        require(value > self._last_ref)
        self._last_ref = value
        return value

    def _measure(self, initial=False):
        self._current()
        t = self._terms
        for role, reader in self._readers.items():
            left = self._reference()
            wall = self._sample(role, reader)
            right = self._reference()
            lo, hi = left - t.uncertainty, right + t.uncertainty
            require(t.valid_from <= lo <= hi < self._end)
            require(self._end - lo <= t.coverage)
            # Do not assume symmetric latency. Include all holdover to expiry.
            bound = (max(abs(wall - lo), abs(wall - hi)) + t.resolution
                     + Fraction((self._end - lo) * t.rate_ppb, NS))
            require(bound <= t.ceiling)
            self.highest_bound_ns = max(self.highest_bound_ns, -(-bound.numerator // bound.denominator))
            if initial:
                self._sampled[role] = (left, wall, right, bound)
            else:
                first, origin, last, _ = self._sampled[role]
                require(wall >= self._last[role])
                elapsed = wall - origin
                deviation = max(0, left - last - elapsed, elapsed - (right - first))
                require(deviation <= t.drift + 2 * (t.uncertainty + t.resolution))
            self._last[role] = wall
        self._current()
        self.check_count += 1

    def issue(self, *, minimum_start, completion, journal):
        require(not self._closed and self._issued is None)
        self._closed = True
        t, f = self._terms, self._facts
        # The approved ceiling bounds each new bracket as well as the first.
        # Rounding up to an entire millisecond cannot shrink a time allowance.
        error_ms = (t.ceiling + 999_999) // 1_000_000
        allowance = math.nextafter(error_ms / 1000, math.inf)
        e = ErrorEnvelope(allowance, 0, 0, 0, 3600)
        pair = required_error_components(e, e, 3600, t.drift / NS)
        require(Fraction(pair.clock_error_seconds) >= Fraction(2 * t.ceiling, NS))
        self.packet_error_ms = (t.ceiling + t.drift + 1_999_999) // 1_000_000
        require(self.packet_error_ms <= 1000)
        self._issued = ScopeTimeAuthority(f.scope_sha256, f.scope_id, f.node_id,
            f.tenant_id, f.access_id, f.not_before, f.not_after, t.grant_expires_at,
            t.credential_expires_at, pair.clock_error_seconds, pair.drift_limit_seconds,
            completion, journal, minimum_start, temporal_inputs_sha256=digest(vars(f)))
        self._closed = False
        try:
            self.deadline = ScopedDeadline(self._inputs[0], self._issued,
                                           verify_authority=self._verify)
            return self.deadline
        except BaseException:
            self._closed = True
            raise

    def _verify(self, authority):
        require(not self._closed and authority is self._issued)
        require(authority.temporal_inputs_sha256 == digest(vars(self._facts)))
        self._closed = True
        self._measure()
        # The process consuming the authority must be on the measured node.
        role = "A" if self._inputs[2]["primary"]["nodeId"] == authority.node_id else "B"
        left = self._reference()
        now = time.time_ns()
        right = self._reference()
        t = self._terms
        require(self._last[role] <= now and right + t.uncertainty < self._end)
        require(left - t.uncertainty >= self._start)
        require(max(abs(now-left), abs(now-right)) + t.uncertainty + t.resolution
                + Fraction((self._end - left + t.uncertainty) * t.rate_ppb, NS) <= t.ceiling)
        self._current()
        self._closed = False

    def primary_binding(self, deadline, *, trust_sha256, cold_source_sha256):
        """Only the A owner of this issued deadline can attest these pins."""
        require(deadline is self.deadline and deadline.authority is self._issued)
        deadline.check()  # Revalidates all three original inputs and live readers.
        _, window, saas = self._inputs
        require(self._facts.node_id == saas["primary"]["nodeId"])
        require(window["purpose"] == "identity" and window["source_sha256"] == cold_source_sha256)
        require(saas.get("primaryReturnTrustSha256") == trust_sha256)
        return self._facts

    def close(self):
        self._closed = True
