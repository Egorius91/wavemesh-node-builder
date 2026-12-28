"""One retained-A check. No command, profile installation or ADD authority.

Local operator dependencies must be live, independently admitted holders.
Expected material and trust come from custody, never the received packet.
The independent SaaS check under the Access lock remains mandatory.
"""
import hashlib
import json
import os
import re
import secrets
import threading
from copy import deepcopy
from datetime import datetime, timezone

from runtime_findings import digest, encoded, read_json, unique_object
from scope_clock_owner import ClockOwner
from stock_cold_start import StockColdSession, birth, read_held_receipt


class ReturnStop(RuntimeError):
    pass


def require(ok):
    if not ok:
        raise ReturnStop("PRIMARY_RETURN_UNVERIFIED")


def read_trust(raw):
    """Same private file bytes as readOneAccessEvidence, not a packet field."""
    require(type(raw) is bytes and 2 <= len(raw) <= 131072)
    try:
        trust = json.loads(raw.decode("ascii"), object_pairs_hook=unique_object)
        require(type(trust) is dict and raw == encoded(trust) + b"\n")
    except (ValueError, RuntimeError) as exc:
        raise ReturnStop("PRIMARY_RETURN_UNVERIFIED") from exc
    hashes = ("scope_sha256", "window_sha256", "cold_source_sha256",
              "custody_approval_sha256", "expected_egress_ref")
    version = trust.get("schema")
    require(version in ("wm-primary-return-trust/1", "wm-primary-return-trust/2"))
    extra = {"session_clock"} if version == "wm-primary-return-trust/2" else set()
    require(set(trust) == {"schema", "scope_id", "sender_holder", "receiver_holder",
                           "address_family", "clock_error_ms", *hashes, *extra})
    if extra:
        from primary_session_order import clock_terms
        clock_terms(trust)
    require(all(type(trust[k]) is str and re.fullmatch(r"[a-f0-9]{64}", trust[k]) for k in hashes))
    require(all(type(trust[k]) is str and re.fullmatch(r"[-A-Za-z0-9_]{8,128}", trust[k])
                for k in ("sender_holder", "receiver_holder")))
    require(trust["sender_holder"] != trust["receiver_holder"])
    require(type(trust["address_family"]) is int and trust["address_family"] in (4, 6))
    require(type(trust["clock_error_ms"]) is int and 0 <= trust["clock_error_ms"] <= 1000)
    # The scope ID is checked against the clock's validated UUID below.
    return trust, hashlib.sha256(raw).hexdigest()


def stock_snapshot(session):
    """The same, live observer must bracket journal reads; never reattach."""
    require(type(session) is StockColdSession and birth(os.getpid())[0] == session.window["owner_birth"])
    receipt = read_held_receipt(session)
    held = read_json(session.root / "held-journal.json")
    current = read_json(session.journal)
    require(held == current and digest(held) == receipt["journal_sha256"])
    require(receipt == read_held_receipt(session))
    return receipt, held, current


def instant():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def receipt_pin(saas, packet):
    """Private readback on each side. Never export the packet to B."""
    from primary_session_order import millis
    c, j, o = packet["cold"], packet["held_journal"], packet["owner_readback"]
    require((c["tenant_id"], c["access_id"], c["node_id"]) ==
            (saas["tenantId"], saas["accessId"], saas["primary"]["nodeId"]))
    require(c["purpose"] == "identity" and c["phase"] == "HELD_VERIFIED"
            and c["allow_add_b"] is False and c["external_window_released"] is False
            and j == packet["current_journal"] and digest(j) == c["journal_sha256"]
            and o["held_current"] is True and o["receipt_raw_sha256"] == digest(c)
            and o["journal_sha256"] == c["journal_sha256"])
    return digest(saas), digest(packet), millis(o["observed_at"])


class RetainedPrimary:
    """No mutation of the original path. Never try B or reissue on failure."""

    def __init__(self, *, clock, custody, session, sender, receiver, order_verifier=None):
        require(type(clock) is ClockOwner)
        self._pid = os.getpid()
        self._thread = threading.current_thread()
        self._clock = clock
        self._deadline = clock.deadline
        self._custody = custody
        self._session = session
        self._sender, self._receiver = sender, receiver
        self._state = "UNVERIFIED"
        self._deadline.check()
        self._binding = deepcopy(custody())
        raw, expected, profile_pin = self._binding
        self._trust, self._trust_sha256 = read_trust(raw)
        trust = self._trust
        self._ordered = trust["schema"] == "wm-primary-return-trust/2"
        self._verify_order = order_verifier
        require(callable(order_verifier) if self._ordered else order_verifier is None)
        self._primary()
        require(len(profile_pin) == 64 and sender is not receiver)
        self._holders = (sender.identity(), receiver.identity())
        require(self._holders[0] != self._holders[1])
        require(trust["scope_sha256"] == self._deadline.scope_sha256 == expected["scopeSha256"])
        require(trust["window_sha256"] == self._deadline.window_sha256 == expected["windowSha256"])
        require(trust["scope_id"] == self._deadline.authority.scope_id == expected["scopeId"])
        self._initial = deepcopy(self._snapshot())
        self._check()
        self._state = "READY"

    def _primary(self):
        require(encoded(self._trust) + b"\n" == self._binding[0])
        require(self._trust["clock_error_ms"] == self._clock.packet_error_ms)
        return self._clock.primary_binding(self._deadline, trust_sha256=self._trust_sha256,
                                           cold_source_sha256=self._trust["cold_source_sha256"])

    def _snapshot(self):
        return stock_snapshot(self._session)

    def _check(self):
        require(os.getpid() == self._pid and threading.current_thread() is self._thread)
        facts = self._primary()
        require(self._custody() == self._binding)
        require((self._sender.identity(), self._receiver.identity()) == self._holders)
        if self._ordered:
            clock = self._trust["session_clock"]
            for role, actor in (("sender", self._sender), ("receiver", self._receiver)):
                require(actor.order_binding() == (role, digest(self._trust), clock[role+"_process_sha256"],
                                                  clock[role+"_key"]))
        c, j, current = self._snapshot()
        require(self._initial == (c, j, current))
        _, expected, profile = self._binding
        trust = self._trust
        require(self._sender.profile_pin() == profile)
        require(all(c[k] == v for k, v in expected["cold"].items()))
        require(c["scope_sha256"] == trust["scope_sha256"])
        require(c["window_sha256"] == trust["window_sha256"])
        require(c["source_sha256"] == trust["cold_source_sha256"])
        require(c["schema"] == "wm-stock-cold-start/1" and c["purpose"] == "identity")
        require(c["native_route_verified"] is True and c["native_balancer_verified"] is True)
        require((c["tenant_id"], c["node_id"], c["access_id"]) ==
                (facts.tenant_id, facts.node_id, facts.access_id))
        require(c["window_manifest_sha256"] == facts.full_window_sha256)
        require(all(j[k] == c[k] for k in ("schema", "scope_sha256", "window_sha256",
                                            "window_manifest_sha256", "phase")))
        require(c["phase"] == "HELD_VERIFIED" and j == current and digest(j) == c["journal_sha256"])
        require(j["facts_sha256"] == digest({k: v for k, v in c.items() if k != "journal_sha256"}))
        require(c["allow_add_b"] is False and c["physical_access_verified"] is False)
        require(c["external_window_released"] is False)
        self._deadline.check()
        return c, j, current

    def measure(self, *, journal):
        """One intent, separate private responses. UNKNOWN is terminal here."""
        require(self._state == "READY")
        self._state = "UNKNOWN"
        try:
            c, _, _ = self._check()
            _, expected, profile = self._binding
            trust = self._trust
            tag = secrets.token_hex(32)
            attempt = digest([digest(c), expected["materialSha256"], profile, tag])
            common = dict(command_id=c["command_id"], material_sha256=expected["materialSha256"],
                          identity_sha256=c["identity_sha256"], window_sha256=c["window_sha256"],
                          attempt_ref=attempt)
            # Exclusive private intent must survive controller loss. The
            # receiver is armed without the new tag; it has to observe it.
            require(journal.reserve(self._deadline.window_sha256, digest(common)) is None)
            self._receiver.arm(dict(common))
            self._check()
            s = self._sender.new_session(dict(common), tag)
            r = self._receiver.read_once()
            c, j, current = self._check()
            require(s["holder"] == trust["sender_holder"] and r["holder"] == trust["receiver_holder"])
            require(r["egress_ref"] == trust["expected_egress_ref"])
            require(r["address_family"] == trust["address_family"])
            require(s["entry_node_id"] == c["node_id"] and s["retained_profile"] is True)
            require(s["new_vless_session"] is True and r["new_connection"] is True)
            for k, value in dict(common, request_tag=tag).items():
                require(s[k] == value == r[k])
            if self._ordered:
                from primary_session_order import verify_session, millis
                require(verify_session(trust, s, r, self._verify_order))
                require(millis(c["issued_at"]) + 2 * trust["clock_error_ms"] <= millis(s["session_started_at"]))
            owner = {k: c[k] for k in ("scope_sha256", "window_sha256", "window_manifest_sha256",
                                        "journal_sha256", "core_birth_sha256", "config_raw_sha256")}
            owner.update(schema="wm-primary-held-current/1", receipt_raw_sha256=digest(c),
                         observed_at=instant(), held_current=True)
            packet = dict(schema="wm-primary-return/2" if self._ordered else "wm-primary-return/1",
                          cold=c, held_journal=j,
                          current_journal=current, owner_readback=owner, sender=s, receiver=r)
            # Keep the exact proof that was observed, never the caller's copy.
            self._observed = deepcopy(packet)
            self._observed_pin = digest(self._observed)
            require(journal.observed(self._observed_pin) is None)
            self._check()
            self._last_readback = self._observed["owner_readback"]["observed_at"]
            self._state = "OBSERVED_ONLY"
            return deepcopy(self._observed)
        except BaseException:
            self._state = "UNKNOWN"
            self._deadline.mark_unknown()
            raise

    def retained_receipt(self):
        """Only echo an already observed generation. No refresh or retransmission."""
        require(self._state == "OBSERVED_ONLY")
        try:
            self._check()
            packet = deepcopy(self._observed)
            require(digest(packet) == self._observed_pin)
            packet["owner_readback"]["observed_at"] = self._last_readback
            return receipt_pin(self._clock._inputs[2], packet)
        except BaseException:
            self._state = "UNKNOWN"
            self._deadline.mark_unknown()
            raise

    def current(self):
        """Refresh only HELD for SaaS. No second session or journal transition."""
        require(self._state == "OBSERVED_ONLY")
        self._state = "UNKNOWN"
        try:
            packet = deepcopy(self._observed)
            require(digest(packet) == self._observed_pin)
            # Timestamp before the live read so a slow observer cannot make a
            # stale check appear newer. UTC timestamps have fixed ms precision.
            observed = instant()
            require(observed >= self._last_readback)
            cold, held, current = self._check()
            require((cold, held, current) ==
                    (packet["cold"], packet["held_journal"], packet["current_journal"]))
            packet["owner_readback"]["observed_at"] = observed
            self._deadline.check()
            self._last_readback = observed
            self._state = "OBSERVED_ONLY"
            return packet
        except BaseException:
            self._deadline.mark_unknown()
            raise
