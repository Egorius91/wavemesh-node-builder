"""One retained-A check. No command, profile installation or ADD authority.

Local operator dependencies must be live, independently admitted holders.
Expected material and trust come from custody, never the received packet.
The independent SaaS check under the Access lock remains mandatory.
"""
import os
import secrets
from copy import deepcopy
from datetime import datetime, timezone

from runtime_findings import digest, read_json
from stock_cold_start import read_held_receipt


class ReturnStop(RuntimeError):
    pass


def require(ok):
    if not ok:
        raise ReturnStop("PRIMARY_RETURN_UNVERIFIED")


def stock_snapshot(session):
    """The same, live observer must bracket journal reads; never reattach."""
    receipt = read_held_receipt(session)
    held = read_json(session.root / "held-journal.json")
    current = read_json(session.journal)
    require(held == current and digest(held) == receipt["journal_sha256"])
    require(receipt == read_held_receipt(session))
    return receipt, held, current


def instant():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class RetainedPrimary:
    """No mutation of the original path. Never try B or reissue on failure."""

    def __init__(self, *, clock, custody, held, sender, receiver):
        self._pid = os.getpid()
        self._clock = clock
        self._deadline = clock.deadline
        self._custody = custody
        self._held = held
        self._sender, self._receiver = sender, receiver
        self._state = "UNVERIFIED"
        self._deadline.check()
        self._binding = deepcopy(custody())
        trust, expected, profile_pin = self._binding
        require(len(profile_pin) == 64 and sender is not receiver)
        self._holders = (sender.identity(), receiver.identity())
        require(self._holders[0] != self._holders[1])
        require(trust["sender_holder"] != trust["receiver_holder"])
        require(trust["clock_error_ms"] == clock.packet_error_ms)
        require(trust["scope_sha256"] == self._deadline.scope_sha256 == expected["scopeSha256"])
        require(trust["window_sha256"] == self._deadline.window_sha256 == expected["windowSha256"])
        require(trust["scope_id"] == self._deadline.authority.scope_id == expected["scopeId"])
        self._initial = deepcopy(held())
        self._check()
        self._state = "READY"

    def _check(self):
        require(os.getpid() == self._pid)
        self._deadline.check()
        require(self._custody() == self._binding)
        require((self._sender.identity(), self._receiver.identity()) == self._holders)
        c, j, current = self._held()
        require(self._initial == (c, j, current))
        trust, expected, profile = self._binding
        require(self._sender.profile_pin() == profile)
        require(all(c[k] == v for k, v in expected["cold"].items()))
        require(c["scope_sha256"] == trust["scope_sha256"])
        require(c["window_sha256"] == trust["window_sha256"])
        require(c["source_sha256"] == trust["cold_source_sha256"])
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
            trust, expected, profile = self._binding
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
            owner = {k: c[k] for k in ("scope_sha256", "window_sha256", "window_manifest_sha256",
                                        "journal_sha256", "core_birth_sha256", "config_raw_sha256")}
            owner.update(schema="wm-primary-held-current/1", receipt_raw_sha256=digest(c),
                         observed_at=instant(), held_current=True)
            packet = dict(schema="wm-primary-return/1", cold=c, held_journal=j,
                          current_journal=current, owner_readback=owner, sender=s, receiver=r)
            require(journal.observed(digest(packet)) is None)
            self._check()
            self._state = "OBSERVED_ONLY"
            return deepcopy(packet)
        except BaseException:
            self._deadline.mark_unknown()
            raise

    def current(self):
        require(self._state == "OBSERVED_ONLY")
        try:
            self._check()
        except BaseException:
            self._state = "UNKNOWN"
            self._deadline.mark_unknown()
            raise
