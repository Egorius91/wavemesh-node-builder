"""Opt-in retained-A chronology. No time setting, key management or fallback.

Two separately admitted processes sign their own measurements. The private
operator trust file pins both verification keys and a common Linux clock
before the intent. The clock owner still owns the absolute UTC budget.
"""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sys
import time
from datetime import datetime, timezone

MS = 1_000_000
ROLES = {"sender": ("session_started_at", "request_sent_at", "response_received_at"),
         "receiver": ("received_at", "response_sent_at")}
TRUST = "wm-primary-return-trust/2"


def need(ok):
    if not ok:
        raise ValueError("PRIMARY_SESSION_ORDER_UNVERIFIED")


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def ns(text):
    need(type(text) is str and re.fullmatch(r"[1-9][0-9]{0,18}", text))
    n = int(text)
    need(n < 2**63)
    return n


def utc(ms):
    need(type(ms) is int)
    return datetime.fromtimestamp(ms // 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{ms%1000:03d}Z"


def millis(text):
    need(type(text) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", text))
    delta = datetime.fromisoformat(text[:-1] + "+00:00") - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days*86400 + delta.seconds)*1000 + delta.microseconds//1000


def clock_terms(trust):
    need(trust["schema"] == TRUST and type(trust["clock_error_ms"]) is int
         and 1 <= trust["clock_error_ms"] <= 1000)
    c = trust["session_clock"]
    need(type(c) is dict and set(c) == {
        "clock", "boot_sha256", "namespace_sha256", "offset_ns", "resolution_ns",
        "anchor_ns", "anchor_utc", "sender_process_sha256", "receiver_process_sha256",
        "sender_key", "receiver_key"})
    need(c["clock"] == "CLOCK_MONOTONIC" and type(c["offset_ns"]) is int and c["offset_ns"] == 0)
    need(type(c["resolution_ns"]) is int and 1 <= c["resolution_ns"] <= MS)
    ns(c["anchor_ns"])
    millis(c["anchor_utc"])
    for k in ("boot_sha256", "namespace_sha256", "sender_process_sha256", "receiver_process_sha256",
              "sender_key", "receiver_key"):
        need(type(c[k]) is str and re.fullmatch("[0-9a-f]{64}", c[k]) and c[k] != "0"*64)
    need(c["sender_key"] != c["receiver_key"] and c["sender_process_sha256"] != c["receiver_process_sha256"])
    return c


def current_origin():
    """OS facts only, never take process or namespace identity from a packet."""
    need(sys.platform == "linux")
    proc = Path("/proc/self")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text("ascii").strip()
    need(re.fullmatch(r"[0-9a-f-]{36}", boot))
    ns_stat = (proc/"ns/time").stat()
    offsets = [line.split()[1:] for line in (proc/"timens_offsets").read_text("ascii").splitlines()
               if line.split()[:1] == ["monotonic"]]
    need(offsets == [["0", "0"]])
    start = (proc/"stat").read_bytes().rsplit(b") ", 1)[1].split()[19].decode("ascii")
    need(start.isdigit() and int(start) > 0)
    boot_pin = sha(boot.encode("ascii"))
    namespace = sha(canonical([boot_pin, str(ns_stat.st_dev), str(ns_stat.st_ino)]))
    process = sha(canonical([namespace, os.getpid(), start]))
    return boot_pin, namespace, process, math.ceil(time.clock_getres(time.CLOCK_MONOTONIC)*1_000_000_000)


def statement(trust, role, receipt, fields):
    return canonical(["wm-primary-order/2", role, sha(canonical(trust)), receipt, fields])


def response(common, tag):
    raw = common["attempt_ref"] + tag
    need(re.fullmatch("[0-9a-f]{128}", raw))
    return hashlib.sha256(bytes.fromhex(raw)).digest()


class Recorder:
    """One local role, one ordered capture. A failed operation consumes it."""
    def __init__(self, role, trust, custodian):
        self.role, self.trust, self.owner = role, trust, custodian
        self.pin = sha(canonical(trust))
        self.rows = []
        self.ready = True
        self.check()

    def check(self):
        c = clock_terms(self.trust)
        boot, namespace, process, q = current_origin()
        need((boot, namespace, process) ==
             (c["boot_sha256"], c["namespace_sha256"], c[self.role+"_process_sha256"]))
        need(0 < q <= c["resolution_ns"] and self.pin == sha(canonical(self.trust)))
        # Admission is controlled by this role's independent local custodian.
        need(self.owner.order_authorized(self.role, self.pin, process, c[self.role+"_key"]) is True)
        return c

    def binding(self):
        c = self.check()
        return (self.role, self.pin, c[self.role+"_process_sha256"], c[self.role+"_key"])

    def capture(self, event, operation):
        need(self.ready and event == ROLES[self.role][len(self.rows)])
        self.ready = False
        c = self.check()
        lo = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        result = operation()
        wall = self.owner.utc_ns()
        hi = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        self.check()
        need(type(wall) is int and ns(c["anchor_ns"]) <= lo <= hi < 2**63)
        self.rows.append((str(lo), str(hi), utc(wall//MS)))
        self.ready = True
        return result

    def finish(self, base, answer):
        need(self.ready and len(self.rows) == len(ROLES[self.role]))
        self.ready = False
        c = self.check()
        need(type(answer) is bytes and answer == response(base, base["request_tag"]))
        need(base["holder"] == self.trust[self.role+"_holder"] and base["window_sha256"] == self.trust["window_sha256"])
        data = dict(base, schema="wm-primary-"+self.role+"/2")
        data.update(zip(ROLES[self.role], (r[2] for r in self.rows), strict=True))
        order = dict(role=self.role, process_sha256=c[self.role+"_process_sha256"],
                     clock_sha256=sha(canonical(c)), response_sha256=answer.hex(),
                     intervals=[[lo, hi] for lo, hi, _ in self.rows])
        sig = self.owner.sign_order(statement(self.trust, self.role, data, order))
        need(type(sig) is bytes and len(sig) == 64)
        self.check()
        return dict(data, order=dict(order, signature=sig.hex()))


def verify_session(trust, sender, receiver, verify):
    """verify is an operator-pinned Ed25519 verifier, never obtained from a role."""
    c = clock_terms(trust)
    events = {}
    need(callable(verify))
    for role, receipt in (("sender", sender), ("receiver", receiver)):
        body = dict(receipt)
        order = dict(body.pop("order"))
        signature = order.pop("signature")
        need(body["holder"] == trust[role+"_holder"] and body["schema"] == "wm-primary-"+role+"/2")
        need(body["window_sha256"] == trust["window_sha256"])
        need(set(order) == {"role", "intervals", "process_sha256", "clock_sha256", "response_sha256"})
        need(order["role"] == role and order["process_sha256"] == c[role+"_process_sha256"])
        need(order["clock_sha256"] == sha(canonical(c)) and order["response_sha256"] == response(body, body["request_tag"]).hex())
        need(re.fullmatch(r"[0-9a-f]{128}", signature))
        need(verify(bytes.fromhex(c[role+"_key"]), statement(trust, role, body, order), bytes.fromhex(signature)) is True)
        need(type(order["intervals"]) is list)
        for k, pair in zip(ROLES[role], order["intervals"], strict=True):
            need(type(pair) is list and len(pair) == 2)
            events[k] = (ns(pair[0]), ns(pair[1]), millis(body[k]))
    for k in ("window_sha256", "attempt_ref", "request_tag", "command_id", "material_sha256", "identity_sha256"):
        need(sender[k] == receiver[k])
    e, q = trust["clock_error_ms"], c["resolution_ns"]
    anchor = ns(c["anchor_ns"])
    center = millis(c["anchor_utc"])*MS - anchor
    left, right = center - e*MS, center + e*MS
    previous = None
    for name in (*ROLES["sender"][:2], *ROLES["receiver"], ROLES["sender"][2]):
        lo, hi, t = events[name]
        need(anchor <= lo <= hi)
        if previous is not None:
            need(previous[0] + 2*q < lo and previous[1] <= t)
        previous = hi, t
        left = max(left, (t-e)*MS-hi)
        right = min(right, (t+e)*MS-lo)
        need(left <= right)
    return True


def receive_exact(conn, count, remaining):
    data = bytearray()
    while len(data) < count:
        conn.settimeout(remaining())
        part = conn.recv(count-len(data))
        need(0 < len(part) <= count-len(data))
        data.extend(part)
    return bytes(data)


class OrderedSender:
    """Role-local adapter. The live custodian must verify the original A path.

    open_retained_vless opens a fresh connection with the retained profile and
    sends the existing protocol header. It must not send the application tag.
    read_response_header checks the response header on this same connection.
    No alternative route, replacement profile or retry is available here.
    """
    def __init__(self, custody, trust):
        self._owner = custody
        self._clock = Recorder("sender", trust, custody)
        self._original = self.identity(), self.profile_pin()
        self._ready = True

    def identity(self):
        return self._owner.identity()

    def profile_pin(self):
        return self._owner.profile_pin()

    def order_binding(self):
        return self._clock.binding()

    def new_session(self, common, tag):
        need(self._ready)
        self._ready = False
        owner, clock = self._owner, self._clock
        need(self._original == (self.identity(), self.profile_pin()))
        need(owner.authorize_once(dict(common), self._original) is True)
        request = bytes.fromhex(common["attempt_ref"] + tag)
        need(len(request) == 64)
        with clock.capture("session_started_at", owner.open_retained_vless) as conn:
            need(owner.fresh_retained_session(conn, self._original) is True)
            conn.settimeout(owner.remaining())
            clock.capture("request_sent_at", lambda: conn.sendall(request))
            need(owner.read_response_header(conn) is True)
            prefix = receive_exact(conn, 31, owner.remaining)
            # Bracket completion of the exact frame, never a blocking wait
            # that began before the peer even received our request.
            conn.settimeout(owner.remaining())
            last = clock.capture("response_received_at", lambda: conn.recv(1))
            need(len(last) == 1 and owner.same_retained_session(conn, self._original) is True)
        need(self._original == (self.identity(), self.profile_pin()))
        result = clock.finish(dict(common, holder=clock.trust["sender_holder"], request_tag=tag,
                                   entry_node_id=owner.entry_node_id, retained_profile=True,
                                   new_vless_session=True), prefix + last)
        need(owner.observe_once(sha(canonical(result))) is True)
        clock.check()
        return result
