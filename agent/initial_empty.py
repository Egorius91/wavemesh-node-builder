"""Extra restrictions for the first, empty, disabled secondary only.

A live, one-way parent pipe can shorten the operation or revoke it. It cannot
authorize an invocation, renew a lease, supply credentials or restore an owner.
No path here changes a panel client, starts a service or acquires an API lease.
"""
import hashlib
import json
import math
import os
from pathlib import Path
import socket
import stat
import sys
import time
from urllib import parse, request

from runtime_findings import digest, encoded, unique_object
from scoped_deadline import DeadlineStop
from scoped_io import AbsoluteHttpBackend, BODY_LIMIT, EndpointPin
from stock_cold_start import birth


def need(ok):
    if not ok:
        raise ValueError("INITIAL_EMPTY_B_BINDING_LOST_NO_REPLAY")


def storage_pin(path):
    # Never bootstrap a missing store as evidence for an empty placement.
    try:
        info = path.lstat()
        need(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode))
        if os.name == "posix":
            need(info.st_uid == os.geteuid() and not info.st_mode & 0o077)
        return [info.st_dev, info.st_ino, info.st_uid, info.st_mode]
    except (OSError, ValueError, RuntimeError):
        raise DeadlineStop("INITIAL_STORAGE_UNKNOWN_NO_REPLAY") from None


def child_limit(owner, operation, request_path, output):
    """Prepare while the original command, observation and process are held."""
    d = operation.budget
    owner.check(d)
    need(owner.stage == "B_PREPARATION" and owner.state == "RUNTIME_UNKNOWN"
         and owner.claim[0] is d and d._root._mono is time.monotonic
         and operation.end <= d._end - d.authority.completion_reserve_seconds)
    from scoped_identity import current
    held = current(d)
    probes = held.probes
    need(held.owner is owner and probes.held is held and probes.phase == "READY"
         and probes.panel.pin is probes.pin and probes is owner.agent._scoped_probe_owner)
    probes.panel.require_bound(probes.pin.base_url, d, "loopback-panel")
    pin = dict(parent=owner.owner_birth, command=d.command_id, payload=d._runtime_payload_sha256,
               config=owner.executor.scope["config_sha256"], runtime=owner.runtime_hash,
               panel=digest(vars(probes.pin)), scope=d.scope_sha256, window=d.window_sha256,
               storage=owner.storage, lease=d.lease_wire_sha256,
               paths=digest([str(request_path), str(output), str(owner.config.access_state_root)]),
               origin=d._origin_mono, wall=d._origin_wall, drift=d.authority.drift_limit_seconds,
               end=operation.end)
    raw = encoded(pin)
    need(len(raw) <= 4096)
    operation.timeout()
    return raw


class EmptySecondary:
    """One invocation. The descriptor must remain open and silent until exit."""
    def __init__(self, args):
        need(sys.platform == "linux" and not args.cleanup_previous and not args.require_local_vless_sync
             and args.output is not None and args.request is not None
             and args.config == Path("/etc/wavemesh-node/config.json"))
        info = os.fstat(0)
        need(stat.S_ISFIFO(info.st_mode) and not os.get_blocking(0))
        self.pipe = (info.st_dev, info.st_ino)
        raw = os.read(0, 4097)
        pin = json.loads(raw, object_pairs_hook=unique_object)
        need(len(raw) <= 4096 and raw == encoded(pin) and set(pin) == {
            "parent", "command", "payload", "config", "runtime", "panel", "scope", "window", "paths", "lease",
            "origin", "wall", "drift", "end", "storage"})
        need(pin["paths"] == digest([str(args.request), str(args.output), str(args.state_root)])
             and all(type(pin[k]) in (int, float) and math.isfinite(pin[k])
                     for k in ("origin", "wall", "drift", "end"))
             and 0 < pin["drift"] <= 5 and pin["origin"] < pin["end"] <= pin["origin"] + 3600)
        self.pin, self.args = pin, args
        self.last = pin["origin"]
        self.reads = self.commits = 0
        self.timeout()

    def timeout(self):
        need(storage_pin(self.args.state_root) == self.pin["storage"])
        info = os.fstat(0)
        need((info.st_dev, info.st_ino) == self.pipe and not os.get_blocking(0)
             and os.getppid() == self.pin["parent"]["pid"]
             and birth(os.getppid())[0] == self.pin["parent"])
        try:
            os.read(0, 1)
        except BlockingIOError:
            pass
        else:
            raise ValueError("INITIAL_PARENT_CLOSED_OR_EXTRA_INPUT")
        now = time.monotonic()
        need(self.last <= now < self.pin["end"]
             and abs((time.time() - self.pin["wall"]) - (now - self.pin["origin"])) <= self.pin["drift"])
        self.last = now
        remaining = min(self.pin["end"], getattr(self, "read_end", self.pin["end"])) - now
        need(remaining > 0)
        return remaining

    def bind(self, command, config, runtime_path):
        self.timeout()
        payload = dict(command)
        need(payload.pop("operation") == "access.update_entitlements"
             and digest(payload) == self.pin["payload"] and payload["command_id"] == self.pin["command"]
             and payload["schema_version"] == 3 and payload["enabled"] is False
             and payload["expected_version"] == 0 and payload["desired_version"] == payload["generation"] == 1
             and not payload["placement_id"].startswith("legacy:") and payload["traffic_budget"] is None
             and payload["quota_bytes"] == "0" and payload["device_limit"] in (0, 1)
             and digest(config) == self.pin["config"]
             and hashlib.sha256(Path(runtime_path).read_bytes()).hexdigest() == self.pin["runtime"])
        self.access = payload["access_id"]
        self.fence = self.args.state_root / (self.access + ".fence")
        self.before = None
        self.timeout()

    def check_empty(self):
        # glob()/exists() can suppress filesystem errors. Enumerate under both locks.
        self.timeout()
        for path in self.args.state_root.iterdir():
            need(not (path.name.startswith(self.access + ".") and path.name.endswith(".json")))
        try:
            info = self.fence.lstat()
        except FileNotFoundError:
            need(self.before is None)
        else:
            need(self.before is not None and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                 and self.before == (info.st_dev, info.st_ino, self.fence.read_bytes()))
        self.timeout()

    def write(self, path, value, writer):
        self.check_empty()
        need(self.commits < 4 and path == (self.args.output if self.commits == 3 else self.fence)
             and self.reads == (1 if self.commits == 0 else 2))
        def guard():
            self.check_empty()
            if self.commits == 3:
                try:
                    path.lstat()
                except FileNotFoundError:
                    pass
                else:
                    raise ValueError("INITIAL_OUTPUT_ALREADY_EXISTS")
            self.timeout()
        writer(path, value, check=guard)
        self.timeout()
        info = path.lstat()
        raw = path.read_bytes()
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
             and digest(json.loads(raw, object_pairs_hook=unique_object)) == digest(value))
        if path == self.fence:
            self.before = (info.st_dev, info.st_ino, raw)
        self.commits += 1
        self.check_empty()

    def inventory(self, panel, method, path, payload):
        """One fixed loopback GET per inventory boundary. Never follow a redirect."""
        need(method == "GET" and path == "/panel/api/clients/list" and payload is None
             and self.reads == self.commits < 2)
        pin = EndpointPin(panel.base, '127.0.0.1', 'loopback-panel', self.pin['scope'], self.pin['window'])
        def verify_bound(value):
            need(value is pin and digest(vars(value)) == self.pin['panel'])
            self.timeout()
        verify_bound(pin)
        self.check_empty()
        self.reads += 1
        target = parse.urlsplit(panel.base + path)
        need(target.scheme == "http" and target.hostname == "127.0.0.1" and target.port
             and not target.query and not target.fragment and target.username is None
             and target.path.endswith(path) and ".." not in target.path and "\\" not in target.path
             and all(32 < ord(c) < 127 for c in target.path))
        req = request.Request(target.geturl(), method="GET", headers={"Authorization": "Bearer " + panel.token})
        # Reuse the stock strict HTTP parser and bounded reads. Numeric endpoint
        # only. There is no general request, DNS, proxy or retry interface.
        wire = AbsoluteHttpBackend(pin, verify_pin=verify_bound)
        data = wire._request(req, target, ("http", "127.0.0.1", target.port), "loopback-panel")
        self.read_end = time.monotonic() + min(panel.timeout, self.timeout())
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(min(panel.timeout, self.timeout()))
            sock.connect(("127.0.0.1", target.port))
            sock.settimeout(min(panel.timeout, self.timeout()))
            sock.sendall(data)
            sock.setblocking(False)
            status, _, raw = wire._response(sock, self, BODY_LIMIT)
        self.timeout()
        del self.read_end
        self.check_empty()
        need(status == 200)
        return json.loads(raw, object_pairs_hook=unique_object)
