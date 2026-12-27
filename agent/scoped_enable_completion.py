"""Private parent completion evidence. No SaaS fields or native handback issuer.

The final #265 read is a new observation after the owned CLI group ended. It
does not fence future writers, release a retained StockColdSession, or establish
durability across executor exit. The caller must keep the original child claim.
"""
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
from urllib.parse import quote

from scoped_deadline import ScopedDeadline, DeadlineStop, digest


class PrivateRuntimeDirectory:
    """No destructor: UNKNOWN must not silently unlink a live CLI's channel.

    This is still a temporary channel, not a durable execution journal or a
    process-recovery producer. Its caller owns explicit cleanup/reconciliation.
    """
    def __init__(self, root):
        self.root = Path(root).resolve(strict=True)
        self.name = tempfile.mkdtemp(prefix=".access-command.", dir=self.root)
        self.identity = self._identity()

    def _identity(self):
        path = Path(self.name)
        info = path.lstat()
        if (path.parent.resolve(strict=True) != self.root or path.resolve(strict=True).parent != self.root
                or not path.name.startswith(".access-command.") or not stat.S_ISDIR(info.st_mode)
                or stat.S_ISLNK(info.st_mode)):
            raise ValueError("SCOPED_ENABLE_PRIVATE_CHANNEL_CHANGED")
        return info.st_dev, info.st_ino

    def cleanup(self):
        if self._identity() != self.identity:
            raise ValueError("SCOPED_ENABLE_PRIVATE_CHANNEL_CHANGED")
        shutil.rmtree(self.name)


def _fail(deadline, code):
    if isinstance(deadline, ScopedDeadline):
        deadline.mark_unknown()
    raise DeadlineStop(code)


class ScopedEnableCompletion:
    """In-memory association, not a wire flag and not permission to hand back."""
    def __init__(self, deadline, payload, material, process, challenge):
        self.child = deadline
        self.root = deadline._root
        self.end = deadline._end
        self.lease = deadline.lease_wire_sha256
        self.parent_pid = os.getpid()
        self.command_id = deadline.command_id
        self.payload_sha256 = digest(payload)
        self.material_sha256 = digest(material)
        self.process = process
        self.challenge = dict(challenge)

    def require(self, deadline, payload, material):
        if (deadline is not self.child or deadline._root is not self.root
                or deadline._end != self.end or deadline.lease_wire_sha256 != self.lease
                or deadline.command_id != self.command_id or os.getpid() != self.parent_pid
                or digest(payload) != self.payload_sha256 or digest(material) != self.material_sha256):
            _fail(deadline, "SCOPED_ENABLE_COMPLETION_BINDING")
        deadline.assert_runtime_payload(payload)
        deadline.check()


def require_cli_group_finished(process, deadline):
    """Only a dedicated session/group created by the parent is eligible here.

    Positive #265 source excludes quiesce (its only subprocess). No claim about
    arbitrary executables, escaped descendants, or work accepted by another
    service follows from killpg(0). Native source/process admission remains gated.
    """
    deadline.check()
    if (os.name != "posix" or type(process.pid) is not int or process.pid <= 1
            or process.poll() != 0 or process.returncode != 0
            or any(stream is not None and not stream.closed
                   for stream in (process.stdin, process.stdout, process.stderr))):
        _fail(deadline, "SCOPED_ENABLE_CLI_RESOURCES_UNKNOWN")
    try:
        os.killpg(process.pid, 0)  # observation only; never signal or restart work
    except ProcessLookupError:
        pass
    except BaseException:
        _fail(deadline, "SCOPED_ENABLE_CLI_RESOURCES_UNKNOWN")
    else:
        _fail(deadline, "SCOPED_ENABLE_CLI_GROUP_PENDING")
    deadline.check()


def complete_scoped_enable_runtime(command_type, payload, envelope, *, scoped_deadline,
                                  challenge, process, config_before, config_after):
    """Called by the same parent after successful communicate/wait/pipe close.

    Test transport substitution belongs at AbsoluteHttpBackend.open, not here.
    Return (unaltered SaaS material, private completion). No materialize occurs.
    """
    deadline = scoped_deadline
    try:
        if not isinstance(deadline, ScopedDeadline):
            raise ValueError()
        deadline.assert_runtime_payload(payload)
        deadline.check()
        original_claim = (deadline._root, deadline._end, deadline.lease_wire_sha256, os.getpid())
        def require_original_claim():
            if (deadline._root is not original_claim[0] or deadline._end != original_claim[1]
                    or deadline.lease_wire_sha256 != original_claim[2] or os.getpid() != original_claim[3]):
                raise ValueError()
            deadline.assert_runtime_payload(payload)
            deadline.check()
        if (payload.get("schema_version") != 3 or payload.get("enabled") is not True
                or payload.get("traffic_budget") is not None or payload.get("quota_bytes") != "0"
                or command_type not in {"access.provision", "access.update_entitlements"}
                or not isinstance(challenge, dict) or set(challenge) != {"nonce", "command_id"}
                or challenge.get("command_id") != deadline.command_id
                or not re.fullmatch("[0-9a-f]{32}", str(challenge.get("nonce", "")))
                or not isinstance(envelope, dict) or set(envelope) != {"sync", "material", "continuity"}
                or envelope["sync"] != challenge or not isinstance(envelope["material"], dict)):
            raise ValueError()
        from access_runtime import (SyncEnable, PanelClient, _SYNC, sync_config_digest, strict_object,
                                    get_client, assert_matching_client, assert_entitlements,
                                    parse_time, integer)
        from scoped_io import AbsoluteHttpBackend, EndpointPin
        material, observation = envelope["material"], envelope["continuity"]
        if (not isinstance(observation, dict) or set(observation) != {
                "token", "inbound_ids", "used_read_nonces", "config_sha256"}
                or sync_config_digest(config_before) != sync_config_digest(config_after)
                or observation["config_sha256"] != sync_config_digest(config_before)
                or not re.fullmatch("[0-9a-f]{64}", str(observation.get("token", "")))):
            raise ValueError()
        subscription = config_after.get("network", {}).get("subscription", {})
        domain = config_after.get("server", {}).get("domain")
        sub_path = "/" + str(subscription.get("path") or "").strip("/") + "/"
        if (subscription.get("backend") != "xui-native" or not isinstance(domain, str) or not domain
                or ".." in sub_path or len(sub_path) < 12
                or material.get("subscription_url") != "https://" + domain + sub_path + material.get("sub_id", "")
                or material.get("protocol") != "vless"):
            raise ValueError()
        ids, nonces = observation["inbound_ids"], observation["used_read_nonces"]
        if (not isinstance(ids, list) or not ids or any(type(i) is not int or i <= 0 for i in ids)
                or ids != sorted(set(ids)) or not isinstance(nonces, list) or not nonces
                or any(not isinstance(n, str) or not re.fullmatch("[0-9a-f]{32}", n) for n in nonces)
                or len(nonces) != len(set(nonces))):
            raise ValueError()
        if material.get("primary_inbound_id") != ids[0] or type(material.get("primary_inbound_id")) is not int:
            raise ValueError()
        # The authenticated command child was minted only for attempt=1 by
        # ScopedDeadline.command; its exact wire hash and identity stay in memory.
        command = {**payload, "operation": command_type}
        sync = SyncEnable(challenge, command)
        sync.ids = list(ids)
        sync.email = material["panel_email"]
        sync.expected_email = sync.email
        sync.token = observation["token"]
        sync.sent = sync.ack = True
        sync.read_nonces = set(nonces)
        config = {**config_after, _SYNC: sync}
        panel = PanelClient(config)
        pin = EndpointPin(panel.base, "127.0.0.1", "loopback-panel",
                          deadline.scope_sha256, deadline.window_sha256)
        expected_config = sync_config_digest(config_before)
        def verify_pin(actual):
            require_original_claim()
            if (actual != pin or sync_config_digest(config_after) != expected_config
                    or panel.base != pin.base_url):
                raise ValueError()
        backend = AbsoluteHttpBackend(pin, verify_pin=verify_pin)
        require_cli_group_finished(process, deadline)
        require_original_claim()
        # Reuse the #265 identity/path/nonce rules, with a bounded fresh transport.
        # This reader deliberately exposes no mutation method or list fallback.
        def read(method, path, body=None):
            if method != "GET" or body is not None or path != "/panel/api/clients/get/" + quote(sync.email, safe=""):
                raise ValueError()
            headers = sync.read_headers(method, path)
            from urllib.request import Request
            req = Request(panel.base + path, method="GET", headers={
                "Authorization": "Bearer " + panel.token, "Content-Type": "application/json", **headers})
            with backend.open(req, timeout=20, base_url=panel.base, role="loopback-panel",
                              scoped_deadline=deadline) as response:
                if response.status != 200:
                    raise ValueError()
                value = json.loads(response.read().decode(), object_pairs_hook=strict_object)
                sync.confirm_read(response.headers, headers)
            if not isinstance(value, dict) or value.get("success") is not True:
                raise ValueError()
            return value
        panel.call = read
        record = get_client(panel, sync.email)
        assert_matching_client(record, material, ids)
        sync.check_targets(record, True)
        assert_entitlements(record, enabled=True,
            expires_at_ms=int(parse_time(payload.get("expires_at")).timestamp() * 1000),
            device_limit=integer(payload.get("device_limit"), 0, 10000), quota_bytes=0)
        if sync.read_count != 1 or len(sync.read_nonces) != len(nonces) + 1:
            raise ValueError()
        require_original_claim()
        proof = ScopedEnableCompletion(deadline, payload, material, process, challenge)
        proof.require(deadline, payload, material)
        return material, proof
    except BaseException as exc:
        if isinstance(deadline, ScopedDeadline):
            deadline.mark_unknown()
        if isinstance(exc, DeadlineStop):
            raise
        raise DeadlineStop("SCOPED_ENABLE_PARENT_CONTINUITY_UNKNOWN") from None
