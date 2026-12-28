"""Hold one already admitted mTLS generation for an initial access command.

No enrollment, rotation, credential discovery, mode switch or time issuer.
A caller of hold_identity must own the live session and the independent,
verified credential/time and server trust inputs. Never exposed to CLI or wire.
"""
from contextlib import contextmanager, ExitStack
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys

from credential_time_inputs import CredentialExpiryBound
from heartbeat_observation import heartbeat_credential_hash
from node_mtls_state import (ActiveIdentity, MAX_PEM_BYTES, NodeMtlsState, require_sha256,
                             unique_json_object, validate_identity_uri, validate_pem, validate_pem_bundle)
from observed_credential_inputs import ObservedCredentialExpiryBound
from scoped_deadline import DeadlineStop, ScopedDeadline, digest, stamp


def need(ok):
    if not ok:
        raise DeadlineStop("DEADLINE_MTLS_BINDING_LOST_NO_REPLAY")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _mark(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _paths(active, server):
    return {"key": active.private_key, "leaf": active.certificate, "ca": active.ca_bundle,
            "chain": active.certificate_chain, "metadata": active.metadata, "server": server}


def _server_bundle(configured):
    # Match the existing private observer. No CApath fallback, downloaded
    # roots, or resolution of mutable symlinks in a scoped exchange.
    path = configured or ssl.get_default_verify_paths().cafile
    need(path is not None)
    return Path(path)


def _version(state, active, server):
    # No _ensure_layout(): neither create nor repair anything on observation.
    need(sys.platform == "linux" and os.geteuid() == 0)
    root = state.root
    need(root.is_absolute() and server.is_absolute() and ".." not in root.parts + server.parts
         and state.generations_dir == root / "generations" and state.active_link == root / "active"
         and active.directory == state.generations_dir / active.generation)
    for parent in (*reversed(root.parents), *reversed(server.parents)):
        info = parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    result = {}
    for directory in (root, state.generations_dir, active.directory):
        info = directory.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700)
        result[directory] = _mark(info)
    link = state.active_link.lstat()
    need(stat.S_ISLNK(link.st_mode) and link.st_uid == 0 and link.st_nlink == 1
         and os.readlink(state.active_link) == "generations/" + active.generation)
    result[state.active_link] = _mark(link)
    limits = {"metadata": 16384, "server": 2 << 20, "chain": 2 * MAX_PEM_BYTES}
    for name, path in _paths(active, server).items():
        info = path.lstat()
        need(path not in result and stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
             and 0 < info.st_size <= limits.get(name, MAX_PEM_BYTES))
        if name == "server":
            need(not info.st_mode & 0o022)
        else:
            need(stat.S_IMODE(info.st_mode) == 0o600)
        result[path] = _mark(info)
    return result


@contextmanager
def _snapshot(paths, version, deadline):
    """No plaintext temporary files, no mutable paths passed to OpenSSL."""
    import fcntl
    seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
    files = {}
    with ExitStack() as stack:
        for name, path in paths.items():
            operation = deadline.slice(5)
            src = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                info = os.fstat(src)
                need(_mark(info) == version[path])
                fd = os.memfd_create("wm-tls", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
                stack.callback(os.close, fd)
                os.fchmod(fd, 0o600)
                # The private key never becomes a Python bytes/string object.
                need(os.sendfile(fd, src, 0, info.st_size) == info.st_size)
                need(_mark(os.fstat(src)) == version[path] == _mark(path.lstat()))
                fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
                need(fcntl.fcntl(fd, fcntl.F_GET_SEALS) & seals == seals)
                os.lseek(fd, 0, os.SEEK_SET)
                files[name] = fd
            finally:
                os.close(src)
            operation.timeout()
        yield files


def _fd(fd):
    return "/proc/self/fd/" + str(fd)


def _public(files, name):
    need(name in {"leaf", "chain", "ca", "server", "metadata"})
    fd = files[name]
    size = os.fstat(fd).st_size
    raw = os.pread(fd, size, 0)
    need(len(raw) == size)
    return raw


def _openssl(deadline, files, args, names=(), data=b""):
    operation = deadline.slice(15)
    fds = tuple(files[name] for name in names)
    done = subprocess.run(["/usr/bin/openssl", *args], input=data, pass_fds=fds,
                          timeout=operation.timeout(), stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env={"LC_ALL": "C", "LANG": "C"})
    operation.timeout()
    need(done.returncode == 0)
    return done.stdout


def _reject_password():
    raise DeadlineStop("DEADLINE_INTERACTIVE_KEY_FORBIDDEN")


def _make_context(files, deadline):
    # Do not let SSLKEYLOGFILE or default trust search paths change this context.
    budget = deadline.slice(15)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    ctx.load_verify_locations(cafile=_fd(files["server"]))
    budget.timeout()
    ctx.load_cert_chain(certfile=_fd(files["chain"]), keyfile=_fd(files["key"]), password=_reject_password)
    budget.timeout()
    return ctx


def _validated(files, deadline, uri, fingerprint, server_sha256):
    leaf, ca = _public(files, "leaf"), _public(files, "ca")
    need(validate_pem(leaf.decode("ascii"), "CERTIFICATE") == leaf
         and leaf.count(b"-----BEGIN CERTIFICATE-----") == leaf.count(b"-----END CERTIFICATE-----") == 1
         and validate_pem_bundle(ca.decode("ascii")) == ca and _public(files, "chain") == leaf + ca
         and sha(_public(files, "server")) == server_sha256)
    meta = json.loads(_public(files, "metadata"), object_pairs_hook=unique_json_object)
    need(type(meta) is dict and meta.get("generation") == fingerprint[:24]
         and meta.get("identity_uri_hash") == sha(uri.encode("ascii")))
    require_sha256(meta, "request_hash")
    pub = require_sha256(meta, "public_key_hash")
    cert = _fd(files["leaf"])
    def x509(*args):
        return _openssl(deadline, files, ["x509", "-in", cert, *args], ("leaf",))
    need(sha(x509("-outform", "DER")) == fingerprint)
    _openssl(deadline, files, ["verify", "-no-CApath", "-no-CAstore", "-CAfile", _fd(files["ca"]),
                              "-purpose", "sslclient", cert], ("ca", "leaf"))
    san = x509("-noout", "-ext", "subjectAltName").decode("ascii").splitlines()
    need(len(san) == 2 and san[1].strip() == "URI:" + uri)
    need(sha(_openssl(deadline, files, ["pkey", "-pubin", "-outform", "DER"],
                      data=x509("-pubkey", "-noout"))) == pub)
    need(sha(_openssl(deadline, files, ["pkey", "-in", _fd(files["key"]), "-passin", "pass:",
                                        "-pubout", "-outform", "DER"], ("key",))) == pub)
    end = x509("-noout", "-enddate").decode("ascii").strip()
    need(end.startswith("notAfter="))
    expiry = ssl.cert_time_to_seconds(end[len("notAfter="):])
    need(expiry == stamp(deadline.authority.credential_expires_at))
    return _make_context(files, deadline), datetime.fromtimestamp(expiry, timezone.utc)


class _Identity:
    def __init__(self, owner, credential, server_ca_sha256):
        from one_access_owner import InitialOwner
        from node_mtls_runtime import NodeMtlsRuntime
        need(type(owner) is InitialOwner and owner.claim is None)
        root = owner.root
        owner.check(root)
        need(not hasattr(root, "_initial_identity") and not hasattr(owner, "_initial_identity"))
        t = owner.temporal
        need(type(credential) in (CredentialExpiryBound, ObservedCredentialExpiryBound)
             and credential.temporal_inputs_sha256 == digest(vars(t))
             and credential.required_credential_sha256 == heartbeat_credential_hash(
                 t.tenant_id, t.node_id, t.required_credential_id)
             and credential.expires_at == root.authority.credential_expires_at)
        self.fingerprint = credential.certificate_fingerprint_sha256
        need(re.fullmatch(r"[a-f0-9]{64}", self.fingerprint)
             and re.fullmatch(r"[a-f0-9]{64}", server_ca_sha256))
        self.runtime = owner.transport
        need(type(self.runtime) is NodeMtlsRuntime)
        self.config, self.state = self.runtime.config, self.runtime.state
        self.backend = self.runtime.scoped_backend
        self.client = self.runtime._mtls_client_config()
        need(type(self.state) is NodeMtlsState and self.config.mode == "shadow"
             and self.state.root == self.client.state_root and self.client.auth_mode == "mtls"
             and (t.node_id, t.tenant_id) == (self.client.node_id, self.client.tenant_id))
        self.runtime.assert_scoped_deadline_supported(root)
        self.endpoint = self.backend.pin
        self.uri = self.client.expected_identity_uri
        validate_identity_uri(self.uri)
        self.server_ca_file = self.client.server_ca_file
        self.server = _server_bundle(self.server_ca_file)
        gen = self.fingerprint[:24]
        directory = self.state.root / "generations" / gen
        self.active = ActiveIdentity(gen, directory, directory / "client.key", directory / "client.crt",
                                     directory / "client-chain.crt", directory / "ca.crt", directory / "metadata.json")
        self.owner = owner
        self.root = root
        self.credential = credential
        self.credential_pin = digest(vars(credential))
        self.version = _version(self.state, self.active, self.server)
        root.slice(1).timeout()
        with _snapshot(_paths(self.active, self.server), self.version, root) as files:
            self.context, self.expiry = _validated(files, root, self.uri, self.fingerprint, server_ca_sha256)
        owner.check(root)
        self.assert_stable(root)

    def verify(self, deadline):
        owner = self.owner
        need(deadline._root is self.root and owner.root is self.root)
        deadline.slice(1).timeout()
        # A post-result probe is independently consumed under its original
        # parent. InitialOwner.check rejects any other return to the parent.
        base = self.root if owner.claim is None or not owner.executor._command_active else owner.claim[0]
        if deadline is not base:
            from inventory_probe_owner import InventoryProbeWork
            work = owner.executor._inventory_probe_work
            need(type(work) is InventoryProbeWork and work.deadline is base and work.executor is owner.executor)
            work.require_current_deadline(deadline)
        owner.check(base)
        deadline.slice(1).timeout()

    def assert_stable(self, deadline):
        deadline.check()
        need(self.owner.transport is self.runtime and self.runtime.state is self.state
             and self.config is self.runtime.config and self.runtime.scoped_backend is self.backend
             and self.backend.pin is self.endpoint and self.client == self.runtime._mtls_client_config()
             and _server_bundle(self.server_ca_file) == self.server
             and digest(vars(self.credential)) == self.credential_pin)
        need(self.context is not None and self.context.check_hostname
             and self.context.verify_mode == ssl.CERT_REQUIRED
             and self.context.minimum_version >= ssl.TLSVersion.TLSv1_2
             and self.context.verify_flags & ssl.VERIFY_X509_STRICT
             and self.context.keylog_filename is None)
        need(self.version == _version(self.state, self.active, self.server))
        deadline.slice(1).timeout()


@contextmanager
def hold_identity(executor, credential, *, server_ca_sha256):
    """Single-use, local owner only. Exit never grants a replacement or retry."""
    root = executor.scoped_deadline
    need(type(root) is ScopedDeadline and root is root._root)
    try:
        owner = executor._initial_owner
        need(owner.executor is executor and owner.root is root)
        held = _Identity(owner, credential, server_ca_sha256)
        root._initial_identity = owner._initial_identity = held
    except BaseException:
        root.mark_unknown()
        raise DeadlineStop("DEADLINE_IDENTITY_CUSTODY_REQUIRED") from None
    try:
        yield
    except BaseException:
        root.mark_unknown()
        raise
    finally:
        held.context = None
        # A tombstone prevents binding again to an already used deadline.
        root._initial_identity = owner._initial_identity = None


def current(deadline, **expected):
    """All consumers must use the exact same root-owned context, even on a shorter lease."""
    need(type(deadline) is ScopedDeadline)
    try:
        held = deadline._root._initial_identity
        need(type(held) is _Identity and held.owner._initial_identity is held)
        for key, value in expected.items():
            pinned = getattr(held, key)
            if key in ("uri", "client", "server_ca_file"):
                need(value == pinned)
            else:
                need(value is pinned)
        held.verify(deadline)
        return held
    except BaseException:
        deadline.mark_unknown()
        raise DeadlineStop("DEADLINE_MTLS_BINDING_LOST_NO_REPLAY") from None
