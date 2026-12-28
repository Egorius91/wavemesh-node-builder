"""Synthetic identity and streams only. No PEM keys, network or native admission."""
from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta
import json
import ssl
import unittest
from unittest import mock

from one_access_device import OwnerHookFixture
import node_mtls_runtime as runtime
from node_mtls_state import NodeMtlsState
from node_mtls_client import build_mtls_ssl_context, parse_certificate_expiry
from scoped_deadline import DeadlineStop, digest
from scoped_io import AbsoluteHttpBackend, EndpointPin
import scoped_identity as tls


class Stream:
    def __init__(self, case):
        self.case = case
        self.sent = []
        self.closed = False
        self.handshakes = 0

    def setblocking(self, flag):
        self.case.assertFalse(flag)

    def connect_ex(self, address):
        self.case.assertEqual(address, ("192.0.2.1", 443))
        self.case.at("connect")
        return 0

    def do_handshake(self):
        self.handshakes += 1
        self.case.at("handshake")

    def selected_alpn_protocol(self):
        return "http/1.1"

    def send(self, data):
        if self.case.interrupt:
            self.case.interrupt = False
            raise ssl.SSLWantWriteError()
        self.sent.append(len(data))
        return len(data)

    def recv(self, _):
        self.case.at("response")
        return b"HTTP/1.1 204 No Content\r\n\r\n"

    def close(self):
        self.closed = True


class IdentityTests(unittest.TestCase):
    def setUp(self):
        f = self.f = OwnerHookFixture(self, initialize=False)
        self.root, self.runtime = f.deadline, f.transport
        self.version = 1
        self.at = lambda _: None
        self.interrupt = False
        self.streams, self.loaded = [], []
        self.der = b"synthetic leaf"
        self.sha = tls.sha(self.der)
        self.server = b"synthetic server roots"
        self.server_sha = tls.sha(self.server)
        directory = f.root / "synthetic-only"
        c = self.runtime.config = runtime.MtlsRuntimeConfig(
            "shadow", None, "https://fixture.invalid/api", f.scope["node_id"], f.scope["tenant_id"],
            "unit", None, directory, bearer_bootstrap_enabled=False)
        self.runtime.state = NodeMtlsState(directory)
        self.runtime._clear_retry = mock.Mock(side_effect=AssertionError("no lifecycle writes"))
        del self.runtime.api_json, self.runtime.assert_scoped_deadline_supported
        def factory(*args):
            stream = Stream(self)
            self.streams.append(stream)
            return stream
        def writable(_read, write, _errors, _wait):
            self.at("waiting")
            return [], write, []
        pin = EndpointPin(c.mtls_api_base, "192.0.2.1", "api-mtls", self.root.scope_sha256, self.root.window_sha256)
        self.runtime.scoped_backend = AbsoluteHttpBackend(pin, verify_pin=lambda p: self.assertIs(p, pin),
                                                        _socket_factory=factory, _select=writable)
        f.executor.bind_initial_owner(f.session, saas_scope=f.saas_scope, retain_pin=f.retain)
        t = f.executor._initial_owner.temporal
        self.credential = tls.CredentialExpiryBound(
            tls.heartbeat_credential_hash(t.tenant_id, t.node_id, t.required_credential_id), self.sha,
            self.root.authority.credential_expires_at, f.stamp(-2), f.stamp(-1), f.stamp(),
            digest(vars(t)), "a"*64, "b"*64, "c"*64)
        self.files = dict(key=41, leaf=42, ca=43, chain=44, metadata=45, server=46)
        leaf = b"-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n"
        ca = leaf.replace(b"Zml4dHVyZQ==", b"dW5pdA==")
        self.public = dict(leaf=leaf, ca=ca, chain=leaf+ca, server=self.server,
                           metadata=json.dumps(dict(public_key_hash=tls.sha(b"pub"), generation=self.sha[:24],
                               request_hash="d"*64, identity_uri_hash=tls.sha(c.expected_identity_uri.encode()))).encode())
        self.san = c.expected_identity_uri
        self.closed = 0

        @contextmanager
        def snapshot(paths, version, deadline):
            self.assertEqual(set(paths), set(self.files))
            self.assertIs(deadline, self.root)
            self.assertEqual(version, 1)
            try:
                yield self.files
            finally:
                self.closed += 1

        def openssl(deadline, files, args, names=(), data=b""):
            self.assertIs(deadline, self.root)
            self.assertIs(files, self.files)
            if args[0] == "verify":
                self.assertEqual(names, ("ca", "leaf"))
                self.assertIn("sslclient", args)
                return b""
            if args[0] == "pkey":
                self.assertTrue(names == ("key",) or data == b"pub pem")
                return b"pub"
            self.assertEqual(names, ("leaf",))
            if "-outform" in args:
                return self.der
            if "-enddate" in args:
                return b"notAfter=Jan  1 00:14:30 2026 GMT\n"
            if "-ext" in args:
                return ("X509v3 Subject Alternative Name:\n    URI:" + self.san).encode()
            self.assertIn("-pubkey", args)
            return b"pub pem"

        def fake_clock(_zone):
            return f.clock
        def patch(target, key, value):
            f.stack.enter_context(mock.patch.object(target, key, new=value))
        patch(runtime, "datetime", type("Clock", (), dict(now=staticmethod(fake_clock))))
        patch(tls, "_version", lambda *_: self.version)
        patch(tls, "_snapshot", snapshot)
        patch(tls, "_public", lambda files, name: self.public[name])
        patch(tls, "_openssl", openssl)
        patch(ssl, "get_default_verify_paths", lambda: mock.Mock(cafile=str(directory / "server")))
        patch(ssl.SSLContext, "load_verify_locations", lambda ctx, **kw: self.loaded.append((ctx, kw)))
        patch(ssl.SSLContext, "load_cert_chain", lambda ctx, **kw: self.loaded.append((ctx, kw)))
        patch(ssl.SSLContext, "wrap_socket", lambda ctx, sock, **kw: sock)
        patch(NodeMtlsState, "_ensure_layout", mock.Mock(side_effect=AssertionError("no repair")))

    def hold(self):
        return self.f.executor.hold_initial_mtls(self.credential, server_ca_sha256=self.server_sha)

    def call(self, budget):
        return self.runtime.api_json("POST", "internal/v1/nodes/node_fixture/heartbeat", {"unit": 1},
                                     expected=(204,), scoped_deadline=budget)

    def child(self):
        e = self.f.executor
        child = self.root.command(self.f.command)
        e._command_lease = (child, child.command_id, child.lease_wire_sha256, child._end, self.root, self.root)
        e._command_active = True
        payload = dict(self.f.command["payload"], schema_version=3, tenant_id=self.f.scope["tenant_id"],
                       node_id=self.f.scope["node_id"], expected_version=0)
        e._inventory_prepared_owner = mock.Mock(session=self.f.session)
        e._initial_owner.bind(child, payload)
        return child

    def test_one_context_for_owner_and_lease_without_native_release(self):
        with self.hold():
            self.assertEqual(self.closed, 1)
            with self.assertRaisesRegex(DeadlineStop, "DEADLINE_FULL_SCOPED_CHAIN_REQUIRED"):
                self.f.executor._deadline_gate()
            self.assertFalse(self.streams)
            self.assertEqual(self.call(self.root), {})
            child = self.child()
            active = self.runtime.state.active_identity(self.san, scoped_deadline=child)
            context = build_mtls_ssl_context(active, scoped_deadline=child)
            self.assertEqual(parse_certificate_expiry(active, scoped_deadline=child).timestamp(),
                             self.f.clock.timestamp()+870)
            self.assertIs(context, self.loaded[0][0])
            self.assertIs(context, self.loaded[1][0])
            self.assertEqual(self.loaded[0][1], dict(cafile="/proc/self/fd/46"))
            self.assertEqual(self.loaded[1][1]["keyfile"], "/proc/self/fd/41")
            self.assertEqual(self.loaded[1][1]["certfile"], "/proc/self/fd/44")
            self.assertEqual(self.call(child), {})
            self.assertEqual(len(self.loaded), 2)
            self.assertTrue(all(s.closed and len(s.sent) == 1 for s in self.streams))
            self.runtime._clear_retry.assert_not_called()
        self.assertIsNone(self.root._initial_identity)
        with self.assertRaises(DeadlineStop):
            self.call(child)
        self.assertEqual(len(self.streams), 2)

    def test_changed_credential_same_expiry_and_generation_prefix(self):
        other = self.sha[:-1] + ("0" if self.sha[-1] != "0" else "1")
        self.credential = replace(self.credential, certificate_fingerprint_sha256=other)
        with self.assertRaises(DeadlineStop), self.hold():
            self.fail()
        self.assertEqual(self.closed, 1)
        self.assertTrue(self.root.unknown)
        self.assertFalse(self.loaded or self.streams)

    def test_same_fingerprint_wrong_credential_owner(self):
        self.credential = replace(self.credential, required_credential_sha256="b"*64)
        with self.assertRaises(DeadlineStop), self.hold():
            self.fail()
        self.assertEqual(self.closed, 0)
        self.assertFalse(self.loaded or self.streams)

    def test_wrong_trust_anchor(self):
        self.server_sha = "e"*64
        with self.assertRaises(DeadlineStop), self.hold():
            self.fail()
        self.assertFalse(self.loaded or self.streams)

    def test_default_trust_selection_changed_before_local_effect(self):
        with self.hold():
            with mock.patch.object(ssl, "get_default_verify_paths", return_value=mock.Mock(cafile=None)):
                with self.assertRaises(DeadlineStop):
                    self.f.executor._initial_owner.check(self.root)
        self.assertTrue(self.root.unknown)
        self.assertFalse(self.streams)

    def test_foreign_san(self):
        self.san += ", DNS:fixture.invalid"
        with self.assertRaises(DeadlineStop), self.hold():
            self.fail()
        self.assertFalse(self.loaded or self.streams)

    def test_no_return_to_parent_after_lease(self):
        with self.hold():
            self.child()
            with self.assertRaises(DeadlineStop):
                self.call(self.root)
        self.assertTrue(self.root.unknown)
        self.assertFalse(self.streams)

    def drift(self, at, sent):
        def change(phase):
            if phase == at:
                self.version += 1
        self.at = change
        with self.hold():
            with self.assertRaises(DeadlineStop):
                self.call(self.root)
            self.assertTrue(self.root.unknown)
            self.assertEqual(len(self.streams), 1)
            self.assertTrue(self.streams[0].closed)
            self.assertEqual(len(self.streams[0].sent), sent)
            with self.assertRaises(DeadlineStop):
                self.call(self.root)
            self.assertEqual(len(self.streams), 1)

    def test_change_during_connect_prevents_handshake(self):
        self.drift("connect", 0)
        self.assertEqual(self.streams[0].handshakes, 0)

    def test_change_after_would_block_prevents_send(self):
        self.interrupt = True
        self.drift("waiting", 0)

    def test_change_after_request_is_unknown_without_replay(self):
        self.drift("response", 1)

    def test_child_budget_lost_while_root_still_valid(self):
        def change(phase):
            if phase == "handshake":
                self.f.clock += timedelta(seconds=10)
        self.at = change
        with self.hold():
            child = self.child()
            self.f.clock += timedelta(seconds=45)
            with self.assertRaises(DeadlineStop):
                self.call(child)
        self.assertEqual(len(self.streams), 1)
        self.assertFalse(self.streams[0].sent)
        self.assertTrue(self.streams[0].closed and self.root.unknown)


if __name__ == "__main__":
    unittest.main()
