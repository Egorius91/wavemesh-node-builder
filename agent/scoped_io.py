"""One-shot, scoped absolute-deadline HTTP/1.1 over nonblocking sockets.

No DNS, proxy, redirect, retry, pooling or authority producer. EndpointPin is
local owner evidence, NOT permission. Existing config, TLS identity validation,
scope admission and the full-chain G2-C gate still apply. No credentials logged.
"""
from dataclasses import dataclass
import errno
import ipaddress
import re
import select
import socket
import ssl
from urllib.parse import urlsplit

from scoped_deadline import ScopedDeadline, DeadlineStop

HEADER_LIMIT = 16384
BODY_LIMIT = 1048576
API_BODY_LIMIT = 256 * 1024
TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


@dataclass(frozen=True)
class EndpointPin:
    base_url: str
    address: str
    role: str
    scope_sha256: str
    window_sha256: str


def _url(value):
    if not isinstance(value, str) or not value.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in value) or "\\" in value:
        raise ValueError()
    p = urlsplit(value)
    if p.scheme not in {"http", "https"} or not p.hostname or p.username is not None or p.password is not None or p.fragment:
        raise ValueError()
    port = p.port or (443 if p.scheme == "https" else 80)
    if not 1 <= port <= 65535 or p.hostname.endswith(".") or "%" in p.hostname:
        raise ValueError()
    return p, (p.scheme, p.hostname.lower(), port)


class _Headers:
    def __init__(self, pairs): self.pairs = pairs
    def get_all(self, key, default=None):
        found = [v for k, v in self.pairs if k == key.lower()]
        return found if found else default


class AbsoluteResponse:
    def __init__(self, status, pairs, body, operation):
        self.status, self.headers, self._body, self._operation = status, _Headers(pairs), body, operation
    def confirm(self):
        try: self._operation.timeout()
        except Exception:
            self._operation.budget.mark_unknown()
            raise DeadlineStop("DEADLINE_IO_UNKNOWN_NO_REPLAY") from None
    def read(self, amount=-1):
        self.confirm()
        result = self._body if amount < 0 else self._body[:amount]
        self._body = self._body[len(result):]
        self.confirm()
        return result
    def __enter__(self): self.confirm(); return self
    def __exit__(self, *_args): self.confirm()


class AbsoluteHttpBackend:
    def __init__(self, pin, *, verify_pin, _socket_factory=None, _select=None):
        # Test injection points are in-process only; no wire/CLI override exists.
        self.pin, self._verify = pin, verify_pin
        self._socket = _socket_factory or socket.socket
        self._select = _select or select.select

    def require_bound(self, base_url, deadline, role):
        try:
            if not isinstance(deadline, ScopedDeadline) or type(self.pin) is not EndpointPin or not callable(self._verify):
                raise ValueError()
            deadline.check()
            p = self.pin
            if (p.base_url != base_url or p.role != role or p.scope_sha256 != deadline.scope_sha256
                    or p.window_sha256 != deadline.window_sha256 or self._verify(p) is not None):
                raise ValueError()
            base, origin = _url(p.base_url)
            if base.query:
                raise ValueError()
            if not isinstance(p.address,str) or "%" in p.address: raise ValueError()
            ip = ipaddress.ip_address(p.address)
            try: literal = ipaddress.ip_address(origin[1])
            except ValueError: literal = None
            if literal is not None and ip != literal:
                raise ValueError()
            if role == "api-mtls":
                if origin[0] != "https" or ip.is_unspecified or ip.is_multicast:
                    raise ValueError()
            elif role == "loopback-panel":
                if origin[0] != "http" or literal is None or not ip.is_loopback or ip != literal:
                    raise ValueError()
            else:
                raise ValueError()
            deadline.check()
            return base, origin, ip
        except Exception:
            if isinstance(deadline, ScopedDeadline): deadline.mark_unknown()
            raise DeadlineStop("DEADLINE_ENDPOINT_UNVERIFIED") from None

    def open(self, req, *, timeout, base_url, role, context=None, scoped_deadline):
        """One socket, one request, one absolute operation slice; never resend."""
        budget, sock = scoped_deadline, None
        try:
            operation = budget.slice(timeout)
            base, origin, ip = self.require_bound(base_url, budget, role)
            target, requested_origin = _url(req.full_url)
            if requested_origin != origin or not target.path.startswith(base.path.rstrip("/") + "/"):
                raise ValueError()
            if role == "api-mtls":
                if not isinstance(context, ssl.SSLContext) or not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
                    raise ValueError()
            elif context is not None:
                raise ValueError()
            data = self._request(req, target, origin, role)
            guard = None
            if role == "api-mtls" and hasattr(budget._root, "_initial_identity"):
                from scoped_identity import current
                def guard():
                    current(budget, backend=self, context=context)
                guard()
            operation.timeout()
            sock = self._socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, socket.SOCK_STREAM)
            sock.setblocking(False)
            operation.timeout()
            address = (str(ip), origin[2], 0, 0) if ip.version == 6 else (str(ip), origin[2])
            pending = {errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, errno.EINTR, 10035, 10036, 10037}
            code = sock.connect_ex(address)  # numeric tuple: no getaddrinfo
            operation.timeout()
            while code != 0:
                if code not in pending: raise OSError()
                self._wait(sock, False, operation)
                code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                operation.timeout()
            if origin[0] == "https":
                if guard:
                    guard()
                    operation.timeout()
                sock = context.wrap_socket(sock, server_hostname=origin[1], do_handshake_on_connect=False,
                                           suppress_ragged_eofs=False)
                sock.setblocking(False)
                self._call(sock, sock.do_handshake, operation, guard)
                if sock.selected_alpn_protocol() not in (None, "http/1.1"): raise ValueError()
            offset = 0
            while offset < len(data):
                count = self._call(sock, lambda: sock.send(memoryview(data)[offset:offset+65536]), operation, guard)
                if not isinstance(count, int) or count <= 0 or count > len(data)-offset: raise ValueError()
                offset += count
            status, headers, body = self._response(sock, operation, API_BODY_LIMIT if role == "api-mtls" else BODY_LIMIT)
            operation.timeout()
            sock.close(); sock = None
            operation.timeout()
            return AbsoluteResponse(status, headers, body, operation)
        except BaseException:
            if isinstance(budget, ScopedDeadline): budget.mark_unknown()
            raise DeadlineStop("DEADLINE_IO_UNKNOWN_NO_REPLAY") from None
        finally:
            if sock is not None:
                try: sock.close()
                except Exception: pass

    def _wait(self, sock, reading, operation):
        while True:
            remaining = operation.timeout()
            try:
                ready = self._select([sock] if reading else [], [] if reading else [sock], [sock], remaining)
            except InterruptedError:
                operation.timeout(); continue
            operation.timeout()
            if ready[2]: raise OSError()
            if (ready[0] if reading else ready[1]): return
            # Spurious/early empty select consumes the same fixed deadline.

    def _call(self, sock, function, operation, guard=None):
        while True:
            if guard:
                guard()
            operation.timeout()
            try: result = function()
            except ssl.SSLWantReadError: self._wait(sock, True, operation); continue
            except ssl.SSLWantWriteError: self._wait(sock, False, operation); continue
            except (BlockingIOError, InterruptedError):
                # send uses write readiness; recv/handshake normally use SSLWant*.
                self._wait(sock, getattr(function, "__name__", "") == "recv", operation); continue
            operation.timeout()
            return result

    def _request(self, req, target, origin, role):
        method = req.get_method()
        body = req.data or b""
        if method not in {"GET", "POST"} or not isinstance(body, bytes) or len(body) > BODY_LIMIT or (method == "GET" and body):
            raise ValueError()
        host = "["+origin[1]+"]" if ":" in origin[1] else origin[1]
        if origin[2] != (443 if origin[0] == "https" else 80): host += ":"+str(origin[2])
        path = target.path or "/"
        if target.query: path += "?"+target.query
        lines, seen = [], set()
        forbidden = {"host", "connection", "content-length", "transfer-encoding", "expect", "upgrade", "proxy-authorization", "accept-encoding", "trailer", "te"}
        fields = req.header_items()
        if len(fields) > 64: raise ValueError()
        for key, value in fields:
            if len(key) > HEADER_LIMIT or len(value) > HEADER_LIMIT: raise ValueError()
            k, v = key.encode("ascii"), value.encode("ascii")
            lower = key.lower()
            if (not TOKEN.fullmatch(k) or any(c < 32 or c == 127 for c in v) or lower in seen or lower in forbidden
                    or (role == "api-mtls" and lower == "authorization")):
                raise ValueError()
            seen.add(lower); lines.append(k+b": "+v)
        head = (method+" "+path+" HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\nAccept-Encoding: identity\r\nContent-Length: "+str(len(body))+"\r\n").encode("ascii")
        head += b"\r\n".join(lines) + (b"\r\n" if lines else b"") + b"\r\n"
        if len(head) > HEADER_LIMIT: raise ValueError()
        return head+body

    def _response(self, sock, operation, body_limit):
        buffer = bytearray()
        def receive():
            # recv lambda needs explicit read direction for plain loopback sockets.
            while True:
                operation.timeout()
                try: chunk = sock.recv(65536)
                except ssl.SSLWantWriteError: self._wait(sock, False, operation); continue
                except (ssl.SSLWantReadError, BlockingIOError, InterruptedError):
                    self._wait(sock, True, operation); continue
                operation.timeout()
                if not isinstance(chunk, bytes) or not chunk: raise ValueError()
                buffer.extend(chunk); return
        def line(limit):
            while True:
                operation.timeout()
                pos = buffer.find(b"\r\n")
                if pos >= 0:
                    if pos > limit: raise ValueError()
                    result = bytes(buffer[:pos]); del buffer[:pos+2]; return result
                if len(buffer) > limit+1 or (len(buffer) == limit+1 and not buffer.endswith(b"\r")): raise ValueError()
                receive()
        while b"\r\n\r\n" not in buffer:
            if len(buffer) > HEADER_LIMIT: raise ValueError()
            receive()
        pos = buffer.index(b"\r\n\r\n")
        if pos+4 > HEADER_LIMIT: raise ValueError()
        head = bytes(buffer[:pos]); del buffer[:pos+4]
        lines = head.split(b"\r\n")
        if len(lines) > 65 or not re.fullmatch(rb"HTTP/1\.[01] [2-5][0-9]{2}(?: [\x20-\x7e]*)?", lines[0]) or len(lines[0]) > 512: raise ValueError()
        status = int(lines[0][9:12])
        if 300 <= status < 400: raise ValueError()  # never follow redirects
        pairs = []
        for field in lines[1:]:
            key, sep, value = field.partition(b":")
            if not sep or not TOKEN.fullmatch(key) or any(c < 32 and c != 9 or c == 127 for c in value): raise ValueError()
            pairs.append((key.decode("ascii").lower(), value.strip(b" \t").decode("ascii")))
        headers = _Headers(pairs)
        lengths, encodings = headers.get_all("content-length", []), headers.get_all("transfer-encoding", [])
        if (len(lengths) > 1 or len(encodings) > 1 or (lengths and encodings)
                or headers.get_all("content-encoding", []) not in ([], ["identity"])): raise ValueError()
        if status == 204:
            if encodings or lengths not in ([], ["0"]) or buffer: raise ValueError()
            return status, pairs, b""
        body = bytearray()
        def take(size):
            operation.timeout()
            while len(buffer) < size: receive()
            result = bytes(buffer[:size]); del buffer[:size]; return result
        if lengths:
            if not re.fullmatch(r"[0-9]{1,10}", lengths[0]): raise ValueError()
            size = int(lengths[0])
            if size > body_limit: raise ValueError()
            body.extend(take(size))
        elif encodings == ["chunked"]:
            while True:
                size_line = line(16)
                if not re.fullmatch(rb"[0-9a-fA-F]{1,8}", size_line): raise ValueError()
                size = int(size_line, 16)
                if size > body_limit-len(body): raise ValueError()
                if size == 0:
                    if line(0) != b"": raise ValueError()  # trailers unsupported
                    break
                body.extend(take(size))
                if take(2) != b"\r\n": raise ValueError()
        else:
            raise ValueError()  # close-delimited/ambiguous framing is unsupported
        if buffer: raise ValueError()
        operation.timeout()
        return status, pairs, bytes(body)
