#!/usr/bin/env python3
"""Read-only admission of the UFW inventory and sockets on a new private Exit."""
import ipaddress
from dataclasses import dataclass
import json
import os
import re
import socket
import stat
import subprocess
import sys
from pathlib import Path

RULE = re.compile(r"^\[\s*\d+\]\s+(.+?)\s+(ALLOW|LIMIT|DENY|REJECT)\s+(IN|OUT|FWD)\s+(.+)$")
PORT = re.compile(r"^([0-9]+)/tcp$")
FAMILY_MARK = re.compile(r"\s+\(v6\)$")
WEB_PORTS = {80, 443}


_INTERFACE = r"[A-Za-z0-9_.-]{1,15}"
_BRACKETED = re.compile(rf"\[([0-9A-Fa-f:.]+)(?:%({_INTERFACE}))?\](?:%({_INTERFACE}))?")
_SCOPED_V4 = re.compile(rf"([0-9.]+)%({_INTERFACE})")


def endpoint(value):
    """Parse ss local address once, without stripping unmatched brackets or zones."""
    host, sep, raw_port = value.rpartition(":")
    if not sep or not re.fullmatch(r"[0-9]{1,5}", raw_port) or not 1 <= int(raw_port) <= 65535:
        raise ValueError("unrecognized listen endpoint")
    port = int(raw_port)
    if host == "*":
        return None, None, port
    if "[" in host or "]" in host:
        match = _BRACKETED.fullmatch(host)
        if not match:
            raise ValueError("unrecognized bracketed listen endpoint")
        literal, inside, outside = match.groups()
        if inside is not None and outside is not None:
            raise ValueError("ambiguous listen endpoint scope")
        return ipaddress.IPv6Address(literal), inside or outside, port
    if "%" in host:
        match = _SCOPED_V4.fullmatch(host)
        if not match:
            raise ValueError("unrecognized scoped listen endpoint")
        literal, scope = match.groups()
        return ipaddress.IPv4Address(literal), scope, port
    return ipaddress.ip_address(host), None, port


def assigned_interface(address, interface):
    """Match the scoped ss address to the current kernel interface."""
    ifindex = socket.if_nametoindex(interface)
    rows = json.loads(subprocess.check_output(
        ["/usr/sbin/ip", "-j", f"-{address.version}", "address", "show", "dev", interface],
        stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3,
    ))
    return len(rows) == 1 and rows[0]["ifname"] == interface and rows[0]["ifindex"] == ifindex and any(
        item.get("local") == str(address) and item.get("scope") != "host"
        for item in rows[0]["addr_info"]
    )


def networkd_socket(pid, fd, inode, proc=Path("/proc"), networkd=Path("/usr/lib/systemd/systemd-networkd")):
    """Check trusted executable, service membership and the exact socket FD."""
    owner = proc / str(pid)
    target = owner / "fd" / str(fd)
    binary = networkd.stat()
    if not stat.S_ISREG(binary.st_mode) or binary.st_uid != 0 or binary.st_mode & 0o022:
        return False
    expected = f"socket:[{inode}]"
    if os.readlink(target) != expected or not (owner / "exe").samefile(networkd):
        return False
    groups = (owner / "cgroup").read_text(encoding="ascii").splitlines()
    return (
        "0::/system.slice/systemd-networkd.service" in groups
        and (owner / "exe").samefile(networkd)
        and os.readlink(target) == expected
    )


def networkd_dhcp(fields, addr, interface, port):
    """Admit only interface-bound sockets of the installed networkd service."""
    if fields[0:2] != ["udp", "UNCONN"] or addr is None or interface is None:
        return False
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast:
        return False
    if addr.version == 4:
        if port != 68 or fields[5] not in {"0.0.0.0:*", "*:*"} or addr == ipaddress.IPv4Address("255.255.255.255"):
            return False
    elif port != 546 or not addr.is_link_local or fields[5] not in {"[::]:*", "*:*"}:
        return False
    try:
        tail = " ".join(fields[6:])
        owners = re.findall(r'(?<!\S)users:\(\("systemd-network(?:d)?",pid=([1-9][0-9]*),fd=([0-9]+)\)\)(?=\s|$)', tail)
        inodes = re.findall(r"(?<!\S)ino:([1-9][0-9]*)(?=\s|$)", tail)
        if len(owners) != 1 or len(inodes) != 1 or tail.count("users:") != 1:
            return False
        pid, fd = map(int, owners[0])
        return assigned_interface(addr, interface) and networkd_socket(pid, fd, int(inodes[0]))
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError, KeyError, TypeError):
        return False


def public_ssh(rows, ssh_ports):
    found = set()
    for line in rows.splitlines():
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) < 6 or fields[0] not in ("tcp", "udp"):
            raise ValueError("unrecognized ss output")
        addr, interface, port = endpoint(fields[4])
        if fields[0] == "udp" and port in {68, 546}:
            if networkd_dhcp(fields, addr, interface, port):
                continue
            raise ValueError(f"unverified DHCP client socket on UDP {port}")
        if addr is not None and addr.is_loopback:
            continue
        families = {4, 6} if addr is None else {addr.version}
        owner = " ".join(fields[6:])
        if fields[0] == "tcp" and port in ssh_ports and re.search(r'\("(sshd|sshd-session|systemd)"', owner):
            found.update((family, port) for family in families)
        elif fields[0] == "tcp" and port in WEB_PORTS and '("nginx"' in owner:
            continue
        else:
            raise ValueError(f"unapproved public {fields[0]} listen port {port}")
    return found


def rules(rows):
    if "Status: active" not in rows.splitlines():
        raise ValueError("UFW inactive or unreadable")
    for line in rows.splitlines():
        if not line.lstrip().startswith("["):
            continue
        m = RULE.fullmatch(line.strip().split(" #", 1)[0].rstrip())
        if not m:
            raise ValueError("unrecognized numbered UFW rule")
        dest, action, direction, source = m.groups()
        family = 6 if FAMILY_MARK.search(dest) or FAMILY_MARK.search(source) else 4
        dest, source = (FAMILY_MARK.sub("", v) for v in (dest, source))
        port = PORT.fullmatch(dest)
        net = None
        if source != "Anywhere":
            try:
                net = ipaddress.ip_network(source, strict=False)
                family = net.version
            except ValueError:
                pass
        yield family, int(port[1]) if port else None, action, direction, source, net


def audit(rows, phase, panel, sockets="", ssh_ports=(), session=""):
    blocked = {panel, 2096}
    inventory = list(rules(rows))
    explicit = {(f, p, a) for f, p, a, d, src, _ in inventory if d == "IN" and src == "Anywhere"}
    if phase in ("final", "legacy", "fenced", "web80", "web443"):
        requested = WEB_PORTS if phase in ("final", "legacy", "web443") else {80} if phase == "web80" else set()
        required = {(f, p, "ALLOW") for f in (4, 6) for p in requested}
        required |= {(f, p, "DENY") for f in (4, 6) for p in blocked}
        if not required <= explicit:
            raise ValueError("missing IPv4/IPv6 web allow or private-port deny")
    if phase == "legacy":
        return  # Do not reinterpret, replace or widen legacy SSH and other ACLs.

    public = public_ssh(sockets, set(ssh_ports))
    scoped_ssh = set()
    for family, port, action, direction, source, net in inventory:
        if action not in ("ALLOW", "LIMIT") or direction == "OUT":
            continue
        if direction == "IN" and port in WEB_PORTS:
            continue
        if (direction == "IN" and port in ssh_ports and net is not None
                and net.prefixlen > 0):
            scoped_ssh.add((family, port))
            continue
        raise ValueError(f"unapproved IPv{family} UFW allow or limit ({direction}, TCP {port or 'unknown'})")
    if not public <= scoped_ssh:
        raise ValueError("external SSH listener does not have a pre-existing, source-restricted ACL")

    if session:
        try:
            src, _, _, dest_port = session.split()
            remote = ipaddress.ip_address(src)
            dest_port = int(dest_port)
        except ValueError as exc:
            raise ValueError("cannot identify the current SSH session") from exc
        for family, port, action, direction, source, net in inventory:
            if family != remote.version or direction != "IN" or port != dest_port:
                continue
            if source != "Anywhere" and (net is None or remote not in net):
                continue
            if action in ("ALLOW", "LIMIT") and net is not None and net.prefixlen:
                break
            raise ValueError("an earlier rule does not allow the current SSH source")
        else:
            raise ValueError("no pre-existing SSH ACL matches the current source")


@dataclass(frozen=True)
class EntryRule:
    family: int
    action: str
    destination: ipaddress.IPv4Network | ipaddress.IPv6Network | None
    source: ipaddress.IPv4Network | ipaddress.IPv6Network | None
    protocol: str
    ports: tuple
    source_port_restricted: bool
    interface_restricted: bool

    def covers(self, port, address=None):
        return (self.protocol != "udp" and any(low <= port <= high for low, high in self.ports)
                and (address is None or self.destination is None or address in self.destination))

    def exact_allow(self, port, address=None):
        if (self.action != "ALLOW" or self.protocol != "tcp" or self.ports != ((port, port),)
                or self.source is not None or self.source_port_restricted or self.interface_restricted):
            return False
        if address is None:
            return self.destination is None
        return (self.destination is not None and self.destination.prefixlen == address.max_prefixlen
                and self.destination.network_address == address)


def entry_endpoint(value):
    """Parse UFW's numeric To/From column, including scoped and ranged rules."""
    value = FAMILY_MARK.sub("", value)
    scoped = re.search(rf"\s+on\s+{_INTERFACE}$", value)
    if scoped:
        value = value[:scoped.start()]
    words = value.split()
    if not 1 <= len(words) <= 2:
        raise ValueError("unrecognized private Entry UFW endpoint")
    network = None
    first = words[0]
    if first == "Anywhere" or "." in first or ":" in first and "::" in first:
        network = None if first == "Anywhere" else ipaddress.ip_network(first, strict=True)
        words.pop(0)
    elif len(words) == 2 or first.count(":") > 1:
        network = ipaddress.ip_network(first, strict=True)
        words.pop(0)
    if not words:
        return network, "any", ((1, 65535),), bool(scoped)
    port_text = re.fullmatch(r"([0-9,:]+)(?:/(tcp|udp))?", words[0])
    if port_text is None:
        raise ValueError("unrecognized private Entry UFW port")
    intervals = []
    for spec in port_text[1].split(","):
        match = re.fullmatch(r"([0-9]{1,5})(?::([0-9]{1,5}))?", spec)
        if match is None or not 1 <= int(match[1]) <= int(match[2] or match[1]) <= 65535:
            raise ValueError("unrecognized private Entry UFW port range")
        intervals.append((int(match[1]), int(match[2] or match[1])))
    return network, port_text[2] or "any", tuple(intervals), bool(scoped)


def entry_rules(rows):
    if "Status: active" not in rows.splitlines():
        raise ValueError("UFW inactive or unreadable")
    for line in rows.splitlines():
        if not line.lstrip().startswith("["):
            continue
        row = RULE.fullmatch(line.strip().split(" #", 1)[0].rstrip())
        if row is None:
            raise ValueError("unrecognized private Entry UFW rule")
        dest, action, direction, source = row.groups()
        if direction != "IN":
            continue
        destination, protocol, ports, dest_scoped = entry_endpoint(dest)
        origin, origin_protocol, origin_ports, source_scoped = entry_endpoint(source)
        families = {net.version for net in (destination, origin) if net is not None}
        if FAMILY_MARK.search(dest) or FAMILY_MARK.search(source):
            families.add(6)
        if len(families) > 1 or protocol != "any" and origin_protocol not in ("any", protocol):
            raise ValueError("inconsistent private Entry UFW rule")
        family = next(iter(families), 4)
        yield line, EntryRule(family, action, destination, origin,
                              protocol if protocol != "any" else origin_protocol,
                              ports, origin_ports != ((1, 65535),), dest_scoped or source_scoped)


def check_entry_web_port(ruleset, port, targets, opened):
    allows = [entry for entry in ruleset if entry.covers(port) and entry.action in {"ALLOW", "LIMIT"}]
    if not opened and allows:
        raise ValueError(f"private Entry TCP {port} opened before admission")
    if opened and len(allows) != len(targets):
        raise ValueError(f"unexpected private Entry TCP {port} approval count")
    for family, address in targets:
        matches = [entry for entry in ruleset if entry.family == family and entry.covers(port, address)]
        if opened:
            if not matches or not matches[0].exact_allow(port, address):
                raise ValueError(f"private Entry TCP {port} has no first approved IPv{family} allow")
        elif matches:
            # UFW can replace a matching deny in place. A fresh publish must
            # not overwrite an existing scoped or global block.
            raise ValueError(f"existing private Entry TCP {port} ACL conflicts with publication")


def audit_private_entry(rows, phase, panel, sockets="", ssh_ports=(), session="", published=""):
    """Audit the ordered IPv4/v6 input ACL of a fresh Entry."""
    allowed_addresses = {ipaddress.ip_address(line) for line in published.splitlines() if line}
    if not any(addr.version == 4 for addr in allowed_addresses):
        raise ValueError("private Entry does not have a verified IPv4 address")
    entries = list(entry_rules(rows))
    ruleset = [rule for _, rule in entries]
    check_entry_web_port(ruleset, 80, ((4, None), (6, None)), phase in {"web80", "pre443", "web443"})
    check_entry_web_port(ruleset, 443, [(addr.version, addr) for addr in sorted(allowed_addresses, key=lambda a: (a.version, a))],
                         phase == "web443")
    # The legacy socket/SSH audit may only see owner-approved 443 entries as
    # their generic protocol port. It does not interpret their destinations.
    approved_443_lines = {line: f"[1] 443/tcp{' (v6)' if entry.family == 6 else ''} ALLOW IN Anywhere"
                          for line, entry in entries if any(entry.exact_allow(443, addr) for addr in allowed_addresses)}
    canonical = "\n".join(approved_443_lines.get(line, line) for line in rows.splitlines())
    audit(canonical, "before", panel, sockets, ssh_ports, session)
    if phase != "before":
        for family in (4, 6):
            for port in (panel, 2096):
                matches = (entry for entry in ruleset if entry.family == family and entry.covers(port))
                first = next(matches, None)
                if (first is None or first.action != "DENY" or first.source is not None or first.destination is not None
                        or first.source_port_restricted or first.interface_restricted):
                    raise ValueError("private port deny is not first in its family")
    expected = ({80, 443} if phase in {"pre443", "web443"} else
                {80} if phase in {"pre80", "web80"} else set())
    observed = set()
    for line in sockets.splitlines():
        fields = line.split()
        if len(fields) >= 7 and fields[0] == "tcp" and '("nginx"' in " ".join(fields[6:]):
            addr, _, port = endpoint(fields[4])
            if addr is None:
                raise ValueError("nginx listen family is ambiguous")
            if addr.is_unspecified or addr in allowed_addresses:
                observed.add((addr.version, port))
    families = {4, 6}
    if not {(family, port) for family in families for port in expected} <= observed:
        raise ValueError("private Entry missing expected dual-stack nginx listener")


def entry_owned_allows(rows, port, addr=None):
    if port not in WEB_PORTS or (port == 443) != (addr is not None):
        raise ValueError("invalid private Entry rollback scope")
    matches = [rule for _, rule in entry_rules(rows) if rule.exact_allow(port, addr)]
    if len(matches) != len({rule.family for rule in matches}):
        raise ValueError("ambiguous private Entry rollback rules")
    return len(matches)


def assert_entry_web_closed(rows, port):
    if port not in WEB_PORTS or any(rule.covers(port) and rule.action in {"ALLOW", "LIMIT"}
                                    for _, rule in entry_rules(rows)):
        raise ValueError("private Entry web approvals could not be reconciled")


if __name__ == "__main__":
    try:
        mode = sys.argv[1]
        rows = sys.stdin.read()
        if mode == "listeners":
            public_ssh(rows, {int(p) for p in sys.argv[3:]})
        elif mode == "legacy":
            audit(rows, "legacy", int(sys.argv[2]))
        elif mode == "entry-owned-allow":
            addr = ipaddress.ip_address(sys.argv[3]) if len(sys.argv) == 4 else None
            print(entry_owned_allows(rows, int(sys.argv[2]), addr))
        elif mode == "entry-web-closed":
            assert_entry_web_closed(rows, int(sys.argv[2]))
        elif mode == "entry" and sys.argv[2] in {"before", "fenced", "pre80", "web80", "pre443", "web443"}:
            audit_private_entry(rows, sys.argv[2], int(sys.argv[3]), os.environ.get("WM_EXIT_SOCKET_ROWS", ""),
                                tuple(map(int, sys.argv[4:])), os.environ.get("SSH_CONNECTION", ""),
                                os.environ.get("WM_PRIVATE_ENTRY_DNS_IPS", ""))
        elif mode == "rules" and sys.argv[2] in {"before", "final", "fenced", "web80", "web443"}:
            audit(rows, sys.argv[2], int(sys.argv[3]), os.environ.get("WM_EXIT_SOCKET_ROWS", ""),
                  tuple(map(int, sys.argv[4:])), os.environ.get("SSH_CONNECTION", ""))
        else:
            raise ValueError("unknown audit mode")
    except (ValueError, IndexError) as err:
        print(f"Exit firewall check: {err}", file=sys.stderr)
        sys.exit(1)
