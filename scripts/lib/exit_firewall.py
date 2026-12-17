#!/usr/bin/env python3
"""Read-only admission of the UFW inventory and sockets on a new private Exit."""
import ipaddress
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


def audit_private_entry(rows, phase, panel, sockets="", ssh_ports=(), session="", published=""):
    """Audit the ordered IPv4/v6 input ACL of a fresh Entry."""
    allowed_addresses = {ipaddress.ip_address(line) for line in published.splitlines() if line}
    if not any(addr.version == 4 for addr in allowed_addresses):
        raise ValueError("private Entry does not have a verified IPv4 address")
    opened = set()
    https_first = {}
    http_first = {}
    normalized = []
    for line in rows.splitlines():
        if not line.lstrip().startswith("["):
            normalized.append(line)
            continue
        row = RULE.fullmatch(line.strip().split(" #", 1)[0].rstrip())
        if row is None:
            raise ValueError("unrecognized private Entry UFW rule")
        dest, action, direction, source = row.groups()
        target = FAMILY_MARK.sub("", dest)
        qualified = re.fullmatch(r"([^ ]+) (443/tcp)", target)
        https = target == "443/tcp" or qualified is not None
        family = 6 if FAMILY_MARK.search(dest) or FAMILY_MARK.search(source) else 4
        if direction == "IN" and target == "80/tcp":
            if action in {"ALLOW", "LIMIT"} and phase in {"before", "fenced", "pre80"}:
                raise ValueError("private Entry HTTP opened before the safe temporary vhost")
            if FAMILY_MARK.sub("", source) == "Anywhere":
                http_first.setdefault(family, action)
        if https and direction == "IN":
            network = ipaddress.ip_network(qualified[1], strict=False) if qualified else None
            for addr in allowed_addresses:
                if addr.version == family and (network is None or addr in network):
                    https_first.setdefault(addr, (action, network, FAMILY_MARK.sub("", source)))
        if https and action in {"ALLOW", "LIMIT"} and direction == "IN":
            if phase != "web443":
                raise ValueError("private Entry HTTPS opened before web443")
            if qualified is None or action != "ALLOW" or FAMILY_MARK.sub("", source) != "Anywhere":
                raise ValueError("private Entry HTTPS must target an exact DNS address")
            network = ipaddress.ip_network(qualified[1], strict=True)
            addr = network.network_address
            if (network.prefixlen != network.max_prefixlen or addr not in allowed_addresses or
                    bool(FAMILY_MARK.search(dest) or FAMILY_MARK.search(source)) != (addr.version == 6) or
                    addr in opened):
                raise ValueError("unexpected private Entry HTTPS target")
            opened.add(addr)
            line = line.replace(qualified[1] + " ", "", 1)
        normalized.append(line)
    if phase in {"before", "fenced", "pre80", "web80", "pre443"} and any(
            action in {"DENY", "REJECT"} for action, _, _ in https_first.values()):
        raise ValueError("existing HTTPS deny would shadow exact destination opening")
    if phase == "web443":
        if opened != allowed_addresses:
            raise ValueError("not all approved private Entry HTTPS targets are open")
        for addr in allowed_addresses:
            required = ("ALLOW", ipaddress.ip_network(addr), "Anywhere")
            if https_first.get(addr) != required:
                raise ValueError("an earlier HTTPS rule shadows the approved destination")
    if phase in {"before", "fenced", "pre80"} and any(
            action in {"DENY", "REJECT"} for action in http_first.values()):
        raise ValueError("existing HTTP deny would shadow the ACME opening")
    if phase in {"web80", "pre443", "web443"} and http_first != {4: "ALLOW", 6: "ALLOW"}:
        raise ValueError("HTTP is not effectively open in both families after admission")
    mode = "before" if phase == "before" else "fenced" if phase in {"fenced", "pre80"} else "web80"
    canonical = "\n".join(normalized)
    audit(canonical, mode, panel, sockets, ssh_ports, session)
    inventory = list(rules(canonical))
    if phase != "before":
        for family in (4, 6):
            for port in (panel, 2096):
                first = next((item for item in inventory
                              if item[0] == family and item[1] == port and item[3] == "IN"), None)
                if first is None or first[2] != "DENY" or first[4] != "Anywhere":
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


if __name__ == "__main__":
    try:
        mode = sys.argv[1]
        rows = sys.stdin.read()
        if mode == "listeners":
            public_ssh(rows, {int(p) for p in sys.argv[3:]})
        elif mode == "legacy":
            audit(rows, "legacy", int(sys.argv[2]))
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
