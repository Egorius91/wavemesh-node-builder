#!/usr/bin/env python3
"""Read-only admission of the UFW inventory and sockets on a new private Exit."""
import ipaddress
import os
import re
import sys

RULE = re.compile(r"^\[\s*\d+\]\s+(.+?)\s+(ALLOW|LIMIT|DENY|REJECT)\s+(IN|OUT|FWD)\s+(.+)$")
PORT = re.compile(r"^([0-9]+)/tcp$")
FAMILY_MARK = re.compile(r"\s+\(v6\)$")
WEB_PORTS = {80, 443}


def endpoint(value):
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdecimal():
        raise ValueError("unrecognized listen endpoint")
    host = host.strip("[]").split("%", 1)[0]
    if host == "*":
        return False, {4, 6}, int(port)
    address = ipaddress.ip_address(host)
    return address.is_loopback, {address.version}, int(port)


def public_ssh(rows, ssh_ports):
    found = set()
    for line in rows.splitlines():
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) < 6 or fields[0] not in ("tcp", "udp"):
            raise ValueError("unrecognized ss output")
        local, families, port = endpoint(fields[4])
        if local:
            continue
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
    if phase in ("final", "legacy"):
        required = {(f, p, "ALLOW") for f in (4, 6) for p in WEB_PORTS}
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


if __name__ == "__main__":
    try:
        mode = sys.argv[1]
        rows = sys.stdin.read()
        if mode == "listeners":
            public_ssh(rows, {int(p) for p in sys.argv[3:]})
        elif mode == "legacy":
            audit(rows, "legacy", int(sys.argv[2]))
        elif mode == "rules" and sys.argv[2] in {"before", "final"}:
            audit(rows, sys.argv[2], int(sys.argv[3]), os.environ.get("WM_EXIT_SOCKET_ROWS", ""),
                  tuple(map(int, sys.argv[4:])), os.environ.get("SSH_CONNECTION", ""))
        else:
            raise ValueError("unknown audit mode")
    except (ValueError, IndexError) as err:
        print(f"Exit firewall check: {err}", file=sys.stderr)
        sys.exit(1)
