#!/usr/bin/env python3
"""Fail-closed add-only admission for Exit peers; never log inventory contents."""
import argparse
import json
import os
import re
import tempfile
from pathlib import Path

from inbound_adapter import normalized
from transaction_state import _sync_directory, atomic_json

RELAY = re.compile(r"/relay/[A-Za-z0-9]{18}/")
LITERAL = re.compile(r"/(?:[A-Za-z0-9_.~-]+/)*[A-Za-z0-9_.~-]*")
ENTRY_ID = re.compile(r"[a-z0-9][a-z0-9-]{1,47}")
LIMIT = 16 * 1024 * 1024
ACME = r"^/\.well-known/acme-challenge/[A-Za-z0-9_-]+$"


def require(condition):
    if not condition:
        raise ValueError("unproven Exit peer inventory or collision")


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def read(path):
    with open(path, "rb") as stream:
        raw = stream.read(LIMIT + 1)
    require(len(raw) <= LIMIT)
    return raw.decode("utf-8")


def obj(value):
    if isinstance(value, str):
        value = decode(value)
    require(isinstance(value, dict))
    return value


def positive(value):
    require(type(value) is int and value > 0)
    return value


def port(value):
    if isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,4}", value):
        value = int(value)
    require(positive(value) <= 65535)
    return value


def literal(value):
    require(isinstance(value, str) and LITERAL.fullmatch(value) and
            not {".", ".."}.intersection(value.split("/")))
    return value


def overlap(a, b):
    a, b = a.rstrip("/"), b.rstrip("/")
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def actual_rows(value):
    require(isinstance(value, dict) and value.get("success") is True
            and isinstance(value.get("obj"), list))
    require(value.get("hasMore", False) is False and not value.get("nextCursor"))
    if "total" in value:
        require(type(value["total"]) is int and value["total"] == len(value["obj"]))
    rows = {}
    for item in value["obj"]:
        require(isinstance(item, dict))
        ident = positive(item["id"] if "id" in item else item.get("Id"))
        require(ident not in rows and item.get("Id", ident) == ident)
        names = {item.get("tag", ""), item.get("remark", "")}
        require(all(isinstance(x, str) for x in names) and any(names))
        declared = obj(item.get("streamSettings"))
        transport = declared.get("network")
        require(isinstance(transport, str) and transport)
        paths = []
        for field in ("xhttpSettings", "wsSettings", "httpupgradeSettings", "httpSettings"):
            if field in declared or field == transport + "Settings":
                part = obj(declared.get(field))
                p = part.get("path")
                if p is not None and p != "":
                    paths.append(literal(p))
                elif field == "xhttpSettings" and transport == "xhttp":
                    require(False)
        settings = obj(item.get("settings"))
        if item.get("protocol") in {"vless", "vmess", "trojan", "shadowsocks"}:
            require(isinstance(settings.get("clients"), list) and
                    all(isinstance(client, dict) for client in settings["clients"]))
        require(isinstance(item.get("protocol"), str) and type(item.get("enable")) is bool)
        rows[ident] = (names, port(item.get("port")), paths, settings, declared, item)
    return rows


def reserved(cfg, wanted, rows, entry):
    require(cfg.get("schema_version") == 2 and cfg["node"]["role"] == "exit")
    require(ENTRY_ID.fullmatch(entry) and wanted["tag"] == "wm-relay-" + entry)
    want_path = wanted["streamSettings"]["xhttpSettings"]["path"]
    require(isinstance(want_path, str) and RELAY.fullmatch(want_path))
    want_port = port(wanted["port"])
    require(22000 <= want_port <= 28999)
    net = cfg["network"]
    slots = [(cfg["panel"]["path"], cfg["panel"]["listen_port"]),
             (net["subscription"]["path"], net["subscription"]["local_port"]),
             (net["xhttp"]["path"], net["xhttp"]["port"])]
    ports = {port(net["http_port"]), port(net["public_port"])}
    seen_ids, seen_tags, seen_peer_ids = set(), set(), set()
    require(isinstance(cfg["relay_peers"], list) and isinstance(cfg["routes"], list))
    for peer in cfg["relay_peers"]:
        inbound = peer["inbound"]
        peer_id, tag = peer["id"], inbound["inbound_tag"]
        ident = positive(inbound["inbound_id"])
        require(ENTRY_ID.fullmatch(peer_id) and tag == "wm-relay-" + peer_id
                and ident not in seen_ids and tag not in seen_tags and peer_id not in seen_peer_ids
                and peer_id != entry and tag != wanted["tag"] and ident in rows
                and type(peer.get("enabled", True)) is bool)
        names, p, paths, _settings, _stream, item = rows[ident]
        require(({tag, "--!" + tag} & names) and p == port(inbound["local_port"])
                and inbound["public_path"] in paths and inbound["listen"] == "127.0.0.1"
                and item.get("listen") == "127.0.0.1")
        seen_ids.add(ident)
        seen_tags.add(tag)
        seen_peer_ids.add(peer_id)
        slots.append((inbound["public_path"], p))
    for route in cfg["routes"]:
        require(isinstance(route, dict) and route.get("kind") in {"direct", "cascade", "auto"})
        if route["kind"] != "direct" or "entry" in route:
            slots.append((route["entry"]["public_path"], route["entry"]["local_port"]))
    for p, n in slots:
        require(not overlap(literal(p), want_path))
        ports.add(port(n))
    require(want_port not in ports)
    aliases = {wanted["tag"], wanted["remark"]}
    for names, n, paths, *_ in rows.values():
        require(not aliases.intersection(names) and n != want_port
                and all(not overlap(p, want_path) for p in paths))


def socket_guard(data, n):
    for line in data.splitlines():
        fields = line.split()
        require(len(fields) >= 6 and fields[0] in {"tcp", "udp"} and
                fields[1] in {"LISTEN", "UNCONN"} and
                fields[2].isdigit() and fields[3].isdigit())
        host, sep, value = fields[4].rpartition(":")
        require(sep and host and port(value) != n)


# A bounded literal model of nginx -T. Reject unsupported location patterns
# rather than guess. Root catch-all and the exact stock ACME regex are allowed.
NGINX = re.compile(r'''#[^\n]*|"[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*'|[{};]|(?:\\.|[^ \t\r\n{};#"'\\])+''')


def nginx_guard(data, path, n):
    require(data.startswith("# configuration file "))
    stack, words, end, servers = [], [], 0, 0
    for m in NGINX.finditer(data):
        require(not data[end:m.start()].strip())
        end = m.end()
        word = m.group()
        if word.startswith("#"):
            continue
        if word == "{":
            require(words)
            if words[0] == "server":
                servers += 1
            if words[0] == "location":
                require(len(words) in (2, 3))
                mod, loc = ("", words[1]) if len(words) == 2 else tuple(words[1:])
                loc = loc.strip("\"'")
                if not (mod == "~" and loc == ACME):
                    require(mod in ("", "=", "^~"))
                    loc = literal(loc)
                    require(loc == "/" or not overlap(loc, path))
            stack.append(words[0])
            words = []
        elif word == ";":
            require(words)
            if words[0] == "listen":
                require(len(words) >= 2)
                bind = words[1].strip("\"'")
                require("$" not in bind and "\\" not in bind)
                tail = bind.rsplit(":", 1)[-1]
                if tail.isdecimal():
                    require(port(tail) != n)
                else:
                    require(bind.startswith("unix:") or bind.endswith("]") or ":" not in bind)
            if words[0] in {"proxy_pass", "grpc_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass"} or (
                words[0] == "server" and stack and stack[-1] == "upstream"
            ):
                require(len(words) >= 2)
                endpoint = words[1].strip("\"'")
                require("$" not in endpoint and "\\" not in endpoint)
                authority = endpoint.split("://", 1)[-1].split("/", 1)[0]
                if ":" in authority and not authority.endswith("]"):
                    p = authority.rsplit(":", 1)[1]
                    require(p.isdecimal() and port(p) != n)
            words = []
        elif word == "}":
            require(stack and not words)
            stack.pop()
        else:
            words.append(word)
    require(not stack and not words and servers and not data[end:].strip())


def strict_value(value):
    # JSON serialization retains distinctions Python equality loses (true/1,
    # integer/float) while ignoring object key order, not list order.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def stable(row):
    # Only stock traffic counters/views are excluded. Compare otherwise
    # unknown fields too; an unrecognized change must not look unchanged.
    _names, p, _paths, settings, stream, item = row
    metadata = {k: v for k, v in item.items() if k not in {
        "settings", "streamSettings", "port", "up", "down", "allTime",
        "clientStats", "client_stats",
    }}
    return p, strict_value(metadata), strict_value(settings), strict_value(stream)


def verify(wanted, before, after):
    require(before.keys() < after.keys() and len(after) == len(before) + 1)
    require(all(stable(before[k]) == stable(after[k]) for k in before))
    new_id, = after.keys() - before.keys()
    names, n, paths, settings, stream, item = after[new_id]
    require(wanted["tag"] in names or wanted["remark"] == item.get("remark"))
    actual = dict(item, tag=wanted["tag"], port=n)
    require(normalized(wanted) == normalized(actual) and item["enable"] is True)
    desired_clients = wanted["settings"]["clients"]
    require(len(settings["clients"]) == len(desired_clients))
    expected_stream = wanted["streamSettings"]
    require(expected_stream.get("network") == stream.get("network") == "xhttp"
            and expected_stream.get("security") == stream.get("security") == "none")
    # Stock 3X-UI v3.12.0 serializes model.Client.Flow as string + omitempty.
    # This exception belongs only to the newly added native Exit relay client.
    allow_omitted_flow = (
        len(desired_clients) == 1
        and wanted["tag"].startswith("wm-relay-")
        and wanted["remark"] == "--!" + wanted["tag"]
        and wanted["protocol"] == item["protocol"] == "vless"
        and expected_stream.get("network") == stream.get("network") == "xhttp"
        and expected_stream.get("security") == stream.get("security") == "none"
        and expected_stream.get("xhttpSettings", {}).get("mode") == "stream-one"
    )
    for new, desired in zip(settings["clients"], desired_clients):
        wanted_flow = desired.get("flow")
        require(type(wanted_flow) is str)
        if "flow" in new:
            require(type(new["flow"]) is str and new["flow"] == wanted_flow)
        else:
            require(allow_omitted_flow and wanted_flow == "")
        require(all(k in new and strict_value(new[k]) == strict_value(v)
                    for k, v in desired.items() if k != "flow"))
    return new_id


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    for cmd, args in (
        ("preflight", "config desired listing entry nginx sockets"),
        ("recheck", "config desired listing entry before sockets"),
        ("verify", "desired before listing"),
        ("fence", "directory"),
        ("publish-manifest", "source target"),
    ):
        p = sub.add_parser(cmd)
        for arg in args.split():
            p.add_argument(arg)
    a = parser.parse_args()
    try:
        if a.cmd == "fence":
            directory = Path(a.directory)
            marker = directory / "exit-peer.add-intent.json"
            require(not marker.exists() and not marker.is_symlink())
            atomic_json(marker, {"schema_version": 1, "state": "ADD_MAY_HAVE_BEEN_DISPATCHED"})
        elif a.cmd == "publish-manifest":
            target = Path(a.target)
            with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".relay-manifest-", delete=False) as f:
                temporary = Path(f.name)
                try:
                    os.chmod(temporary, 0o600)
                    f.write(read(a.source).encode("utf-8"))
                    f.flush()
                    os.fsync(f.fileno())
                    f.close()
                    os.link(temporary, target)
                    _sync_directory(target.parent)
                finally:
                    temporary.unlink(missing_ok=True)
        else:
            wanted, rows = decode(read(a.desired)), actual_rows(decode(read(a.listing)))
            if a.cmd == "verify":
                print(verify(wanted, actual_rows(decode(read(a.before))), rows))
                return
            reserved(decode(read(a.config)), wanted, rows, a.entry)
            socket_guard(read(a.sockets), port(wanted["port"]))
            if a.cmd == "preflight":
                nginx_guard(read(a.nginx), wanted["streamSettings"]["xhttpSettings"]["path"],
                            port(wanted["port"]))
            else:
                before = actual_rows(decode(read(a.before)))
                require(before.keys() == rows.keys() and
                        all(stable(before[k]) == stable(rows[k]) for k in before))
    except (OSError, ValueError, KeyError, TypeError, RecursionError, AttributeError):
        parser.exit(1, "Exit peer admission, inventory or read-back not verified.\n")


if __name__ == "__main__":
    main()
