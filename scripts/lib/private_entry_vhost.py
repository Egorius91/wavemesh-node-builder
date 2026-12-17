"""Validate the effective nginx config for this private Entry before reload/open."""
import json
from pathlib import Path
import re
import sys

from nginx_renderer import render


def parse_dump(text):
    blocks = {}
    current = None
    for line in text.splitlines(keepends=True):
        match = re.fullmatch(r"# configuration file (/[^:\n]+):\n", line)
        if match:
            name = Path(match[1])
            if name in blocks:
                raise ValueError("ambiguous nginx config dump")
            current = blocks[name] = []
        elif current is not None:
            current.append(line)
    return {path: "".join(lines).rstrip() for path, lines in blocks.items()}


def validate(dump, config, vhost, enabled, managed):
    if config["node"]["role"] != "entry" or config["panel"]["public_ingress"] is not False:
        raise ValueError("not a private Entry")
    parts = parse_dump(dump)
    if enabled not in parts or managed not in parts or vhost in parts:
        raise ValueError("effective canonical vhost or include is missing")
    if parts[enabled] != vhost.read_text(encoding="utf-8").rstrip():
        raise ValueError("effective private vhost differs from disk")
    expected = render(config).rstrip()
    if parts[managed] != expected or managed.read_text(encoding="utf-8").rstrip() != expected:
        raise ValueError("effective managed routes do not match configuration")
    if any(re.search(r"(?m)^[^#\n]*(?:\bserver\s*\{|\blisten\s+|\bproxy_pass\s+)", body)
           for path, body in parts.items() if path not in {enabled, managed}):
        raise ValueError("unexpected additional server or upstream")
    if re.findall(r"(?m)^\s*include\s+(\S+);", parts[enabled]) != [str(managed)]:
        raise ValueError("unexpected vhost include")


if __name__ == "__main__":
    try:
        config, vhost, enabled, managed = map(Path, sys.argv[1:])
        validate(sys.stdin.read(), json.loads(config.read_text(encoding="utf-8")), vhost, enabled, managed)
    except (OSError, KeyError, TypeError, ValueError):
        raise SystemExit("Private Entry effective nginx configuration rejected")
