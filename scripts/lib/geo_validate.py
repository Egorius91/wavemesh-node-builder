"""Strict local reader for the Roscom GeoIPList and GeoSiteList protobuf subset."""
import ipaddress
import re


class GeoError(ValueError):
    """Fixed diagnostic codes only, no untrusted rule text."""


def _varint(data, pos):
    value = 0
    for shift in range(0, 64, 7):
        if pos >= len(data):
            raise GeoError("truncated varint")
        byte = data[pos]
        pos += 1
        if shift == 63 and byte > 1:
            raise GeoError("varint overflow")
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise GeoError("varint overflow")


def fields(data):
    pos = 0
    while pos < len(data):
        tag, pos = _varint(data, pos)
        number, wire = divmod(tag, 8)
        if not 1 <= number < 2**29 or wire not in (0, 2):
            raise GeoError("invalid wire field")
        value, pos = _varint(data, pos)
        if wire == 2:
            end = pos + value
            if end > len(data):
                raise GeoError("truncated message")
            value = data[pos:end]
            pos = end
        yield number, value


_CATEGORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_LABEL = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")


def _entry(data, kind):
    if not isinstance(data, bytes) or len(data) > 8192:
        raise GeoError("invalid entry")
    pair = {}
    for key, value in fields(data):
        if key not in (1, 2) or key in pair:
            raise GeoError("unsupported or duplicate entry field")
        pair[key] = value
    if kind == "geoip":
        packed, prefix = pair.get(1), pair.get(2, 0)
        if not isinstance(packed, bytes) or len(packed) not in (4, 16) or not isinstance(prefix, int):
            raise GeoError("invalid IP")
        try:
            ipaddress.ip_network((ipaddress.ip_address(packed), prefix), strict=True)
        except ValueError as exc:
            raise GeoError("invalid CIDR") from exc
        return

    mode, raw = pair.get(1, 0), pair.get(2)
    if mode not in (0, 1, 2, 3) or not isinstance(raw, bytes):
        raise GeoError("invalid domain type")
    try:
        text = raw.decode("utf-8")
    except UnicodeError as exc:
        raise GeoError("invalid UTF-8") from exc
    if not text or not text.isprintable() or text != text.strip():
        raise GeoError("invalid domain text")
    if mode in (2, 3):
        if len(text) > 253 or not all(_LABEL.fullmatch(s) for s in text.split(".")):
            raise GeoError("invalid domain")
    elif mode == 1:
        # Syntax only. Never match an upstream expression against input here.
        try:
            re.compile(text)
        except (re.error, OverflowError, RecursionError, ValueError) as exc:
            raise GeoError("invalid regex") from exc


def categories(kind, data):
    counts = {}
    for field, group in fields(data):
        if field != 1 or not isinstance(group, bytes):
            raise GeoError("invalid list")
        name, count = None, 0
        for key, value in fields(group):
            if key == 1 and name is None and isinstance(value, bytes):
                if len(value) > 128 or not value.isascii() or not _CATEGORY.fullmatch(value.decode()):
                    raise GeoError("invalid category")
                name = value.decode().lower()
            elif key == 2:
                _entry(value, kind)
                count += 1
            else:
                raise GeoError("unsupported or duplicate category field")
        if not name or not count or name in counts:
            raise GeoError("empty or duplicate category")
        counts[name] = count
    if not counts:
        raise GeoError("empty database")
    return counts


def validate_geo(profile, files):
    inventory = {kind: categories(kind, files[kind]) for kind in ("geoip", "geosite")}
    for action in ("Direct", "Proxy", "Block"):
        for suffix, expected in (("Ip", "geoip"), ("Sites", "geosite")):
            for rule in profile[action + suffix]:
                prefix, sep, name = rule.strip().lower().partition(":")
                if prefix.strip() not in inventory:
                    continue
                if rule != rule.strip() or prefix != expected or not sep or not _CATEGORY.fullmatch(name):
                    raise GeoError("invalid category reference")
                if name not in inventory[expected]:
                    raise GeoError("missing " + expected + " category")
    return inventory
