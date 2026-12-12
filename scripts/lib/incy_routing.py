"""Opt-in, fresh-install INCY contract. No network or panel writes here."""
import ipaddress
import re
from urllib.parse import urlsplit

SOURCE_PATH = "/images/wm-incy/current/incy.json"
PANEL_SHA256 = "278d1ff2cb2db18863217c329b21a03abbaa0976700ec3696a84c67a067dbd89"


def source_origin(source):
    try:
        value = urlsplit(source)
        host = value.hostname or ""
        if (value.scheme != "https" or value.username or value.password or value.query or value.fragment
                or value.port not in (None, 443) or value.path != SOURCE_PATH
                or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", host)
                or "." not in host or ".." in host or host.endswith((".local", ".localhost"))
                or source != "https://" + host + SOURCE_PATH):
            raise ValueError("INCY_SOURCE_INVALID")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError("INCY_SOURCE_REQUIRES_DNS_HOST")
        return "https://" + host
    except (TypeError, AttributeError, ValueError):
        raise ValueError("INCY_SOURCE_INVALID") from None


def install_admission(role, source, publisher, domain, existing, pinned, panel_sha):
    if not source and not publisher:
        return False
    if (not source or role != "entry" or existing or not pinned or panel_sha != PANEL_SHA256):
        raise ValueError("INCY_REQUIRES_FRESH_ENTRY_AND_PINNED_3XUI_3_12_0")
    origin = source_origin(source)
    if publisher and origin != "https://" + domain:
        raise ValueError("INCY_PUBLISHER_MUST_OWN_INSTALL_DOMAIN")
    return True


def install_settings(current, config, source):
    if not source:
        return {}
    source_origin(source)
    sub = config.get("network", {}).get("subscription", {})
    if config.get("node", {}).get("role") != "entry" or sub.get("backend", sub.get("mode")) != "xui-native":
        raise ValueError("INCY_UNSUPPORTED_SUBSCRIPTION_NODE")
    if (current.get("subIncyEnableRouting") is not False or current.get("subIncyRoutingRules") != ""):
        raise ValueError("INCY_FRESH_PANEL_FIELDS_REQUIRED")
    return {"subIncyEnableRouting": True, "subIncyRoutingRules": source}


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--role", required=True)
    p.add_argument("--source", default="")
    p.add_argument("--publisher", choices=("true", "false"), default="false")
    p.add_argument("--domain", required=True)
    p.add_argument("--existing", choices=("true", "false"), default="false")
    p.add_argument("--pinned", choices=("true", "false"), default="false")
    p.add_argument("--panel-sha", default="")
    a = p.parse_args()
    try:
        install_admission(a.role, a.source, a.publisher == "true", a.domain,
                          a.existing == "true", a.pinned == "true", a.panel_sha)
    except ValueError as e:
        p.exit(2, str(e) + "\n")
