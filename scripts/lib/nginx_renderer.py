#!/usr/bin/env python3
import hashlib
import argparse, ipaddress, json, re
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from route_presentation import route_is_public

PATH_RE=re.compile(r"^/(?!.*(?:\.\.|%2[fF]|\s)).{10,126}/$")
SUB_ID_RE=re.compile(r"^[A-Za-z0-9_-]{16,80}$")
STREAM_TIMEOUT_DIRECTIVES=[
    "    proxy_connect_timeout 10s;",
    "    proxy_send_timeout 300s;",
    "    proxy_read_timeout 300s;",
    "    send_timeout 300s;",
]
def validate_path(value):
    if not PATH_RE.fullmatch(value): raise ValueError(f"invalid managed path: {value}")
def normalize_path(value):
    value=str(value or "")
    if not value.startswith("/"): value="/"+value
    if not value.endswith("/"): value+="/"
    validate_path(value)
    return value
def configured_subscription_base(config):
    value=config.get("network",{}).get("subscription",{}).get("path","")
    if not value:
        return None
    value=normalize_path(value)
    if value.startswith("/sub/"):
        return None
    return value
def subscription_backend(config):
    item=config.get("network",{}).get("subscription",{})
    return item.get("backend") or item.get("mode") or "generated"
def client_subscription_paths(config):
    base=configured_subscription_base(config)
    result=[]
    for client in sorted(config.get("clients",[]),key=lambda x:x.get("id","")):
        sub_id=client.get("subscription_id","")
        if not client.get("enabled",True) or not SUB_ID_RE.fullmatch(sub_id): continue
        if base:
            path=base if not result else f"{base.rstrip('/')}/{sub_id}/"
        else:
            path=f"/sub/{sub_id}/"
        validate_path(path)
        result.append((client,sub_id,path))
    return result
def render_location(path,port,allowed_ips,stream_timeouts=False):
    validate_path(path); lines=[f"location {path} {{"]
    for address in allowed_ips: ipaddress.ip_address(address); lines.append(f"    allow {address};")
    if allowed_ips: lines += ["    deny all;",""]
    lines += [f"    proxy_pass http://127.0.0.1:{int(port)};","    proxy_http_version 1.1;","    proxy_set_header Host $host;","    proxy_set_header X-Forwarded-Proto https;","    proxy_set_header X-Forwarded-Host $host;","    proxy_set_header X-Forwarded-Port 443;","    proxy_redirect off;"]
    if stream_timeouts: lines += STREAM_TIMEOUT_DIRECTIVES
    lines += ["    proxy_buffering off;","    proxy_request_buffering off;","}"]
    return "\n".join(lines)
def render_native_alias(path,target,port):
    validate_path(path); target=normalize_path(target)
    return "\n".join([f"location {path} {{",f"    proxy_pass http://127.0.0.1:{int(port)}{target};","    proxy_http_version 1.1;","    proxy_set_header Host $host;","    proxy_set_header X-Forwarded-Proto https;","    proxy_set_header X-Forwarded-Host $host;","    proxy_set_header X-Forwarded-Port 443;","    proxy_redirect off;","    proxy_buffering off;","    proxy_request_buffering off;","}"])
def panel_log_prefixes(config):
    # Native UI and API share these two reader families. Keep local SSH/file
    # diagnostics; no HTTP ingress needs to proxy these sensitive readers.
    base = config.get("panel", {}).get("path")
    if not base:
        if config.get("node", {}).get("role") == "entry":
            raise ValueError("Entry panel path is required for log ingress confinement")
        return ()
    if not isinstance(base, str) or not re.fullmatch(r"/(?:[A-Za-z0-9_-]+/)+", base):
        raise ValueError("panel path must contain only literal nonempty path segments")
    return tuple(base + "panel/api/server/" + family + "/"
                 for family in ("logs", "xraylogs"))

def render_private_exit(config, additional_native_path, native_alias, additional_native_port):
    if any(v is not None for v in (additional_native_path, native_alias, additional_native_port)):
        raise ValueError("private Exit does not publish managed subscription routes")
    panel = config["panel"]
    panel_prefix = panel["path"]
    # Reuse the native panel's literal-segment validation.
    panel_log_prefixes(config)
    reserved = (panel_prefix, "/.well-known/", "/sub/")
    private_ports = {80, 443, 2096, int(panel["listen_port"]),
                     int(config.get("network", {}).get("subscription", {}).get("local_port", 2096))}
    seen = set()
    blocks = []
    for peer in sorted(config.get("relay_peers", []), key=lambda x: x["id"]):
        if not peer.get("enabled", True):
            continue
        inbound = peer["inbound"]
        path = inbound["public_path"]
        port = int(inbound["local_port"])
        if (not re.fullmatch(r"/relay/[A-Za-z0-9]{18}/", path)
                or path in seen
                or any(path.startswith(prefix) or prefix.startswith(path) for prefix in reserved)):
            raise ValueError("private Exit relay path overlaps a reserved or invalid path")
        if not 1024 <= port <= 65535 or port in private_ports:
            raise ValueError("private Exit relay cannot proxy a private or invalid port")
        seen.add(path)
        blocks.append(render_location(path, port, peer.get("allowed_entry_ips", []), stream_timeouts=True))
    return "access_log off;\nerror_log /dev/null;\n" + "\n\n".join(blocks) + ("\n" if blocks else "")


def assert_private_entry_path(panel, candidate):
    if not isinstance(candidate, str) or not re.fullmatch(r"/(?:[A-Za-z0-9_-]+/)+", candidate):
        raise ValueError("private Entry public routes must have literal path segments")
    if candidate.startswith(panel) or panel.startswith(candidate):
        raise ValueError("public route overlaps the private Entry panel path")
    if panel.startswith("/.well-known/"):
        raise ValueError("private Entry panel overlaps ACME")


def render(config,additional_native_path=None,native_alias=None,additional_native_port=None):
    panel = config.get("panel", {})
    role = config.get("node", {}).get("role")
    private_entry = panel.get("public_ingress") is False and role == "entry"
    if panel.get("public_ingress") is False and not private_entry:
        if role != "exit":
            raise ValueError("private panel ingress policy is defined only for Entry and Exit")
        return render_private_exit(config, additional_native_path, native_alias, additional_native_port)

    sub_port = config.get("network", {}).get("subscription", {}).get("local_port", 2096)
    used_ports = {}

    def assert_proxy_port(port, *, subscription=False, role=None):
        if not private_entry:
            return
        if type(port) not in (int, str) or not re.fullmatch(r"[1-9][0-9]{0,4}", str(port)):
            raise ValueError("invalid private Entry upstream port")
        blocked = {62789, int(panel["listen_port"])}
        if not subscription:
            blocked.update((2096, int(sub_port)))
        if not 1024 <= int(port) <= 65535 or int(port) in blocked:
            raise ValueError("public route proxies a private or invalid upstream port")
        owner = "subscription" if subscription else role
        if used_ports.setdefault(int(port), owner) != owner:
            raise ValueError("public routes with different purposes share an upstream port")

    def checked_location(path, port, allowed_ips, *, stream_timeouts=False, subscription=False):
        assert_proxy_port(port, subscription=subscription, role=path)
        return render_location(path, port, allowed_ips, stream_timeouts=stream_timeouts)
    log_prefixes = panel_log_prefixes(config)
    subscription_path=configured_subscription_base(config)
    seen={config.get("panel",{}).get("path"),config.get("network",{}).get("xhttp",{}).get("path")}; blocks=[]
    subscription_paths=[]
    if subscription_backend(config)=="xui-native":
        if not subscription_path: raise ValueError("xui-native backend requires an opaque subscription path")
        if subscription_path in seen: raise ValueError(f"managed path collision: {subscription_path}")
        seen.add(subscription_path)
        location = checked_location(subscription_path,sub_port,[],subscription=True)
        if config["network"]["subscription"].get("edge_v1") is True:
            if not re.fullmatch(r"/[A-Za-z0-9_-]{10}/[A-Za-z0-9_-]{18}/", subscription_path):
                raise ValueError("Invalid managed subscription prefix")
            domain = config["server"]["domain"].lower()
            key = hashlib.sha256((domain + subscription_path.rstrip("/")).encode()).hexdigest()
            location = location.replace("    proxy_pass ", f"    add_header X-WM-Route {key} always;\n    proxy_pass ", 1)
        blocks.append(location)
    else:
        subscription_paths=client_subscription_paths(config)
        for client,sub_id,path in subscription_paths:
            if path in seen: raise ValueError(f"managed path collision: {path}")
            seen.add(path); blocks.append("\n".join([f"location = {path} {{","    root /var/www/wavemesh-sub/users;",f"    try_files /{sub_id}.txt =404;","    default_type text/plain;",'    add_header Cache-Control "no-store" always;','    add_header Profile-Title "base64:V2F2ZU1lc2hWUE4=" always;',"}"]))
        if subscription_path and not any(path == subscription_path for _,_,path in subscription_paths):
            seen.add(subscription_path)
    native_port=config.get("network",{}).get("subscription",{}).get("local_port",2096)
    if additional_native_path:
        additional_native_path=normalize_path(additional_native_path)
        if additional_native_path in seen: raise ValueError(f"managed path collision: {additional_native_path}")
        port=native_port if additional_native_port is None else int(additional_native_port)
        seen.add(additional_native_path); blocks.append(checked_location(additional_native_path,port,[],subscription=True))
    if native_alias:
        alias_from,alias_to=native_alias
        alias_from=normalize_path(alias_from); alias_to=normalize_path(alias_to)
        if alias_from in seen: raise ValueError(f"managed path collision: {alias_from}")
        assert_proxy_port(native_port,subscription=True)
        if private_entry:
            assert_private_entry_path(panel["path"], alias_to)
        seen.add(alias_from); blocks.append(render_native_alias(alias_from,alias_to,native_port))
    for peer in sorted(config.get("relay_peers",[]),key=lambda x:x["id"]):
        if not peer.get("enabled",True): continue
        inbound=peer["inbound"]; path=inbound["public_path"]
        if path in seen: raise ValueError(f"managed path collision: {path}")
        seen.add(path); blocks.append(checked_location(path,inbound["local_port"],peer.get("allowed_entry_ips",[]),stream_timeouts=True))
    for route in sorted(config.get("routes",[]),key=lambda x:(x.get("sort_order",0),x["id"])):
        if not route.get("enabled",True): continue
        kind=route.get("kind")
        if kind not in ("cascade","auto"): continue
        if not route_is_public(config,route,manual_default=kind=="cascade"): continue
        entry=route["entry"]; path=entry["public_path"]
        if path in seen: raise ValueError(f"managed path collision: {path}")
        seen.add(path); blocks.append(checked_location(path,entry["local_port"],[],stream_timeouts=True))
    # A longer managed prefix must never bypass the reserved log families.
    if any(isinstance(path, str) and path.startswith(prefix)
           for path in seen for prefix in log_prefixes):
        raise ValueError("managed path overlaps a reserved native log reader")
    denials = ["\n".join([f"location ^~ {prefix} {{", "    return 403;", "}"])
               for prefix in log_prefixes]
    if private_entry:
        panel_path = panel["path"]
        xhttp = config["network"]["xhttp"]
        if type(xhttp.get("port")) is not int or not 1 <= xhttp["port"] <= 65535:
            raise ValueError("private Entry XHTTP requires the configured integer port")
        assert_private_entry_path(panel_path, xhttp["path"])
        assert_proxy_port(xhttp["port"], role="base-xhttp")
        for path in seen:
            if path is not None and path != panel_path:
                assert_private_entry_path(panel_path, path)
                if path != xhttp["path"] and (path.startswith(xhttp["path"]) or xhttp["path"].startswith(path)):
                    raise ValueError("managed route overlaps the private Entry XHTTP path")
        denials += [f"location = {panel_path.rstrip('/')} {{ return 404; }}",
                    f"location ^~ {panel_path} {{ return 404; }}"]
    blocks = denials + blocks
    # This include is loaded at server scope. Request URIs can contain subIds,
    # and nginx upstream errors also copy the URI even with access logging off.
    privacy = "access_log off;\nerror_log /dev/null;\n"
    return privacy + "\n\n".join(blocks)+(chr(10) if blocks else "")
def main():
    p=argparse.ArgumentParser(); p.add_argument("--config",required=True); p.add_argument("--output",required=True); p.add_argument("--additional-native-path"); p.add_argument("--additional-native-port",type=int); p.add_argument("--native-alias-from"); p.add_argument("--native-alias-to"); a=p.parse_args()
    if a.additional_native_port is not None and not a.additional_native_path: p.error("--additional-native-port requires --additional-native-path")
    if bool(a.native_alias_from) != bool(a.native_alias_to): p.error("--native-alias-from and --native-alias-to must be used together")
    alias=(a.native_alias_from,a.native_alias_to) if a.native_alias_from else None
    Path(a.output).write_text(render(json.loads(Path(a.config).read_text(encoding="utf-8")),a.additional_native_path,alias,a.additional_native_port),encoding="utf-8")
if __name__=="__main__": main()
