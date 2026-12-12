"""Validated Roscom DEFAULT publisher. Public data only; atomic current/LKG."""
import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile
import time

from geo_validate import fields, validate_geo
from incy_routing import SOURCE_PATH, source_origin

LISTS = ("DirectSites", "DirectIp", "ProxySites", "ProxyIp", "BlockSites", "BlockIp")
GEO = ("geoip", "geosite")
BASELINE = Path(__file__).with_name("roscom-default-v1.json")


def require(ok, code):
    if not ok:
        raise ValueError(code)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def get(host, path, limit):
    # HTTPSConnection ignores environment proxy credentials; no redirects.
    conn = http.client.HTTPSConnection(host, timeout=20)
    try:
        conn.request("GET", path, headers={"User-Agent": "WaveMesh-Node-INCY/1"})
        response = conn.getresponse()
        require(response.status == 200, "UPSTREAM_HTTP_REJECTED")
        length = response.getheader("Content-Length")
        require(length is None or 0 < int(length) <= limit, "UPSTREAM_LENGTH")
        data = response.read(limit + 1)
        require(0 < len(data) <= limit and (length is None or len(data) == int(length)), "UPSTREAM_SIZE")
        return data
    finally:
        conn.close()


def snapshot(kind, fetch):
    repo = "hydraponique/roscomvpn-" + kind
    obj = json.loads(fetch("api.github.com", "/repos/" + repo + "/commits/HEAD", 2**20))
    sha, date = obj["sha"], obj["commit"]["committer"]["date"]
    require(isinstance(sha, str) and re.fullmatch("[a-f0-9]{40}", sha), "UPSTREAM_REVISION")
    stamp = int(datetime.strptime(date, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    require(0 < stamp <= time.time() + 300, "UPSTREAM_TIME")
    return "/" + repo + "/" + sha + "/", {"sha": sha, "date": date, "timestamp": stamp}


def decode_geo(kind, data):
    result = {}
    for _, group in fields(data):
        entries = []
        for field, raw in fields(group):
            if field == 1:
                name = raw.decode().lower()
            else:
                item = dict(fields(raw))
                entries.append(ipaddress.ip_network((ipaddress.ip_address(item[1]), item.get(2, 0)))
                               if kind == "geoip" else (item.get(1, 0), item[2].decode()))
        result[kind + ":" + name] = entries
    return result


def domain_matches(host, record):
    mode, value = record
    if mode == 0:
        return value in host
    if mode == 1:
        return re.search(value, host) is not None
    return host == value or (mode == 2 and host.endswith("." + value))


def controls(profile, files):
    validate_geo(profile, files)
    geo = {kind: decode_geo(kind, data) for kind, data in files.items()}
    def route(value, kind):
        for action in ("Block", "Proxy", "Direct"):
            for ref in profile[action + ("Ip" if kind == "geoip" else "Sites")]:
                for item in geo[kind][ref.lower()]:
                    if ((value in item) if kind == "geoip" else domain_matches(value, item)):
                        return action.upper()
        return "PROXY"
    for host, expected in (("ya.ru", "DIRECT"), ("2ip.ru", "DIRECT"), ("github.com", "PROXY"),
                           ("self.events.data.microsoft.com", "BLOCK"), ("ads.twitch.tv", "PROXY")):
        require(route(host, "geosite") == expected, "DOMAIN_CONTROL")
    for ip, expected in (("192.168.1.1", "DIRECT"), ("77.88.8.8", "DIRECT"), ("8.8.8.8", "PROXY")):
        require(route(ipaddress.ip_address(ip), "geoip") == expected, "IP_CONTROL")


def atomic(path, data):
    require(not path.is_symlink(), "UNEXPECTED_FILE_LINK")
    fd, name = tempfile.mkstemp(dir=path.parent)
    temp = Path(name)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            os.fchmod(out.fileno(), 0o644)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)
        sync_directory(path.parent)
    finally:
        temp.unlink(missing_ok=True)


def directory(path):
    require(not path.is_symlink(), "UNEXPECTED_DIRECTORY_LINK")
    if not path.exists():
        path.mkdir(mode=0o755)
        path.chmod(0o755)
        sync_directory(path.parent)
    require(path.is_dir(), "PUBLIC_DIRECTORY")


def sync_directory(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def refresh(public, origin, fetch=get, check=None):
    # Caller holds the publication lock. No secrets, panel, access or DB input.
    source_origin(origin + SOURCE_PATH)
    require(public.is_dir() and not public.is_symlink(), "PUBLIC_DIRECTORY")
    pointer = public / "current"
    old_target = os.readlink(pointer) if pointer.is_symlink() else None
    require(old_target is not None or not pointer.exists(), "UNTRACKED_CURRENT")
    old = prior = None
    if old_target is not None:
        require(re.fullmatch(r"revisions/[a-f0-9]{64}", old_target), "CURRENT_LINK")
        old = (pointer / "incy.json").read_bytes()
        prior = json.loads((pointer / "manifest.json").read_bytes())
        require(digest(old) == prior["profileSha256"], "LKG_DIGEST")

    refs = {}
    raw_host = "raw.githubusercontent.com"
    base, refs["routing"] = snapshot("routing", fetch)
    profile = json.loads(fetch(raw_host, base + "INCY/DEFAULT.JSON", 65536))
    baseline = json.loads(BASELINE.read_bytes())
    mutable = set(LISTS) | {"LastUpdated", "Geoipurl", "Geositeurl"}
    require(set(profile) == set(baseline) and {k: v for k, v in profile.items() if k not in mutable}
            == {k: v for k, v in baseline.items() if k not in mutable}, "POLICY_OR_DNS_CHANGE")
    require(isinstance(profile["LastUpdated"], str) and re.fullmatch(r"[0-9]{1,12}", profile["LastUpdated"]), "SOURCE_VERSION")
    source_version = int(profile["LastUpdated"])
    require(0 < int(baseline["LastUpdated"]) <= source_version <= time.time() + 300, "SOURCE_VERSION")
    for name in LISTS:
        prefix = "geoip:" if name.endswith("Ip") else "geosite:"
        require(isinstance(profile[name], list) and all(isinstance(x, str) and
                re.fullmatch(prefix + r"[a-z0-9][a-z0-9._-]{0,127}", x) for x in profile[name]), "UNSUPPORTED_RULE")
    files = {}
    version = max(source_version, refs["routing"]["timestamp"])
    for kind in GEO:
        base, refs[kind] = snapshot(kind, fetch)
        checksum = fetch(raw_host, base + "release/" + kind + ".dat.sha256", 512).decode("ascii").split()
        require(checksum and re.fullmatch(r"[a-fA-F0-9]{64}", checksum[0]), "ASSET_CHECKSUM_FORMAT")
        files[kind] = fetch(raw_host, base + "release/" + kind + ".dat", 32 * 1024**2)
        require(digest(files[kind]) == checksum[0].lower(), "ASSET_CHECKSUM")
        profile[kind.capitalize() + "url"] = origin + "/images/wm-incy/assets/" + digest(files[kind]) + "/" + kind + ".dat"
        version = max(version, refs[kind]["timestamp"])
    profile["LastUpdated"] = str(version)
    require(len(encode(profile)) < 6000, "PROFILE_SIZE")
    controls(profile, files)
    body = encode(profile)
    if prior:
        require(source_version >= prior["sourceVersion"], "SOURCE_ROLLBACK")
        for kind, rev in refs.items():
            prev = prior["revisions"][kind]
            require(rev == prev or rev["timestamp"] > prev["timestamp"], "REVISION_ROLLBACK")
        require(old == body or version > int(json.loads(old)["LastUpdated"]), "VERSION_CONFLICT")
    if old == body:
        return {"result": "unchanged", "profileSha256": digest(body), "version": version}

    # All untrusted parsing/controls finish before making any new data visible.
    for parent in (public / "assets", public / "revisions"):
        directory(parent)
    for kind, blob in files.items():
        dest = public / "assets" / digest(blob)
        directory(dest)
        file = dest / (kind + ".dat")
        if not file.exists():
            atomic(file, blob)
        require(not file.is_symlink() and file.read_bytes() == blob, "IMMUTABLE_ASSET_CONFLICT")
        if check:
            check("assets/" + digest(blob) + "/" + kind + ".dat", blob)
    target = "revisions/" + digest(body)
    release = public / target
    directory(release)
    manifest = {"schemaVersion": 1, "policyVersion": "roscom-default-v1", "sourceVersion": source_version,
                "profileSha256": digest(body), "assets": {k: digest(v) for k, v in files.items()}, "revisions": refs}
    for name, value in (("incy.json", body), ("manifest.json", encode(manifest))):
        path = release / name
        if not path.exists():
            atomic(path, value)
        require(not path.is_symlink() and path.read_bytes() == value, "IMMUTABLE_RELEASE_CONFLICT")
    temporary = public / ".current-new"
    require(not temporary.exists() and not temporary.is_symlink(), "PUBLICATION_RECONCILE_REQUIRED")
    temporary.symlink_to(target, target_is_directory=True)
    os.replace(temporary, pointer)
    sync_directory(public)
    try:
        if check:
            check("current/incy.json", body)
    except Exception:
        if old_target:
            temporary.symlink_to(old_target, target_is_directory=True)
            os.replace(temporary, pointer)
        else:
            pointer.unlink()
        sync_directory(public)
        raise
    return {"result": "published", "version": version, "profileSha256": digest(body), "controls": 8}


def verify_source(source, fetch=get):
    from urllib.parse import urlsplit
    origin = source_origin(source)
    host = urlsplit(origin).hostname
    body = fetch(host, SOURCE_PATH, 65536)
    manifest = json.loads(fetch(host, SOURCE_PATH.replace("incy.json", "manifest.json"), 65536))
    require(digest(body) == manifest["profileSha256"] and manifest["policyVersion"] == "roscom-default-v1", "PUBLISHED_MANIFEST")
    profile = json.loads(body)
    baseline = json.loads(BASELINE.read_bytes())
    stamp = profile.get("LastUpdated")
    require(isinstance(stamp, str) and re.fullmatch(r"[0-9]{1,12}", stamp)
            and int(baseline["LastUpdated"]) <= int(stamp) <= time.time() + 300, "PUBLISHED_VERSION")
    mutable = set(LISTS) | {"LastUpdated", "Geoipurl", "Geositeurl"}
    require(set(profile) == set(baseline) and {k:v for k,v in profile.items() if k not in mutable}
            == {k:v for k,v in baseline.items() if k not in mutable}, "PUBLISHED_POLICY_OR_DNS")
    files = {}
    for kind in GEO:
        value = profile[kind.capitalize() + "url"]
        pin = manifest["assets"][kind]
        require(isinstance(pin, str) and re.fullmatch("[a-f0-9]{64}", pin), "PUBLISHED_PIN")
        path = "/images/wm-incy/assets/" + pin + "/" + kind + ".dat"
        require(value == origin + path, "PUBLISHED_ASSET_ORIGIN")
        files[kind] = fetch(host, path, 32 * 1024**2)
        require(digest(files[kind]) == pin, "PUBLISHED_ASSET_HASH")
    controls(profile, files)
    return {"result":"verified", "profileSha256":digest(body)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--config", type=Path)
    group.add_argument("--source")
    a = p.parse_args()
    try:
        if a.source:
            print(json.dumps(verify_source(a.source)))
            return 0
        import fcntl
        cfg = json.loads(a.config.read_bytes())
        origin = source_origin(cfg["source_url"])
        public = Path(cfg["public_dir"])
        with (Path(cfg["state_dir"]) / "publisher.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            def served(rel, data):
                from urllib.parse import urlsplit
                require(get(urlsplit(origin).hostname, "/images/wm-incy/" + rel, len(data) + 1) == data, "HTTPS_READBACK")
            print(json.dumps(refresh(public, origin, check=served)))
        return 0
    except Exception:
        # Network exceptions may contain URLs. Fixed diagnostics only.
        print("INCY_REFRESH_REJECTED_LKG_RETAINED")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
