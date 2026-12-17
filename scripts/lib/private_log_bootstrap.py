"""Install confined log support and verify the stock 3X-UI runtime."""
import argparse
from contextlib import closing
import json
import os
import sqlite3
import stat
from pathlib import Path

from xray_response import extract_template
from xray_template import normalize_log_policy, validate_log_policy

LOG_DIR = Path("/var/log/wavemesh-node")
SINK = LOG_DIR / "xray-error.log"
DROPIN = Path("/etc/systemd/system/x-ui.service.d/91-wavemesh-private-log.conf")
ROTATION = Path("/etc/logrotate.d/wavemesh-node-xray")
UNIT = b'[Service]\nEnvironment="XUI_LOG_FOLDER=/var/log/wavemesh-node"\nUMask=0077\n'
RULE = b"""/var/log/wavemesh-node/xray-error.log {
    daily
    rotate 7
    maxage 7
    maxsize 5M
    ifempty
    compress
    copytruncate
    su root root
}
"""


def custody(path, mode, directory=False):
    st = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if (not kind(st.st_mode) or st.st_uid or st.st_gid or
            stat.S_IMODE(st.st_mode) != mode or (not directory and st.st_nlink != 1)):
        raise ValueError("unexpected file custody")
    return st


def owned_directory(path, mode):
    try:
        # Restrictive process umasks are expected. Open a freshly created
        # directory without following symlinks before applying its exact mode.
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    else:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)
    custody(path, mode, directory=True)


def owned_file(path, data, check_bytes=True):
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    custody(path, 0o600)
    if check_bytes and path.read_bytes() != data:
        raise ValueError("existing file differs from installer policy")


def prepare():
    for parent in (LOG_DIR.parent, DROPIN.parent.parent, ROTATION.parent):
        if parent.resolve(strict=True) != parent:
            raise ValueError("unexpected parent path")
    owned_directory(LOG_DIR, 0o700)
    owned_directory(DROPIN.parent, 0o755)
    owned_file(SINK, b"", check_bytes=False)
    owned_file(ROTATION, RULE)
    owned_file(DROPIN, UNIT)


def snapshot(reply):
    envelope = reply["obj"]
    if isinstance(envelope, str):
        envelope = json.loads(envelope)
    url = envelope["outboundTestUrl"]
    if not isinstance(url, str) or not url.startswith("https://") or len(url) > 2048:
        raise ValueError("unexpected Xray test URL")
    return extract_template(reply), url


def candidate(reply):
    original, url = snapshot(reply)
    prepared = normalize_log_policy(original)
    validate_log_policy(prepared)
    return prepared, url


def read_db(db, *, require_empty=False):
    with closing(sqlite3.connect(Path(db).resolve(strict=True).as_uri() + "?mode=ro", uri=True)) as conn:
        if require_empty and conn.execute("SELECT COUNT(*) FROM inbounds").fetchone() != (0,):
            raise ValueError("existing inbounds prevent bootstrap")
        rows = conn.execute("SELECT value FROM settings WHERE key=?", ("xrayTemplateConfig",)).fetchall()
    if len(rows) != 1:
        raise ValueError("stored Xray template unavailable")
    return json.loads(rows[0][0])


def config_identity(pid, home, proc=Path("/proc")):
    home = home.resolve(strict=True)
    process = proc / str(pid)
    path = home / "bin/config.json"
    binary = (process / "exe").resolve(strict=True)
    if binary != home / "x-ui" or b"XUI_LOG_FOLDER=/var/log/wavemesh-node" not in (
            process / "environ").read_bytes().split(b"\0"):
        raise ValueError("unexpected panel process")
    matches = []
    children = set()
    # A Go worker thread may spawn Xray: Linux lists that child under the
    # spawning task, while the child's PPid is the process's thread-group ID.
    for task in (process / "task").glob("[0-9]*/children"):
        try:
            children.update(int(item) for item in task.read_text().split())
        except FileNotFoundError:
            continue
    for child_pid in sorted(children):
        child = proc / str(child_pid)
        try:
            exe = (child / "exe").resolve(strict=True)
            if exe.parent != home / "bin" or not exe.name.startswith("xray"):
                continue
            fields = dict(v.split(":", 1) for v in (child / "status").read_text().splitlines() if ":" in v)
            if (int(fields["PPid"]) != pid or
                fields["Uid"].split() != ["0"] * 4 or fields["Gid"].split() != ["0"] * 4 or
                (child / "cwd").resolve(strict=True) != home or
                not {b"bin/config.json", os.fsencode(path)}.intersection((child / "cmdline").read_bytes().split(b"\0"))):
                raise ValueError("unexpected Xray child identity")
            matches.append(child)
        except FileNotFoundError:
            continue
    if len(matches) != 1:
        raise ValueError("expected one running Xray child")
    custody(path, 0o600)
    sink = custody(SINK, 0o600)
    for fd in (matches[0] / "fd").iterdir():
        try:
            st = fd.stat()
        except FileNotFoundError:
            continue
        if (st.st_dev, st.st_ino) == (sink.st_dev, sink.st_ino):
            return json.loads(path.read_text(encoding="utf-8"))["log"]
    raise ValueError("Xray did not open the private error log")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("prepare", "payload", "empty", "verify", "verify-template", "compare"))
    parser.add_argument("params", nargs="*")
    args = parser.parse_args()
    if args.mode == "prepare":
        prepare()
    elif args.mode == "empty":
        db, = args.params
        with closing(sqlite3.connect(Path(db).resolve(strict=True).as_uri() + "?mode=ro", uri=True)) as conn:
            if conn.execute("SELECT COUNT(*) FROM inbounds").fetchone() != (0,):
                raise ValueError("existing inbounds prevent bootstrap")
    elif args.mode == "payload":
        from urllib.parse import urlencode
        reply, = args.params
        template, url = candidate(json.loads(Path(reply).read_text(encoding="utf-8")))
        print(urlencode({"xraySetting": json.dumps(template), "outboundTestUrl": url}))
    elif args.mode == "compare":
        before, after = (json.loads(Path(arg).read_text(encoding="utf-8")) for arg in args.params)
        if candidate(before) != snapshot(after):
            raise ValueError("unexpected template or probe URL change")
    else:
        reply, db, home, pid = args.params
        payload = json.loads(Path(reply).read_text(encoding="utf-8"))
        effective = payload if args.mode == "verify-template" else snapshot(payload)[0]
        validate_log_policy(effective)
        if read_db(db) != effective or config_identity(int(pid), Path(home)) != effective["log"]:
            raise ValueError("stored, effective and running log policy differ")
        custody(LOG_DIR, 0o700, directory=True)
        for path, data in ((DROPIN, UNIT), (ROTATION, RULE)):
            custody(path, 0o600)
            if path.read_bytes() != data:
                raise ValueError("log support drift")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError, sqlite3.Error):
        raise SystemExit("Private Xray log bootstrap: custody, data or runtime verification failed")
