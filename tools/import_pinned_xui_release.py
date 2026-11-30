#!/usr/bin/env python3
"""Validate and stage a pinned, local amd64 release. Never run binaries or services."""
import argparse
import gzip
import hashlib
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import sys
import tarfile
import tempfile

MAX_ARCHIVE = 256 * 1024 * 1024
MAX_MEMBER = 256 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024
MAX_MEMBERS = 64
PANEL = 'x-ui/x-ui'
CORE = 'x-ui/bin/xray-linux-amd64'
HEX = re.compile(r'[0-9a-f]{64}')


def need(value):
    if not value:
        raise ValueError('PINNED_XUI_RELEASE_REFUSED')


def pins(*values):
    need(all(isinstance(v, str) and HEX.fullmatch(v) for v in values))


def digest(stream):
    h = hashlib.sha256()
    for block in iter(lambda: stream.read(128 * 1024), b''):
        h.update(block)
    return h.hexdigest()


def validate_archive(stream, archive_sha, panel_sha, core_sha):
    """No extraction until all bytes, member paths/types/bounds and both binaries pass."""
    pins(archive_sha, panel_sha, core_sha)
    stream.seek(0, 2)
    need(0 < stream.tell() <= MAX_ARCHIVE)
    stream.seek(0)
    need(digest(stream) == archive_sha)
    stream.seek(0)
    rows, names, found, total = [], set(), {}, 0
    # Inspect plain USTAR headers before tarfile can process extension payloads.
    # This pinned format needs no PAX/GNU sparse/long-name records.
    with gzip.GzipFile(fileobj=stream, mode='rb') as archive:
        while True:
            header = archive.read(512)
            need(len(header) == 512)
            if header == bytes(512):
                need(archive.read(512) == bytes(512))
                tail = archive.read(65537)
                need(len(tail) <= 65536 and not tail.strip(b'\0'))
                break
            member = tarfile.TarInfo.frombuf(header, 'utf-8', 'strict')
            need(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE))
            need(len(rows) < MAX_MEMBERS)
            name = member.name.rstrip('/') if member.isdir() else member.name
            path = PurePosixPath(name)
            need(name and name == path.as_posix() and not path.is_absolute()
                 and not any(p in ('', '.', '..') for p in name.split('/'))
                 and '\\' not in name and ':' not in name and not any(ord(c) < 32 or ord(c) == 127 for c in name)
                 and path.parts[0] == 'x-ui' and name not in names)
            need(member.isdir() or member.isreg())
            need(0 <= member.size <= MAX_MEMBER and (member.isreg() or member.size == 0))
            names.add(name)
            total += member.size
            need(total <= MAX_TOTAL)
            row = dict(name=name, directory=member.isdir(), size=member.size)
            if member.isreg():
                need(name != 'x-ui')
                h, remaining = hashlib.sha256(), member.size
                while remaining:
                    block = archive.read(min(128 * 1024, remaining))
                    need(bool(block))
                    h.update(block)
                    remaining -= len(block)
                row['sha256'] = h.hexdigest()
                if name in (PANEL, CORE):
                    found[name] = row['sha256']
            rows.append(row)
            padding = (-member.size) % 512
            need(len(archive.read(padding)) == padding)
    need(found == {PANEL: panel_sha, CORE: core_sha})
    # A file may not also be an ancestor directory of another member.
    files = {r['name'] for r in rows if not r['directory']}
    need(all(not any(p.as_posix() in files for p in PurePosixPath(r['name']).parents) for r in rows))
    return rows


def extract_validated(stream, destination, rows):
    """New private destination only; do not import modes/owners or follow archive links."""
    need(not destination.exists())
    destination.mkdir(mode=0o700)
    os.chmod(destination, 0o700)
    expected = {r['name']: r for r in rows}
    stream.seek(0)
    seen = set()
    with tarfile.open(fileobj=stream, mode='r|gz') as archive:
        for member in archive:
            name = member.name.rstrip('/') if member.isdir() else member.name
            row = expected.get(name)
            need(row is not None and name not in seen and member.isdir() == row['directory']
                 and (member.isdir() or member.isreg()) and member.size == row['size'])
            seen.add(name)
            target = destination.joinpath(*PurePosixPath(name).parts)
            need(target.resolve().is_relative_to(destination.resolve()))
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if member.isdir():
                target.mkdir(exist_ok=True, mode=0o700)
                os.chmod(target, 0o700)
            else:
                with archive.extractfile(member) as content, target.open('xb') as output:
                    os.chmod(target, 0o600)
                    shutil.copyfileobj(content, output, length=128 * 1024)
                    output.flush()
                    os.fsync(output.fileno())
                with target.open('rb') as output:
                    need(digest(output) == row['sha256'])
    need(seen == set(expected))


def stage(archive, archive_sha, panel_sha, core_sha):
    pins(archive_sha, panel_sha, core_sha)
    need(platform.system() == 'Linux' and platform.machine() in ('x86_64', 'amd64') and os.geteuid() == 0)
    need(archive.is_absolute() and not archive.is_symlink())
    fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW)
    work = None
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == info.st_gid == 0
             and not info.st_mode & 0o022 and 0 < info.st_size <= MAX_ARCHIVE)
        work = Path(tempfile.mkdtemp(prefix='wavemesh-pinned-xui.')).resolve()
        os.chmod(work, 0o700)
        snapshot = work / 'release.tar.gz'
        with os.fdopen(fd, 'rb', closefd=False) as source, snapshot.open('xb') as output:
            os.chmod(snapshot, 0o600)
            remaining = info.st_size
            while remaining:
                block = source.read(min(128 * 1024, remaining))
                need(bool(block))
                output.write(block)
                remaining -= len(block)
            need(not source.read(1))
            output.flush()
            os.fsync(output.fileno())
        after = os.fstat(fd)
        need((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns) ==
             (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns))
        with snapshot.open('rb') as source:
            rows = validate_archive(source, archive_sha, panel_sha, core_sha)
            extract_validated(source, work / 'extract', rows)
        return str(work / 'extract') + '|wavemesh-pinned-' + archive_sha[:16]
    except BaseException:
        if work is not None:
            need(work.parent == Path(tempfile.gettempdir()).resolve() and work.name.startswith('wavemesh-pinned-xui.'))
            shutil.rmtree(work)
        raise
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('archive', 'archive-sha256', 'panel-sha256', 'core-sha256'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    try:
        print(stage(Path(args.archive), args.archive_sha256, args.panel_sha256, args.core_sha256))
        return 0
    except Exception:
        print('PINNED_XUI_RELEASE_REFUSED', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
