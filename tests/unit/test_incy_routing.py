"""Offline publisher/provisioning contracts; synthetic protobufs and no network."""
import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import incy_routing as routing
import native_subscription as native
import roscom_publisher as publisher

ORIGIN = "https://publisher.example.com"
SOURCE = ORIGIN + routing.SOURCE_PATH


def varint(n):
    out = bytearray()
    while n > 127:
        out.append((n & 127) | 128)
        n >>= 7
    return bytes(out) + bytes([n])


def field(key, value):
    return varint(key * 8 + 2) + varint(len(value)) + value


def geo(profile, kind, extra=False):
    names = {r.split(":")[1] for a in ("Direct", "Proxy", "Block") for r in profile[a + ("Ip" if kind == "geoip" else "Sites")]}
    result = b""
    for name in sorted(names):
        if kind == "geoip":
            addresses = [(b'\xc0\xa8\x00\x00', 16)] if name == "private" else [(b'\x4d\x58\x08\x08', 32)]
            if extra and name == "direct":
                addresses += [(b'\xc6\x33\x64\x01', 32)]
            records = [field(1, ip) + b'\x10' + varint(prefix) for ip, prefix in addresses]
        else:
            domains = {"whitelist": ["ya.ru", "2ip.ru"], "github": ["github.com"],
                       "win-spy": ["self.events.data.microsoft.com"], "twitch-ads": ["ads.twitch.tv"]}.get(name, ["unused-" + name + ".example.com"])
            records = [b'\x08\x03' + field(2, text.encode()) for text in domains]
        result += field(1, field(1, name.upper().encode()) + b"".join(field(2, r) for r in records))
    return result


class Upstream:
    def __init__(self, offset=100, bad=False, dns=False):
        self.profile = json.loads(publisher.BASELINE.read_bytes())
        self.stamp = int(self.profile['LastUpdated']) + offset
        self.profile['LastUpdated'] = str(self.stamp)
        if dns:
            self.profile['DomesticDNSIP'] = '1.1.1.1'
        self.blobs = {k: geo(self.profile, k, extra=offset > 100) for k in publisher.GEO}
        if bad:
            self.blobs['geoip'] = b'\x0a\xff'
        self.calls = []

    def fetch(self, host, path, limit):
        self.calls.append((host, path))
        kind = path.split('roscomvpn-')[1].split('/')[0]
        sha = hashlib.sha1((kind + str(self.stamp)).encode()).hexdigest()
        if host == 'api.github.com':
            assert path.endswith('/commits/HEAD')
            date = datetime.fromtimestamp(self.stamp, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
            return json.dumps({'sha':sha, 'commit':{'committer':{'date':date}}}).encode()
        assert host == 'raw.githubusercontent.com' and '/' + sha + '/' in path
        if kind == 'routing':
            return json.dumps(self.profile).encode()
        blob = self.blobs[kind]
        return publisher.digest(blob).encode() if path.endswith('.sha256') else blob


class IncyRoutingTests(unittest.TestCase):
    def config(self):
        value = json.loads((ROOT / 'tests/fixtures/config-entry-v2.json').read_bytes())
        value['network']['subscription'].update(mode='xui-native', backend='xui-native')
        return value

    def test_explicit_fresh_supported_install_only(self):
        admit = routing.install_admission
        self.assertFalse(admit('exit', '', False, 'entry.example.com', True, False, ''))
        self.assertTrue(admit('entry', SOURCE, False, 'entry.example.com', False, True, routing.PANEL_SHA256))
        for role, existing, pinned, sha in [('exit',False,True,routing.PANEL_SHA256),
                ('standalone',False,True,routing.PANEL_SHA256), ('entry',True,True,routing.PANEL_SHA256),
                ('entry',False,False,routing.PANEL_SHA256), ('entry',False,True,'0'*64)]:
            with self.assertRaises(ValueError):
                admit(role, SOURCE, False, 'entry.example.com', existing, pinned, sha)
        with self.assertRaises(ValueError):
            admit('entry', SOURCE, True, 'entry.example.com', False, True, routing.PANEL_SHA256)

    def test_source_has_no_credentials_mutable_upstream_or_implicit_host(self):
        for url in ['', SOURCE+'?token=synthetic', SOURCE+'#fragment', SOURCE.replace('https:', 'http:'),
                    SOURCE.replace('publisher.example.com','127.0.0.1'), SOURCE.replace('publisher.example.com','localhost'),
                    SOURCE.replace('https://','https://synthetic@'), 'https://raw.githubusercontent.com/owner/repo/main/profile.json']:
            with self.assertRaises(ValueError):
                routing.source_origin(url)

    def test_settings_only_explicit_install_changes_incy(self):
        cfg = self.config()
        current = {'subIncyEnableRouting':False, 'subIncyRoutingRules':'', 'subRoutingRules':'synthetic-happ', 'subEnableRouting':True}
        baseline = native.native_settings(current, cfg)
        actual = native.native_settings(current, cfg, SOURCE)
        self.assertEqual({k for k in actual if actual[k] != baseline[k]}, {'subIncyEnableRouting','subIncyRoutingRules'})
        self.assertEqual(actual['subIncyRoutingRules'], SOURCE)
        existing = dict(current, subIncyEnableRouting=True, subIncyRoutingRules='synthetic-existing-policy')
        self.assertEqual(native.native_settings(existing,cfg)['subIncyRoutingRules'], existing['subIncyRoutingRules'])
        with self.assertRaises(ValueError):
            native.native_settings(existing,cfg,SOURCE)
        for role in ('exit','standalone'):
            cfg['node']['role']=role
            with self.assertRaises(ValueError):native.native_settings(current,cfg,SOURCE)

    @unittest.skipUnless(os.name == 'posix', 'POSIX publication requires isolated Linux fixture')
    def test_interrupted_atomic_write_leaves_lkg_and_no_partial_file(self):
        with tempfile.TemporaryDirectory() as work:
            target = Path(work)/'incy.json'
            target.write_bytes(b'synthetic-existing')
            with patch.object(publisher.os, 'fsync', side_effect=OSError('synthetic disk failure')):
                with self.assertRaises(OSError):publisher.atomic(target,b'synthetic-candidate')
            self.assertEqual(target.read_bytes(),b'synthetic-existing')
            self.assertEqual(sorted(p.name for p in Path(work).iterdir()),['incy.json'])

    @unittest.skipUnless(os.name == 'posix', 'POSIX publication requires isolated Linux fixture')
    def test_a_b_corrupt_matching_hash_and_network_failure_keep_lkg(self):
        with tempfile.TemporaryDirectory() as work:
            public = Path(work)
            a = publisher.refresh(public, ORIGIN, Upstream().fetch)
            bsrc = Upstream(200)
            b = publisher.refresh(public, ORIGIN, bsrc.fetch)
            self.assertGreater(b['version'], a['version'])
            before = {str(p.relative_to(public)):publisher.digest(p.read_bytes()) for p in public.rglob('*') if p.is_file()}
            pointer = os.readlink(public/'current')
            for fetch in [Upstream(300,bad=True).fetch, Upstream(300,dns=True).fetch, Upstream(100).fetch,
                          lambda *args: (_ for _ in ()).throw(OSError('synthetic unavailable'))]:
                with self.assertRaises((ValueError,OSError)):
                    publisher.refresh(public,ORIGIN,fetch)
                self.assertEqual(os.readlink(public/'current'),pointer)
                self.assertEqual(before,{str(p.relative_to(public)):publisher.digest(p.read_bytes()) for p in public.rglob('*') if p.is_file()})
            self.assertEqual(publisher.refresh(public,ORIGIN,bsrc.fetch)['result'],'unchanged')

    @unittest.skipUnless(os.name == 'posix', 'POSIX publication requires isolated Linux fixture')
    def test_stable_first_party_source_and_https_failure_rollback(self):
        with tempfile.TemporaryDirectory() as work:
            public = Path(work)
            publisher.refresh(public,ORIGIN,Upstream().fetch)
            old = (public/'current/incy.json').read_bytes()
            def public_fetch(host,path,limit):
                self.assertEqual(host,'publisher.example.com')
                return (public/path.removeprefix('/images/wm-incy/')).read_bytes()
            self.assertEqual(publisher.verify_source(SOURCE,public_fetch)['profileSha256'],publisher.digest(old))
            def check(rel,body):
                if rel == 'current/incy.json':raise ValueError('SYNTHETIC_HTTPS_FAILURE')
            with self.assertRaises(ValueError):publisher.refresh(public,ORIGIN,Upstream(200).fetch,check)
            self.assertEqual((public/'current/incy.json').read_bytes(),old)
            self.assertEqual(publisher.verify_source(SOURCE,public_fetch)['profileSha256'],publisher.digest(old))
            self.assertEqual((public/'assets').stat().st_mode & 0o777,0o755)


if __name__ == '__main__':
    unittest.main()
