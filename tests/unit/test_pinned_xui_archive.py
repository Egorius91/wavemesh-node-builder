"""Archive trust boundary on synthetic bytes; no installer, ELF, service or network."""
import gzip
import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('pinned_xui', ROOT / 'tools/import_pinned_xui_release.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
PANEL, CORE = b'synthetic panel never executed', b'synthetic core never executed'
sha = lambda b: hashlib.sha256(b).hexdigest()


def archive(extra=(), omit=()):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w:gz', format=tarfile.USTAR_FORMAT) as target:
        for name, content, kind in [(module.PANEL, PANEL, tarfile.REGTYPE), (module.CORE, CORE, tarfile.REGTYPE), *extra]:
            if name in omit:
                continue
            info = tarfile.TarInfo(name)
            info.type, info.size, info.mode, info.uid, info.gid = kind, len(content), 0o777, 1001, 1001
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                info.linkname = '/outside'
                info.size = 0
            target.addfile(info, io.BytesIO(content))
    return raw.getvalue()


class PinnedArchive(unittest.TestCase):
    def validate(self, raw, **changes):
        pins = dict(archive_sha=sha(raw), panel_sha=sha(PANEL), core_sha=sha(CORE))
        pins.update(changes)
        return module.validate_archive(io.BytesIO(raw), **pins)

    def test_valid_bytes_extract_without_executing_or_importing_owner(self):
        raw = archive()
        rows = self.validate(raw)
        with tempfile.TemporaryDirectory(prefix='.pinned-xui-test-', dir=ROOT) as folder:
            root = Path(folder).resolve()
            self.assertEqual(root.parent, ROOT.resolve())
            output = root / 'extract'
            module.extract_validated(io.BytesIO(raw), output, rows)
            self.assertEqual((output / module.PANEL).read_bytes(), PANEL)
            self.assertEqual((output / module.CORE).read_bytes(), CORE)
            # Verify the cleanup target stays in the explicitly owned test root.
            self.assertTrue(root.is_relative_to(ROOT.resolve()))

    def test_wrong_archive_pin(self):
        with self.assertRaises(ValueError): self.validate(archive(), archive_sha='0' * 64)

    def test_wrong_panel_or_core_pin(self):
        for name in ('panel_sha', 'core_sha'):
            with self.subTest(name=name), self.assertRaises(ValueError): self.validate(archive(), **{name:'0' * 64})

    def test_missing_binary(self):
        for name in (module.PANEL, module.CORE):
            with self.subTest(name=name), self.assertRaises(ValueError): self.validate(archive(omit=(name,)))

    def test_path_traversal_absolute_backslash_and_drive(self):
        for name in ('../escape', '/x-ui/escape', 'x-ui/../escape', 'x-ui\\escape', 'x-ui/C:escape', 'x-ui//escape'):
            with self.subTest(name=name), self.assertRaises(ValueError): self.validate(archive([(name,b'x',tarfile.REGTYPE)]))

    def test_links_specials_and_extensions(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.XHDTYPE, tarfile.GNUTYPE_SPARSE):
            raw = archive([('x-ui/extra',b'',kind)])
            with self.subTest(kind=kind), self.assertRaises(ValueError): self.validate(raw)

    def test_duplicate_binary_name(self):
        with self.assertRaises(ValueError): self.validate(archive([(module.PANEL,PANEL,tarfile.REGTYPE)]))

    def test_file_directory_collision(self):
        with self.assertRaises(ValueError): self.validate(archive([('x-ui/bin',b'x',tarfile.REGTYPE)]))

    def test_member_count_bound(self):
        with patch.object(module,'MAX_MEMBERS',1), self.assertRaises(ValueError): self.validate(archive())

    def test_compressed_size_bound(self):
        raw = archive()
        with patch.object(module,'MAX_ARCHIVE',len(raw)-1), self.assertRaises(ValueError): self.validate(raw)

    def test_single_member_size_bound(self):
        raw = archive()
        with patch.object(module,'MAX_MEMBER',len(PANEL)-1), self.assertRaises(ValueError): self.validate(raw)

    def test_uncompressed_total_bound(self):
        with patch.object(module,'MAX_TOTAL',len(PANEL)+len(CORE)-1), self.assertRaises(ValueError): self.validate(archive())

    def test_extension_size_rejected_before_payload_allocation(self):
        info=tarfile.TarInfo('x-ui/pax');info.type=tarfile.XHDTYPE;info.size=1 << 40
        raw=gzip.compress(info.tobuf(format=tarfile.GNU_FORMAT)+bytes(1024))
        with self.assertRaises(ValueError): self.validate(raw)

    def test_trailing_second_archive_refused(self):
        raw=archive(); second=gzip.compress(gzip.decompress(raw)*2)
        with self.assertRaises(ValueError): self.validate(second)


if __name__=='__main__': unittest.main(verbosity=2)
