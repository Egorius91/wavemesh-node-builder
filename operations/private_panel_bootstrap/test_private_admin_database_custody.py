"""Portable contract/refusal tests only; native POSIX custody is NOT proven."""
import importlib.util
from pathlib import Path
import pickle
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch,Mock

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('private_database_custody_contract',HERE/'private_admin_database_custody.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
OP='a'*64
REF=dict(device=10,inode=20)


def metadata(**changes):
    values=dict(st_dev=10,st_ino=20,st_mode=stat.S_IFREG|0o600,st_uid=0,st_gid=0,st_nlink=1,st_size=4096)
    values.update(changes);return SimpleNamespace(**values)


class DatabaseContractTests(unittest.TestCase):
    def test_exact_private_main_and_empty_sidecar_metadata_accept(self):
        self.assertEqual(m.private_file(metadata(),main=True),REF)
        self.assertEqual(m.private_file(metadata(st_size=0),main=False),REF)

    def test_world_group_modes_foreign_owner_and_multiple_links_refuse(self):
        for changes in (dict(st_mode=stat.S_IFREG|0o666),dict(st_mode=stat.S_IFREG|0o640),dict(st_uid=1000),
                        dict(st_gid=1000),dict(st_nlink=2),dict(st_nlink=True),dict(st_uid=False)):
            with self.subTest(changes=changes),self.assertRaises(m.DatabaseCustodyStop):
                m.private_file(metadata(**changes),main=True)

    def test_symlink_directory_and_device_are_not_database_files(self):
        for kind in (stat.S_IFLNK,stat.S_IFDIR,stat.S_IFCHR,stat.S_IFIFO):
            with self.subTest(kind=kind),self.assertRaises(m.DatabaseCustodyStop):
                m.private_file(metadata(st_mode=kind|0o600),main=True)

    def test_main_requires_header_sized_nonempty_bounded_file(self):
        for size in (0,99,-1,m.MAX_BYTES+1,True):
            with self.subTest(size=size),self.assertRaises(m.DatabaseCustodyStop):
                m.private_file(metadata(st_size=size),main=True)

    def test_private_parent_requires_root_and_exact_0700_directory(self):
        self.assertEqual(m.private_directory(metadata(st_mode=stat.S_IFDIR|0o700)),REF)
        for changes in (dict(st_mode=stat.S_IFDIR|0o755),dict(st_mode=stat.S_IFDIR|0o777),
                        dict(st_mode=stat.S_IFLNK|0o700),dict(st_uid=1000),dict(st_gid=False)):
            with self.subTest(changes=changes),self.assertRaises(m.DatabaseCustodyStop):
                m.private_directory(metadata(**changes))

    def test_saved_reference_is_strict_metadata_and_never_permission(self):
        self.assertEqual(m.inode_reference(REF),REF)
        for value in ({},dict(device=True,inode=20),dict(device=10,inode=0),dict(device=10,inode=-1),
                      dict(device=10,inode=20,admitted=True),dict(device='10',inode=20),None):
            with self.subTest(value=value),self.assertRaises(m.DatabaseCustodyStop):m.inode_reference(value)

    def test_replaced_main_or_parent_inode_refuses(self):
        for info in (metadata(st_dev=11),metadata(st_ino=21)):
            with self.assertRaisesRegex(m.DatabaseCustodyStop,'ORIGINAL_DATABASE_INODE_REQUIRED'):m.same_identity(info,REF)

    def test_layout_accepts_only_main_and_the_three_sqlite_sidecars(self):
        self.assertEqual(m.layout(['x-ui.db']),frozenset(['x-ui.db']))
        self.assertEqual(m.layout(sorted(m.NAMES)),m.NAMES)

    def test_foreign_backup_temp_secret_file_or_missing_main_refuses(self):
        for names in ([],['x-ui.db-wal'],['x-ui.db','.x-ui-backup-old'],['x-ui.db','admin.json'],
                      ['x-ui.db','x-ui.db.tmp'],['x-ui.db','x-ui.db'],['x-ui.db',True],{'x-ui.db':True}):
            with self.subTest(names=names),self.assertRaises(m.DatabaseCustodyStop):m.layout(names)

    def test_paths_are_fixed_to_mode_and_operation(self):
        self.assertEqual(str(m.database_parent('edis-component',OP)),'/etc/x-ui')
        self.assertEqual(str(m.database_parent('synthetic-offline',OP)),'/tmp/wm-edis-private-seed-'+OP+'/database')
        for mode,operation in [('production',OP),('synthetic-offline','a'*63),('edis-component','A'*64),('edis-component',True)]:
            with self.subTest(mode=mode),self.assertRaises(m.DatabaseCustodyStop):m.database_parent(mode,operation)

    def test_uri_defaults_to_existing_read_only_without_immutable(self):
        self.assertEqual(m.existing_uri('/etc/x-ui/x-ui.db'),'file:///etc/x-ui/x-ui.db?mode=ro')
        self.assertEqual(m.existing_uri('/etc/x-ui/x-ui.db',writable=True),'file:///etc/x-ui/x-ui.db?mode=rw')
        self.assertNotIn('immutable',m.existing_uri('/etc/x-ui/x-ui.db'))
        with self.assertRaises(m.DatabaseCustodyStop):m.existing_uri('/etc/x-ui/x-ui.db',writable=1)

    def test_uri_encodes_query_and_fragment_characters_in_parent(self):
        self.assertEqual(m.existing_uri('/tmp/synthetic ?#/x-ui.db'),
                         'file:///tmp/synthetic%20%3F%23/x-ui.db?mode=ro')

    def test_uri_rejects_alias_traversal_relative_or_other_database(self):
        for path in ('etc/x-ui/x-ui.db','//etc/x-ui/x-ui.db','/etc//x-ui/x-ui.db','/etc/x-ui/../x-ui.db',
                     '/etc/./x-ui/x-ui.db','/etc/x-ui/foreign.db','C:\\x-ui.db','/etc/x-ui/x-ui.db\0'):
            with self.subTest(path=path),self.assertRaises(m.DatabaseCustodyStop):m.existing_uri(path)

    def test_database_list_requires_exact_main_and_no_attached_database(self):
        m.database_list([(0,'main','/etc/x-ui/x-ui.db')],'/etc/x-ui/x-ui.db')
        for rows in ([],[(False,'main','/etc/x-ui/x-ui.db')],[(0,'main','/tmp/x-ui.db')],
                     [(0,'main','/etc/x-ui/x-ui.db'),(2,'other','/tmp/x-ui.db')],[(0,'temp','/etc/x-ui/x-ui.db')]):
            with self.subTest(rows=rows),self.assertRaises(m.DatabaseCustodyStop):m.database_list(rows,'/etc/x-ui/x-ui.db')

    def test_constructor_default_refuses_before_native_access(self):
        with patch.object(Path,'lstat',side_effect=AssertionError('unexpected filesystem')):
            with self.assertRaisesRegex(m.DatabaseCustodyStop,'INCLUDING_OWNER_ADMISSION_REQUIRED'):
                m.DatabaseCustody(None,REF,REF)

    def test_windows_and_nonroot_refuse_before_flow_or_filesystem_access(self):
        with patch.object(m.sys,'platform','win32'):
            with self.assertRaisesRegex(m.DatabaseCustodyStop,'LINUX_ROOT_ONLY'):
                m.DatabaseCustody(None,REF,REF,including_owner_admission=True)
        with patch.object(m.sys,'platform','linux'),patch.object(m.os,'geteuid',return_value=1000,create=True):
            with self.assertRaisesRegex(m.DatabaseCustodyStop,'LINUX_ROOT_ONLY'):
                m.DatabaseCustody(None,REF,REF,including_owner_admission=True)

    def test_saved_object_cannot_reconstitute_live_custody(self):
        value=object.__new__(m.DatabaseCustody)
        with self.assertRaises(TypeError):pickle.dumps(value)

    def test_close_only_owned_descriptors_and_is_idempotent(self):
        value=object.__new__(m.DatabaseCustody)
        value.owner_pid=m.os.getpid();value.closed=False;value.files={'x-ui.db':(30,REF)}
        value.directory_fd=31;value.directory_opened_identity=dict(device=10,inode=21)
        with patch.object(m.os,'fstat',side_effect=[metadata(),metadata(st_ino=21)]),patch.object(m.os,'close') as close:
            value.close();value.close()
        self.assertEqual(close.call_args_list,[unittest.mock.call(30),unittest.mock.call(31)])
        self.assertTrue(value.closed)

    def test_reused_descriptor_is_never_closed_as_our_database(self):
        value=object.__new__(m.DatabaseCustody)
        value.owner_pid=m.os.getpid();value.closed=False;value.files={'x-ui.db':(30,REF)}
        value.directory_fd=None
        with patch.object(m.os,'fstat',return_value=metadata(st_ino=999)),patch.object(m.os,'close') as close:
            with self.assertRaises(m.DatabaseCustodyStop):value.close()
            close.assert_not_called()
        self.assertIn('x-ui.db',value.files);self.assertFalse(value.closed)

    def test_forked_or_foreign_process_cannot_close_original_handles(self):
        value=object.__new__(m.DatabaseCustody);value.closed=False;value.owner_pid=m.os.getpid()+1
        with patch.object(m.os,'close') as close:
            with self.assertRaisesRegex(m.DatabaseCustodyStop,'ORIGINAL_DATABASE_OWNER_PROCESS_REQUIRED'):value.close()
            close.assert_not_called()

    def test_constructor_file_race_keeps_actual_open_descriptor_for_safe_close(self):
        value=object.__new__(m.DatabaseCustody)
        value.owner_pid=m.os.getpid();value.closed=False;value.directory_fd=None;value.files={}
        value.expected_database=REF
        # The path changed between stat and open. Reject it, while remembering
        # the descriptor we really opened rather than leaking it on refusal.
        with patch.object(m.os,'O_NOFOLLOW',getattr(m.os,'O_NOFOLLOW',0x20000),create=True),\
                patch.object(m.os,'stat',return_value=metadata()),patch.object(m.os,'open',return_value=30),\
                patch.object(m.os,'fstat',return_value=metadata(st_ino=21)),patch.object(m.os,'close') as close:
            with self.assertRaises(m.DatabaseCustodyStop):value._bind_file('x-ui.db')
            self.assertEqual(value.files['x-ui.db'],(30,dict(device=10,inode=21)))
            value.close();close.assert_called_once_with(30)

    def test_new_sidecar_is_not_silently_adopted_and_original_handles_remain(self):
        value=object.__new__(m.DatabaseCustody)
        value._guard=Mock();value._check_ancestors=Mock();value.directory_fd=30;value.expected_directory=REF
        value.parent=Mock();value.parent.lstat.return_value=metadata(st_mode=stat.S_IFDIR|0o700)
        value.names=frozenset(['x-ui.db']);value.files={'x-ui.db':(31,REF)}
        with patch.object(m.os,'fstat',return_value=metadata(st_mode=stat.S_IFDIR|0o700)),\
                patch.object(m.os,'listdir',return_value=['x-ui.db','x-ui.db-shm']),patch.object(m.os,'close') as close:
            with self.assertRaisesRegex(m.DatabaseCustodyStop,'DATABASE_SIDECAR_LIFECYCLE_REQUIRES_RECONCILIATION'):value.check()
            close.assert_not_called()
        self.assertEqual(value.names,frozenset(['x-ui.db']));self.assertEqual(value.files,{'x-ui.db':(31,REF)})

    def test_each_observation_rechecks_ancestors_before_issuing_uri(self):
        value=object.__new__(m.DatabaseCustody);value._guard=Mock()
        value._check_ancestors=Mock(side_effect=m.DatabaseCustodyStop('ANCESTOR_CHANGED'))
        with patch.object(m.os,'fstat',side_effect=AssertionError('unexpected descriptor access')):
            with self.assertRaisesRegex(m.DatabaseCustodyStop,'ANCESTOR_CHANGED'):value.check()
        value._guard.assert_called_once_with();value._check_ancestors.assert_called_once_with()


if __name__=='__main__':unittest.main(verbosity=2)
