"""Actual SQLite/WAL integration on exclusively synthetic owned files.

No panel binary, Linux custody claim, real credential, SSH or service operation.
File URI modes are exercised here as prerequisites for the future native owner.
"""
import importlib.util
from pathlib import Path
import sqlite3
import unittest
import uuid

ROOT=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('private_seed_wal_contract',ROOT/'private_admin_sqlite.py')
seed=importlib.util.module_from_spec(spec);spec.loader.exec_module(seed)
OP='a'*64
PROTOCOL=dict(schema=1,operationSha256=OP,username='wm-edis-'+'A'*22,bcrypt='$2a$10$'+'A'*53)


class LostCommitReply:
    def __init__(self,original):self.original=original
    def __getattr__(self,name):return getattr(self.original,name)
    def commit(self):
        self.original.commit()
        raise sqlite3.OperationalError('SYNTHETIC_REPLY_LOST_AFTER_COMMIT')


class FileWalSeedTests(unittest.TestCase):
    def setUp(self):
        self.root=ROOT/('synthetic-wal-'+uuid.uuid4().hex)
        self.root.mkdir();self.connections=[];self.path=self.root/'x-ui.db'
        self.addCleanup(self.cleanup_owned)
        self.writer=self.keep(sqlite3.connect(self.path,isolation_level=None))
        self.assertEqual(self.writer.execute('PRAGMA journal_mode=WAL').fetchone(),('wal',))
        self.writer.execute('PRAGMA wal_autocheckpoint=0')
        self.writer.execute('CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT,password TEXT,login_epoch INTEGER DEFAULT 0)')
        self.assertEqual(self.writer.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone(),(0,0,0))

    def keep(self,connection):self.connections.append(connection);return connection

    def reader(self,path=None,*,immutable=False,mode='ro'):
        # immutable=True occurs only in the negative oracle below. It must not
        # be used by the future operator: it can hide committed WAL contents.
        uri=(self.path if path is None else path).as_uri()+'?mode='+mode
        if immutable:uri+='&immutable=1'
        connection=self.keep(sqlite3.connect(uri,uri=True,isolation_level=None,timeout=0.1))
        if mode=='ro':connection.execute('PRAGMA query_only=ON')
        return connection

    def seed_original(self):
        return seed.seed(self.writer,PROTOCOL,OP,allow_write=True)

    def assert_original_read_only(self,connection):
        self.assertEqual(seed.seed(connection,PROTOCOL,OP),
            dict(status='ORIGINAL_PRIVATE_ADMIN_MATCHED_READ_ONLY',mutations=0,credentialGeneration=0))

    def cleanup_owned(self):
        for connection in reversed(self.connections):connection.close()
        self.assertEqual(self.root.resolve().parent,ROOT.resolve())
        self.assertTrue(self.root.name.startswith('synthetic-wal-'))
        self.assertFalse(self.root.is_symlink())
        allowed={'x-ui.db','x-ui.db-wal','x-ui.db-shm','x-ui.db-journal'}
        children=list(self.root.iterdir());self.assertTrue({p.name for p in children}<=allowed)
        for path in children:
            self.assertEqual(path.parent,self.root);self.assertFalse(path.is_symlink());self.assertTrue(path.is_file())
            path.unlink()
        self.root.rmdir()

    def test_read_only_file_observes_fresh_schema(self):
        result=seed.seed(self.reader(),PROTOCOL,OP)
        self.assertEqual(result,dict(status='EMPTY_FRESH_USERS_READ_ONLY',mutations=0,credentialGeneration=0))

    def test_committed_uncheckpointed_wal_is_visible_to_new_read_only_connection(self):
        self.assertEqual(self.seed_original()['mutations'],1)
        self.assertGreater((self.root/'x-ui.db-wal').stat().st_size,32)
        self.assert_original_read_only(self.reader())
        self.assertEqual(self.writer.total_changes,1)

    def test_immutable_negative_oracle_hides_committed_user_and_is_unsuitable(self):
        self.seed_original()
        wrong=seed.seed(self.reader(immutable=True),PROTOCOL,OP)
        self.assertEqual(wrong['status'],'EMPTY_FRESH_USERS_READ_ONLY')
        self.assert_original_read_only(self.reader())

    def test_explicit_read_only_connection_cannot_seed(self):
        connection=self.reader()
        with self.assertRaises(seed.SeedStop):seed.seed(connection,PROTOCOL,OP,allow_write=True)
        self.assertFalse(connection.in_transaction)
        self.assertEqual(self.writer.execute('SELECT COUNT(*) FROM users').fetchone(),(0,))

    def test_missing_ro_and_rw_files_are_never_created(self):
        absent=self.root/'must-not-be-created.db'
        for mode in ('ro','rw'):
            with self.subTest(mode=mode),self.assertRaises(sqlite3.OperationalError):self.reader(absent,mode=mode)
            self.assertFalse(absent.exists())

    def test_existing_rw_seed_then_read_only_reconciliation_has_one_user(self):
        connection=self.reader(mode='rw')
        result=seed.seed(connection,PROTOCOL,OP,allow_write=True)
        self.assertEqual(result['status'],'PRIVATE_ADMIN_COMMITTED')
        self.assert_original_read_only(self.reader())
        self.assertEqual(self.writer.execute('SELECT id,login_epoch FROM users').fetchall(),[(1,0)])

    def test_uncheckpointed_foreign_user_or_deleted_history_is_not_fresh(self):
        self.writer.execute('INSERT INTO users(username,password,login_epoch) VALUES (?,?,0)',('synthetic-foreign','synthetic-verifier'))
        with self.assertRaises(seed.SeedStop):seed.seed(self.reader(),PROTOCOL,OP)
        self.writer.execute('DELETE FROM users')
        with self.assertRaisesRegex(seed.SeedStop,'PRIOR_USER_HISTORY_REFUSED'):seed.seed(self.reader(),PROTOCOL,OP)

    def test_commit_reply_loss_retains_original_connection_and_reconciles_wal(self):
        original=LostCommitReply(self.writer)
        with self.assertRaises(seed.SeedUnknownCommit):seed.seed(original,PROTOCOL,OP,allow_write=True)
        self.assertEqual(self.writer.execute('SELECT COUNT(*) FROM users').fetchone(),(1,))
        self.assertFalse(self.writer.in_transaction)
        self.assert_original_read_only(self.reader())
        self.assertEqual(self.writer.total_changes,1)
        # Do not retry INSERT, close the original early, or infer its outcome
        # merely from the raised exception. The original remains retained.


if __name__=='__main__':unittest.main(verbosity=2)
