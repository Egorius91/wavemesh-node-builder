"""Synthetic Windows file/WAL transactions; native ownership is not simulated."""
import copy
import importlib.util
import os
from pathlib import Path
import pickle
import sqlite3
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch
import uuid

HERE=Path(__file__).resolve().parent
def load(name):
    spec=importlib.util.spec_from_file_location('seed_flow_test_'+name,HERE/(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
m=load('private_admin_seed_flow');j=load('private_admin_journal');core=load('private_admin_sqlite')
OP='a'*64;SOURCE='b'*64
PROTOCOL=dict(schema=1,operationSha256=OP,username='wm-edis-'+'A'*22,bcrypt='$2a$10$'+'A'*53)


class MemoryPrivate:
    def __init__(self):self.values={}
    def exists(self,name):return name in self.values
    def read(self,name):return copy.deepcopy(self.values[name])
    def write(self,name,value):
        if name in self.values:raise AssertionError('immutable')
        self.values[name]=copy.deepcopy(value)


class ConnectionProxy:
    def __init__(self,connection,*,lost_commit=False,failed_insert=False,commit_before_error=True):
        self.connection=connection;self.lost_commit=lost_commit;self.failed_insert=failed_insert
        self.commit_before_error=commit_before_error
    def __getattr__(self,name):return getattr(self.connection,name)
    def execute(self,sql,*arguments):
        if self.failed_insert and sql.startswith('INSERT INTO main.users'):
            raise sqlite3.OperationalError('SYNTHETIC_INSERT_REFUSED')
        return self.connection.execute(sql,*arguments)
    def commit(self):
        if self.lost_commit:
            if self.commit_before_error:self.connection.commit()
            raise sqlite3.OperationalError('SYNTHETIC_COMMIT_REPLY_LOST')
        return self.connection.commit()


class SyntheticFileOwner:
    """Real file SQL and real core, deliberately no native root/FD admission."""
    def __init__(self,test):
        self.test=test;self.owner_pid=os.getpid();self.path=test.path
        self.core=core;self._protocol=dict(PROTOCOL)
        self.journal=object.__new__(j.OperationJournal);self.journal.operation_sha=OP;self.journal.source_sha=SOURCE
        self.journal.private=MemoryPrivate()
        self.journal.write('database.intent.json',dict(schema=1,kind='INTENT',action='DATABASE_SEED',
            operationSha256=OP,sourceSha256=SOURCE))
        self.binding=m.row(self.journal,'connection',dict(
            ownerProcess=dict(pid=os.getpid(),bootId='12345678-1234-1234-1234-123456789abc',startTicks=456),
            connectionSha256='c'*64,directory=self.reference(test.root),database=self.reference(test.path)),
            self._capture_files(allow_new=True))
        self._guard=Mock()
    def reference(self,path):
        value=path.stat();return dict(device=value.st_dev,inode=value.st_ino)
    def _assert_owner(self):
        m.need(os.getpid()==self.owner_pid,'ORIGINAL_SQL_OWNER_PROCESS_REQUIRED')
    def _capture_files(self,**flags):
        allowed={'x-ui.db','x-ui.db-wal','x-ui.db-shm','x-ui.db-journal'}
        return {p.name:self.reference(p) for p in self.test.root.iterdir() if p.name in allowed}
    def _record(self,name,value):m.SeedFlow._record(self,name,value)
    def _verify_connection(self,connection):
        rows=connection.execute('PRAGMA database_list').fetchall()
        m.need(len(rows)==1 and rows[0][1]=='main' and Path(rows[0][2]).resolve()==self.path.resolve())
    def _prepare_transaction(self,connection):
        self._verify_connection(connection);m.need(not connection.in_transaction)
        m.need(core.observe(connection,self._protocol)=='EMPTY_FRESH_USERS_READ_ONLY')
    def _read_only_observation(self):
        connection=self.test.keep(sqlite3.connect(self.path.as_uri()+'?mode=ro',uri=True,isolation_level=None))
        connection.execute('PRAGMA query_only=ON')
        try:return core.observe(connection,self._protocol)
        finally:connection.close()


class RetainedSqlTransactionTests(unittest.TestCase):
    def setUp(self):
        self.root=HERE/('synthetic-sql-owner-'+uuid.uuid4().hex);self.root.mkdir()
        self.path=self.root/'x-ui.db';self.connections=[];self.addCleanup(self.cleanup_owned)
        self.writer=self.keep(sqlite3.connect(self.path,isolation_level=None))
        self.assertEqual(self.writer.execute('PRAGMA journal_mode=WAL').fetchone(),('wal',))
        self.writer.execute('PRAGMA synchronous=FULL');self.writer.execute('PRAGMA wal_autocheckpoint=0')
        self.writer.execute('CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT,password TEXT,login_epoch INTEGER DEFAULT 0)')
        self.assertEqual(self.writer.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone(),(0,0,0))
        self.owner=SyntheticFileOwner(self)

    def keep(self,connection):self.connections.append(connection);return connection
    def transaction(self,connection=None):
        return m.OriginalSeedTransaction(self.owner,self.writer if connection is None else connection,self.owner.binding)
    def count(self):return self.writer.execute('SELECT COUNT(*) FROM users').fetchone()[0]
    def cleanup_owned(self):
        for connection in reversed(self.connections):connection.close()
        self.assertEqual(self.root.resolve().parent,HERE.resolve());self.assertFalse(self.root.is_symlink())
        allowed={'x-ui.db','x-ui.db-wal','x-ui.db-shm','x-ui.db-journal'}
        children=list(self.root.iterdir());self.assertTrue({p.name for p in children}<=allowed)
        for path in children:
            self.assertFalse(path.is_symlink());self.assertTrue(path.is_file());path.unlink()
        self.root.rmdir()

    def test_one_real_commit_and_independent_wal_readback(self):
        original=self.transaction();result=original.execute_once()
        self.assertEqual(result['mutations'],1);self.assertEqual(self.count(),1)
        self.assertGreater((self.root/'x-ui.db-wal').stat().st_size,32)
        self.assertEqual(original.reconcile()['status'],'ORIGINAL_SQL_RECONCILED_KNOWN_COMMITTED')
        self.assertEqual(self.writer.total_changes,1)
        self.assertEqual(self.owner.journal.observe_original('database'),'ORIGINAL_SQL_RECONCILED_KNOWN_COMMITTED_NO_WRITE_AUTHORITY')
        original.close()

    def test_second_execute_is_refused_even_after_complete_readback(self):
        original=self.transaction();original.execute_once();original.reconcile()
        with self.assertRaisesRegex(m.SeedFlowStop,'NO_SECOND_ORIGINAL_SQL_ATTEMPT'):original.execute_once()
        self.assertEqual(self.writer.total_changes,1)

    def test_committed_lost_reply_keeps_original_and_preserves_unknown_record(self):
        proxy=ConnectionProxy(self.writer,lost_commit=True);original=self.transaction(proxy)
        with self.assertRaises(m.SeedFlowPending) as caught:original.execute_once()
        self.assertIs(caught.exception.handle,original);self.assertIs(original.connection,proxy)
        before=copy.deepcopy(self.owner.journal.private.values['database.result.json'])
        self.assertEqual(before['outcome'],'UNKNOWN');self.assertEqual(self.count(),1)
        with self.assertRaises(m.SeedFlowStop):original.execute_once()
        self.assertFalse(original.reconcile()['writeAuthority'])
        self.assertEqual(self.owner.journal.private.values['database.result.json'],before)
        self.assertEqual(self.writer.total_changes,1);original.close()

    def test_still_active_transaction_cannot_be_called_not_committed_or_closed(self):
        proxy=ConnectionProxy(self.writer,lost_commit=True,commit_before_error=False);original=self.transaction(proxy)
        with self.assertRaises(m.SeedFlowPending):original.execute_once()
        self.assertTrue(self.writer.in_transaction)
        with self.assertRaises(m.SeedFlowPending):original.reconcile()
        with self.assertRaises(m.SeedFlowPending):original.close()
        self.assertNotIn('database.reconciliation.json',self.owner.journal.private.values)
        # Explicit test-only cleanup, never an automatic production rollback.
        self.writer.rollback()

    def test_known_insert_failure_records_no_commit_and_never_retries(self):
        original=self.transaction(ConnectionProxy(self.writer,failed_insert=True))
        with self.assertRaises(m.SeedFlowStop):original.execute_once()
        self.assertFalse(self.writer.in_transaction);self.assertEqual(self.count(),0)
        self.assertEqual(self.owner.journal.private.values['database.result.json']['outcome'],'KNOWN_NOT_COMMITTED')
        self.assertEqual(original.reconcile()['status'],'ORIGINAL_SQL_RECONCILED_KNOWN_NOT_COMMITTED')
        with self.assertRaises(m.SeedFlowStop):original.execute_once()

    def test_lost_result_receipt_reply_does_not_repeat_insert(self):
        record=self.owner._record;lost=[True]
        def faulty(name,value):
            record(name,value)
            if name=='database.result.json' and lost[0]:lost[0]=False;raise OSError('synthetic lost reply')
        self.owner._record=faulty;original=self.transaction()
        with self.assertRaises(m.SeedFlowPending):original.execute_once()
        self.assertFalse(original.result_recorded);self.assertEqual(self.count(),1)
        with self.assertRaises(m.SeedFlowStop):original.execute_once()
        original.settle_metadata();original.reconcile()
        self.assertEqual(self.writer.total_changes,1)

    def test_lost_connection_receipt_reply_precedes_the_first_insert(self):
        record=self.owner._record;lost=[True]
        def faulty(name,value):
            record(name,value)
            if name=='database.connection.json' and lost[0]:lost[0]=False;raise OSError('synthetic lost reply')
        self.owner._record=faulty;original=self.transaction()
        with self.assertRaises(m.SeedFlowPending):original.execute_once()
        self.assertFalse(original.started);self.assertEqual(self.writer.total_changes,0)
        original.execute_once();self.assertEqual(self.writer.total_changes,1)

    def test_lost_reconciliation_reply_is_metadata_repair_without_another_insert(self):
        original=self.transaction(ConnectionProxy(self.writer,lost_commit=True))
        with self.assertRaises(m.SeedFlowPending):original.execute_once()
        record=self.owner._record;lost=[True]
        def faulty(name,value):
            record(name,value)
            if name=='database.reconciliation.json' and lost[0]:lost[0]=False;raise OSError('synthetic readback reply lost')
        self.owner._record=faulty
        with self.assertRaises(m.SeedFlowPending) as caught:original.reconcile()
        self.assertIs(caught.exception.handle,original)
        with self.assertRaises(m.SeedFlowPending):original.close()
        original.reconcile();self.assertEqual(self.writer.total_changes,1)
        self.assertEqual(self.owner.journal.private.values['database.result.json']['outcome'],'UNKNOWN')

    def test_unexpected_core_result_after_commit_remains_unknown_until_readback(self):
        def unexpected(connection,protocol,operation,**kwargs):
            core.seed(connection,protocol,operation,**kwargs);return {'unexpected':'synthetic'}
        self.owner.core=SimpleNamespace(seed=unexpected,SeedStop=core.SeedStop,SeedUnknownCommit=core.SeedUnknownCommit)
        original=self.transaction()
        with self.assertRaises(m.SeedFlowPending):original.execute_once()
        self.assertEqual(original.memory_outcome,'UNKNOWN');self.assertEqual(self.count(),1)
        original.reconcile();self.assertEqual(self.writer.total_changes,1)

    def test_matching_record_from_another_writer_is_not_our_commit(self):
        self.writer.execute('INSERT INTO users(username,password,login_epoch) VALUES (?,?,0)',
                            (PROTOCOL['username'],PROTOCOL['bcrypt']))
        self.owner._prepare_transaction=Mock()  # Inject an admission race.
        original=self.transaction()
        with self.assertRaisesRegex(m.SeedFlowStop,'EXISTING_RECORD_NOT_PROOF_OF_ORIGINAL_SQL_COMMIT'):original.execute_once()
        with self.assertRaisesRegex(m.SeedFlowStop,'CONTRADICTORY_SQL_READBACK_REFUSED'):original.reconcile()
        self.assertEqual(self.writer.total_changes,1)

    def test_unknown_cannot_close_a_retained_connection_before_readback(self):
        original=self.transaction(ConnectionProxy(self.writer,lost_commit=True))
        with self.assertRaises(m.SeedFlowPending):original.execute_once()
        with self.assertRaises(m.SeedFlowPending):original.close()
        self.assertEqual(self.count(),1);original.reconcile();original.close()

    def test_fresh_admission_failure_prevents_begin_or_insert(self):
        self.owner._guard.side_effect=m.SeedFlowStop('synthetic admission refused')
        original=self.transaction()
        with self.assertRaises(m.SeedFlowStop):original.execute_once()
        self.assertFalse(original.started);self.assertEqual(self.writer.total_changes,0)

    def test_authorizer_denies_attach_on_actual_sqlite_connection(self):
        self.writer.set_authorizer(m.no_attachments)
        with self.assertRaises(sqlite3.DatabaseError):self.writer.execute("ATTACH ':memory:' AS other")
        self.assertEqual(len(self.writer.execute('PRAGMA database_list').fetchall()),1)

    def test_native_owner_default_and_platform_guards_precede_projection_access(self):
        projection=SimpleNamespace(for_private_sqlite=Mock(side_effect=AssertionError('unexpected private read')))
        with self.assertRaisesRegex(m.SeedFlowStop,'INCLUDING_OWNER_ADMISSION_REQUIRED'):m.SeedFlow(None,projection)
        with patch.object(m.sys,'platform','win32'):
            with self.assertRaisesRegex(m.SeedFlowStop,'LINUX_ROOT_ONLY'):m.SeedFlow(None,projection,including_owner_admission=True)
        projection.for_private_sqlite.assert_not_called()

    def test_live_sql_objects_are_not_deserialized_from_saved_state(self):
        for cls in (m.SeedFlow,m.OriginalSeedTransaction):
            with self.subTest(cls=cls),self.assertRaises(TypeError):pickle.dumps(object.__new__(cls))

    def test_nonroot_cannot_reach_private_projection(self):
        projection=SimpleNamespace(for_private_sqlite=Mock(side_effect=AssertionError('unexpected private read')))
        with patch.object(m.sys,'platform','linux'),patch.object(m.os,'geteuid',return_value=1000,create=True):
            with self.assertRaisesRegex(m.SeedFlowStop,'LINUX_ROOT_ONLY'):m.SeedFlow(None,projection,including_owner_admission=True)
        projection.for_private_sqlite.assert_not_called()

    def test_foreign_owner_process_is_refused_before_any_native_metadata(self):
        value=object.__new__(m.SeedFlow);value.closed=False;value.owner_pid=os.getpid()+1
        with self.assertRaisesRegex(m.SeedFlowStop,'ORIGINAL_SQL_OWNER_PROCESS_REQUIRED'):value._assert_owner()


if __name__=='__main__':unittest.main(verbosity=2)
