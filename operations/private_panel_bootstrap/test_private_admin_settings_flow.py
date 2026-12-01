"""Real Windows SQLite/WAL settings owner; native custody remains unexercised."""
import copy
import importlib.util
import os
from pathlib import Path
import pickle
import sqlite3
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch
import uuid

HERE=Path(__file__).resolve().parent
def load(name):
    s=importlib.util.spec_from_file_location('settings_flow_test_'+name,HERE/(name+'.py'))
    v=importlib.util.module_from_spec(s);s.loader.exec_module(v);return v
m=load('private_admin_settings_flow');j=load('private_admin_journal')
core=load('private_admin_panel_settings');private=load('private_admin_sqlite')
OP='a'*64;SOURCE='b'*64;POLICY=dict(schema=1,operationSha256=OP,webPort=21553)
PROTOCOL=dict(schema=1,operationSha256=OP,username='wm-edis-'+'A'*22,bcrypt='$2a$10$'+'A'*53)


class MemoryPrivate:
    def __init__(self):self.values={}
    def exists(self,name):return name in self.values
    def read(self,name):return copy.deepcopy(self.values[name])
    def write(self,name,value):
        if name in self.values:raise AssertionError('immutable')
        self.values[name]=copy.deepcopy(value)


class Proxy:
    def __init__(self,connection,*,lost_commit=False,commit_before_error=True,failed_write=None):
        self.connection=connection;self.lost_commit=lost_commit;self.commit_before_error=commit_before_error
        self.failed_write=failed_write;self.writes=0
    def __getattr__(self,name):return getattr(self.connection,name)
    def execute(self,sql,*args):
        if sql.startswith(('INSERT INTO main.settings','UPDATE main.settings')):
            self.writes+=1
            if self.writes==self.failed_write:raise sqlite3.OperationalError('synthetic settings write failure')
        return self.connection.execute(sql,*args)
    def commit(self):
        if self.lost_commit:
            if self.commit_before_error:self.connection.commit()
            raise sqlite3.OperationalError('synthetic settings COMMIT reply lost')
        return self.connection.commit()


class SyntheticSettingsOwner:
    def __init__(self,test):
        self.test=test;self.owner_pid=os.getpid();self.path=test.path
        self.core=core;self.policy=dict(POLICY);self.policy_sha=core.policy_sha(self.policy)
        self._protocol=self.policy;self.seed=SimpleNamespace(core=private,_protocol=dict(PROTOCOL))
        self.journal=object.__new__(j.OperationJournal);self.journal.operation_sha=OP;self.journal.source_sha=SOURCE
        self.journal.private=MemoryPrivate();self._guard=Mock()
        self.journal.write('settings.intent.json',m.row(self.journal,'intent',dict(policySha256=self.policy_sha)))
        self.binding=m.row(self.journal,'connection',dict(
            ownerProcess=dict(pid=os.getpid(),bootId='12345678-1234-1234-1234-123456789abc',startTicks=456),
            connectionSha256='c'*64,directory=self.reference(test.root),database=self.reference(test.path),policySha256=self.policy_sha),
            self._capture_files(allow_new=True))
    def reference(self,path):
        v=path.stat();return dict(device=v.st_dev,inode=v.st_ino)
    def _assert_owner(self):m.need(os.getpid()==self.owner_pid,'ORIGINAL_SETTINGS_OWNER_PROCESS_REQUIRED')
    def _capture_files(self,**flags):
        allowed={'x-ui.db','x-ui.db-wal','x-ui.db-shm','x-ui.db-journal'}
        return {p.name:self.reference(p) for p in self.test.root.iterdir() if p.name in allowed}
    def _record(self,name,value):m.base.SeedFlow._record(self,name,value)
    def _verify_connection(self,connection):
        rows=connection.execute('PRAGMA database_list').fetchall()
        m.need(len(rows)==1 and rows[0][1]=='main' and Path(rows[0][2]).resolve()==self.path.resolve())
    def _prepare_transaction(self,connection):
        self._verify_connection(connection);m.need(not connection.in_transaction)
        m.PanelSettingsFlow._verify_seed_readback(self,connection)
        m.need(core.observe(connection,self.policy)=='PUBLIC_PANEL_POLICY_NOT_CONFIGURED_READ_ONLY')
    def _read_only_observation(self):
        c=self.test.keep(sqlite3.connect(self.path.as_uri()+'?mode=ro',uri=True,isolation_level=None))
        c.execute('PRAGMA query_only=ON')
        try:
            m.PanelSettingsFlow._verify_seed_readback(self,c)
            return core.observe(c,self.policy)
        finally:c.close()


class SettingsOwnerTests(unittest.TestCase):
    def setUp(self):
        self.root=HERE/('synthetic-settings-owner-'+uuid.uuid4().hex);self.root.mkdir()
        self.path=self.root/'x-ui.db';self.connections=[];self.addCleanup(self.cleanup_owned)
        self.writer=self.keep(sqlite3.connect(self.path,isolation_level=None));self.writer.execute('PRAGMA journal_mode=WAL')
        self.writer.execute('PRAGMA synchronous=FULL');self.writer.execute('PRAGMA wal_autocheckpoint=0')
        self.writer.execute('CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT,password TEXT,login_epoch INTEGER DEFAULT 0)')
        private.seed(self.writer,PROTOCOL,OP,allow_write=True)
        self.writer.execute('CREATE TABLE settings(id INTEGER PRIMARY KEY AUTOINCREMENT,key TEXT,value TEXT)')
        self.owner=SyntheticSettingsOwner(self);self.users=self.writer.execute('SELECT * FROM users').fetchall()
    def keep(self,c):self.connections.append(c);return c
    def transaction(self,connection=None,owner=None):
        owner=self.owner if owner is None else owner
        return m.OriginalSettingsTransaction(owner,self.writer if connection is None else connection,owner.binding)
    def assert_user_unchanged(self):self.assertEqual(self.writer.execute('SELECT * FROM users').fetchall(),self.users)
    def cleanup_owned(self):
        for c in reversed(self.connections):c.close()
        self.assertEqual(self.root.resolve().parent,HERE.resolve());self.assertTrue(self.root.name.startswith('synthetic-settings-owner-'))
        self.assertFalse(self.root.is_symlink());children=list(self.root.iterdir())
        self.assertTrue({c.name for c in children}<={'x-ui.db','x-ui.db-wal','x-ui.db-shm','x-ui.db-journal'})
        for child in children:
            self.assertFalse(child.is_symlink());self.assertTrue(child.is_file());child.unlink()
        self.root.rmdir()

    def test_one_commit_independent_wal_readback_and_original_user_unchanged(self):
        original=self.transaction();out=original.execute_once();self.assertEqual(out['mutations'],5)
        self.assertEqual(out['userMutations'],0);self.assertEqual(original.reconcile()['status'],'ORIGINAL_SETTINGS_RECONCILED_KNOWN_COMMITTED')
        self.assertEqual(self.owner.journal.observe_original('settings'),'ORIGINAL_SETTINGS_SQL_RECONCILED_KNOWN_COMMITTED_NO_WRITE_AUTHORITY')
        self.assert_user_unchanged();original.close()

    def test_second_settings_attempt_is_refused_after_success(self):
        original=self.transaction();original.execute_once();original.reconcile();before=self.writer.total_changes
        with self.assertRaisesRegex(m.SettingsFlowStop,'NO_SECOND_ORIGINAL_SETTINGS_ATTEMPT'):original.execute_once()
        self.assertEqual(self.writer.total_changes,before);original.close()

    def test_lost_commit_reply_keeps_same_connection_and_unknown_receipt(self):
        proxy=Proxy(self.writer,lost_commit=True);original=self.transaction(proxy)
        with self.assertRaises(m.SettingsFlowPending) as caught:original.execute_once()
        self.assertIs(caught.exception.handle,original);self.assertIs(original.connection,proxy)
        before=self.owner.journal.read('settings.result.json');self.assertEqual(before['outcome'],'UNKNOWN')
        original.reconcile();self.assertEqual(self.owner.journal.read('settings.result.json'),before)
        self.assertEqual(proxy.writes,5);self.assert_user_unchanged();original.close()

    def test_active_unknown_transaction_cannot_close_reconcile_or_replay(self):
        original=self.transaction(Proxy(self.writer,lost_commit=True,commit_before_error=False))
        with self.assertRaises(m.SettingsFlowPending):original.execute_once()
        self.assertTrue(self.writer.in_transaction)
        with self.assertRaises(m.SettingsFlowPending):original.reconcile()
        with self.assertRaises(m.SettingsFlowPending):original.close()
        with self.assertRaises(m.SettingsFlowStop):original.execute_once()
        self.writer.rollback();self.assertEqual(original.reconcile()['status'],'ORIGINAL_SETTINGS_RECONCILED_KNOWN_NOT_COMMITTED')
        self.assert_user_unchanged();original.close()

    def test_known_write_refusal_does_not_change_user_or_partial_settings(self):
        original=self.transaction(Proxy(self.writer,failed_write=2))
        with self.assertRaises(m.SettingsFlowStop):original.execute_once()
        self.assertEqual(self.writer.execute('SELECT COUNT(*) FROM settings').fetchone(),(0,))
        self.assertEqual(self.owner.journal.read('settings.result.json')['outcome'],'KNOWN_NOT_COMMITTED')
        self.assert_user_unchanged();original.close()

    def lose_after_write(self,name):
        actual=self.owner._record;remaining=[1]
        def record(current,value):
            actual(current,value)
            if current==name and remaining[0]:remaining[0]-=1;raise OSError('synthetic receipt reply lost')
        self.owner._record=record

    def test_connection_receipt_lost_reply_does_not_start_sql_until_same_handle_resumes(self):
        self.lose_after_write('settings.connection.json');original=self.transaction();before=self.writer.total_changes
        with self.assertRaises(m.SettingsFlowPending):original.execute_once()
        self.assertFalse(original.started);self.assertEqual(self.writer.total_changes,before)
        original.execute_once();original.reconcile();self.assertEqual(self.writer.total_changes-before,5)
        self.assert_user_unchanged();original.close()

    def test_result_receipt_lost_reply_is_metadata_only_repaired(self):
        self.lose_after_write('settings.result.json');original=self.transaction()
        with self.assertRaises(m.SettingsFlowPending):original.execute_once()
        before=self.writer.total_changes;self.assertFalse(original.result_recorded)
        original.settle_metadata();original.reconcile();self.assertEqual(self.writer.total_changes,before)
        self.assertEqual(self.owner.journal.read('settings.result.json')['outcome'],'KNOWN_COMMITTED');original.close()

    def test_reconciliation_receipt_lost_reply_does_not_repeat_configuration(self):
        self.lose_after_write('settings.reconciliation.json');original=self.transaction();original.execute_once()
        with self.assertRaises(m.SettingsFlowPending):original.reconcile()
        before=self.writer.total_changes;original.reconcile();self.assertEqual(self.writer.total_changes,before)
        self.assertEqual(original.reconciled_outcome,'KNOWN_COMMITTED');original.close()

    def test_unexpected_adapter_reply_after_commit_stays_unknown_until_readback(self):
        actual=core.configure
        def wrong(*args,**kwargs):actual(*args,**kwargs);return {'status':'unexpected'}
        original=self.transaction()
        with patch.object(core,'configure',side_effect=wrong):
            with self.assertRaises(m.SettingsFlowPending):original.execute_once()
        self.assertEqual(self.owner.journal.read('settings.result.json')['outcome'],'UNKNOWN')
        original.reconcile();self.assertEqual(self.owner.journal.read('settings.result.json')['outcome'],'UNKNOWN')
        self.assert_user_unchanged();original.close()

    def test_boolean_counts_wrong_policy_or_extra_fields_never_prove_commit(self):
        good=core.result(POLICY,'PUBLIC_PANEL_POLICY_COMMITTED',5)
        for field,item in [('mutations',True),('userMutations',False),('credentialGeneration',False),
                           ('policySha256','e'*64),('writeAuthority',True),('status','PUBLIC_PANEL_POLICY_MATCHED_READ_ONLY')]:
            owner=SyntheticSettingsOwner(self);connection=self.keep(sqlite3.connect(self.path,isolation_level=None))
            original=self.transaction(connection,owner);wrong=dict(good);wrong[field]=item
            with patch.object(core,'configure',return_value=wrong):
                with self.assertRaises(m.SettingsFlowPending):original.execute_once()
            self.assertEqual(owner.journal.read('settings.result.json')['outcome'],'UNKNOWN')
            self.assertEqual(original.reconcile()['status'],'ORIGINAL_SETTINGS_RECONCILED_KNOWN_NOT_COMMITTED')
            original.close()
        self.assertEqual(self.writer.execute('SELECT COUNT(*) FROM settings').fetchone(),(0,));self.assert_user_unchanged()

    def test_competing_matching_policy_is_not_original_connection_commit(self):
        actual=core.configure
        def competing(connection,policy,operation,**kwargs):
            other=self.keep(sqlite3.connect(self.path,isolation_level=None))
            actual(other,policy,operation,allow_write=True)
            return actual(connection,policy,operation,**kwargs)
        original=self.transaction()
        with patch.object(core,'configure',side_effect=competing):
            with self.assertRaisesRegex(m.SettingsFlowStop,'EXISTING_POLICY_NOT_PROOF'):original.execute_once()
        self.assertEqual(self.owner.journal.read('settings.result.json')['outcome'],'KNOWN_NOT_COMMITTED')
        with self.assertRaisesRegex(m.SettingsFlowStop,'CONTRADICTORY_SETTINGS_READBACK'):original.reconcile()
        self.assertNotIn('settings.reconciliation.json',self.owner.journal.private.values);self.assert_user_unchanged();original.close()

    def test_changed_private_user_blocks_settings_readback_acceptance(self):
        original=self.transaction();original.execute_once()
        self.writer.execute("UPDATE users SET password='synthetic-foreign-verifier'")
        with self.assertRaises(m.SettingsFlowStop):original.reconcile()
        self.assertNotIn('settings.reconciliation.json',self.owner.journal.private.values);original.close()

    def test_foreign_owner_process_and_serialized_original_are_refused(self):
        original=self.transaction();self.owner.owner_pid+=1
        with self.assertRaises(m.SettingsFlowStop):original.execute_once()
        self.owner.owner_pid=os.getpid()
        with self.assertRaises(TypeError):pickle.dumps(original)
        self.assertNotIn(PROTOCOL['username'],repr(original));self.assertNotIn(PROTOCOL['bcrypt'],repr(original))

    def native_sequence_without_kernel_admission(self):
        # Exercise only source sequencing with real Windows SQL. These explicit
        # mock guards/holders never establish Linux root/flock/FD custody.
        n=object.__new__(m.PanelSettingsFlow)
        n.owner_pid=os.getpid();n.core=core;n.settings_core=core;n.policy=dict(POLICY);n._protocol=n.policy
        n.policy_sha=core.policy_sha(n.policy);n.seed=self.owner.seed;n.journal=self.owner.journal
        n.claimed=True;n.intent_binding=m.row(n.journal,'intent',dict(policySha256=n.policy_sha));n.intent_recorded=False
        n.connect_started=False;n.open_attempted=False;n.connection_ready=False;n.pending_connection=None;n.original=None
        n.owner_reference=dict(self.owner.binding['ownerProcess']);n.connection_sha='c'*64;n.closed=False;n.close_files=None
        n.holder=SimpleNamespace(parent=self.root,expected_directory=self.owner.reference(self.root),
            expected_database=self.owner.reference(self.path),check=Mock(),close=Mock())
        n._guard=Mock();n._assert_owner=self.owner._assert_owner;n._capture_files=self.owner._capture_files
        n._record=self.owner._record;n._verify_connection=self.owner._verify_connection
        def exact_main(rows,path):
            m.need(len(rows)==1 and rows[0][1]=='main' and Path(rows[0][2]).resolve()==Path(path).resolve())
        n.custody=SimpleNamespace(existing_uri=lambda path,*,writable=False:self.path.as_uri()+'?mode='+('rw' if writable else 'ro'),
            database_list=exact_main)
        return n

    def connection_factory(self):
        actual=sqlite3.connect
        def connect(*args,**kwargs):return self.keep(actual(*args,**kwargs))
        return connect

    def test_same_prepared_connection_is_retained_and_attach_denied(self):
        n=self.native_sequence_without_kernel_admission()
        with patch.object(m.sqlite3,'connect',side_effect=self.connection_factory()) as opened:
            first=n.resume_original_connection();second=n.resume_original_connection()
            self.assertIs(first,second);self.assertEqual(opened.call_count,1)
        self.assertTrue(n.connection_ready)
        with self.assertRaises(sqlite3.DatabaseError):first.connection.execute("ATTACH DATABASE ':memory:' AS other")
        first.execute_once();first.reconcile();self.assert_user_unchanged()
        self.assertEqual(n.close()['status'],'ORIGINAL_SETTINGS_CONNECTION_AND_OWN_CUSTODY_CLOSED')

    def test_lost_connection_receipt_before_prepare_never_creates_second_connection(self):
        n=self.native_sequence_without_kernel_admission();actual=n._record;remaining=[1]
        def record(name,value):
            actual(name,value)
            if name=='settings.connection.json' and remaining[0]:remaining[0]-=1;raise OSError('synthetic reply lost')
        n._record=record
        with patch.object(m.sqlite3,'connect',side_effect=self.connection_factory()) as opened:
            with self.assertRaises(m.SettingsFlowPending) as caught:n.resume_original_connection()
            original=n.original;self.assertIs(caught.exception.handle,original);self.assertFalse(n.connection_ready)
            with self.assertRaisesRegex(m.SettingsFlowStop,'CONNECTION_NOT_PREPARED'):original.execute_once()
            self.assertFalse(original.started);self.assertIs(n.resume_original_connection(),original)
            self.assertEqual(opened.call_count,1)
        original.execute_once();original.reconcile();self.assert_user_unchanged();n.close()

    def test_lost_intent_reply_prevents_connection_until_metadata_readback(self):
        n=self.native_sequence_without_kernel_admission();actual=n._record;remaining=[1]
        def record(name,value):
            actual(name,value)
            if name=='settings.intent.json' and remaining[0]:remaining[0]-=1;raise OSError('synthetic reply lost')
        n._record=record
        with patch.object(m.sqlite3,'connect',side_effect=self.connection_factory()) as opened:
            with self.assertRaises(m.SettingsFlowPending) as caught:n.resume_original_connection()
            self.assertIs(caught.exception.handle,n);self.assertFalse(n.connect_started);self.assertEqual(opened.call_count,0)
            n.resume_original_connection();self.assertEqual(opened.call_count,1)
        self.assertEqual(self.writer.execute('SELECT COUNT(*) FROM settings').fetchone(),(0,));n.close()

    def test_unknown_connect_failure_does_not_retry_or_claim_closed(self):
        n=self.native_sequence_without_kernel_admission()
        with patch.object(m.sqlite3,'connect',side_effect=sqlite3.OperationalError('synthetic open failure')) as opened:
            with self.assertRaises(m.SettingsFlowPending):n.resume_original_connection()
            self.assertTrue(n.connect_started);self.assertIsNone(n.pending_connection)
            with self.assertRaises(m.SettingsFlowPending):n.resume_original_connection()
            with self.assertRaises(m.SettingsFlowPending):n.close()
            self.assertEqual(opened.call_count,1)
        # This fixture created no native descriptors or connection; no source
        # reset/replay is used to manufacture a cleanup receipt.
        self.assertFalse(n.closed);self.assert_user_unchanged()

    def test_default_and_windows_native_constructor_refuse_before_private_attributes(self):
        class NoPrivateAccess:
            def __getattribute__(self,name):raise AssertionError('private attributes accessed before guard')
        for grant in (False,1,'yes',None):
            with self.assertRaisesRegex(m.SettingsFlowStop,'INCLUDING_OWNER_ADMISSION_REQUIRED'):
                m.PanelSettingsFlow(NoPrivateAccess(),POLICY,including_owner_admission=grant)
        with patch.object(m.sys,'platform','win32'):
            with self.assertRaisesRegex(m.SettingsFlowStop,'LINUX_ROOT_ONLY'):
                m.PanelSettingsFlow(NoPrivateAccess(),POLICY,including_owner_admission=True)

    def test_seed_chain_policy_inode_and_durable_readback_are_all_required(self):
        def owner():
            n=object.__new__(m.PanelSettingsFlow);n.owner_pid=os.getpid()
            n.initializer=object();n.flow=object();n.projection=object();n.policy=dict(POLICY)
            n.settings_core=core;n.policy_sha=core.policy_sha(n.policy)
            original=SimpleNamespace(closed=True,started=True,result_recorded=True,post_verified=True,reconciled_outcome='KNOWN_COMMITTED')
            holder=SimpleNamespace(expected_directory=dict(device=10,inode=20),expected_database=dict(device=10,inode=21))
            n.holder=copy.deepcopy(holder)
            n.seed=SimpleNamespace(owner_pid=n.owner_pid,closed=True,original=original,initializer=n.initializer,
                flow=n.flow,projection=n.projection,holder=holder)
            n.journal=SimpleNamespace(observe_original=Mock(return_value='ORIGINAL_SQL_RECONCILED_KNOWN_COMMITTED_NO_WRITE_AUTHORITY'))
            return n
        changes=[lambda n:setattr(n.seed,'closed',False),lambda n:setattr(n.seed.original,'closed',False),
                 lambda n:setattr(n.seed.original,'started',False),lambda n:setattr(n.seed.original,'result_recorded',False),
                 lambda n:setattr(n.seed.original,'post_verified',False),lambda n:setattr(n.seed.original,'reconciled_outcome','UNKNOWN'),
                 lambda n:setattr(n.seed,'owner_pid',n.owner_pid+1),lambda n:setattr(n.seed,'initializer',object()),
                 lambda n:setattr(n.seed,'flow',object()),lambda n:setattr(n.seed,'projection',object()),
                 lambda n:n.policy.update(webPort=21554),lambda n:n.holder.expected_database.update(inode=99),
                 lambda n:setattr(n.journal.observe_original,'return_value','ORIGINAL_SQL_RESULT_UNKNOWN_NO_REPLAY')]
        with patch.object(m.base.SeedFlow,'_guard',return_value=None):
            owner()._guard()
            for change in changes:
                n=owner();change(n)
                with self.assertRaises(m.SettingsFlowStop):n._guard()


if __name__=='__main__':unittest.main(verbosity=2)
