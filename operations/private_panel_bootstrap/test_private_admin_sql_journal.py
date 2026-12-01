"""SQL receipt bindings and legacy compatibility, without native execution."""
import copy
import importlib.util
from pathlib import Path
import unittest

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('sql_receipt_contract',HERE/'private_admin_journal.py')
j=importlib.util.module_from_spec(spec);spec.loader.exec_module(j)
OP='a'*64;SOURCE='b'*64
OWNER=dict(pid=123,bootId='12345678-1234-1234-1234-123456789abc',startTicks=456)
DIRECTORY=dict(device=10,inode=20);DATABASE=dict(device=10,inode=21)


def header(kind):return dict(schema=1,kind=kind.upper(),action='DATABASE_SEED',operationSha256=OP,sourceSha256=SOURCE)
def receipt(kind,*,outcome='UNKNOWN'):
    value=header(kind)
    if kind in j.SQL_KINDS:
        value.update(ownerProcess=copy.deepcopy(OWNER),connectionSha256='c'*64,directory=dict(DIRECTORY),
            database=dict(DATABASE),files={'x-ui.db':dict(DATABASE)})
        if kind!='connection':value['outcome']=outcome
    elif kind in ('process','exit'):
        value['process']=copy.deepcopy(OWNER)
        if kind=='exit':value['returncode']=0
    elif kind=='observation':value['outcome']=outcome
    return value


class MemoryPrivate:
    def __init__(self):self.values={}
    def exists(self,name):return name in self.values
    def read(self,name):return copy.deepcopy(self.values[name])
    def write(self,name,value):
        if name in self.values:raise AssertionError('immutable')
        self.values[name]=copy.deepcopy(value)


def journal(*kinds):
    value=object.__new__(j.OperationJournal);value.operation_sha=OP;value.source_sha=SOURCE;value.private=MemoryPrivate()
    for kind in kinds:value.write('database.'+kind+'.json',receipt(kind))
    return value


class SqlJournalTests(unittest.TestCase):
    def test_connection_needs_durable_intent_and_does_not_authorize_seed(self):
        value=journal()
        with self.assertRaises(j.JournalStop):value.write('database.connection.json',receipt('connection'))
        self.assertEqual(value.private.values,{})
        value=journal('intent','connection')
        self.assertEqual(value.observe_original('database'),'ORIGINAL_SQL_RESULT_UNKNOWN_NO_REPLAY')

    def test_result_without_original_connection_is_refused(self):
        value=journal('intent')
        with self.assertRaisesRegex(j.JournalStop,'ORIGINAL_SQL_CONNECTION_REQUIRED'):
            value.write('database.result.json',receipt('result'))
        self.assertEqual(set(value.private.values),{'database.intent.json'})

    def test_connection_is_never_an_os_process_exit_in_either_order(self):
        for first,second in [('connection','process'),('process','connection')]:
            value=journal('intent',first)
            with self.subTest(first=first),self.assertRaisesRegex(j.JournalStop,'SQL_CONNECTION_CANNOT_USE_OS_PROCESS_EXIT'):
                value.write('database.'+second+'.json',receipt(second))
        values={'database.'+k+'.json':receipt(k) for k in ('intent','connection','process','exit')}
        with self.assertRaises(j.JournalStop):j.original_outcome('database',values,OP,SOURCE)

    def test_legacy_process_receipts_remain_parseable_but_are_not_sql_commit_receipts(self):
        value=journal('intent','process','exit')
        self.assertEqual(value.observe_original('database'),'ORIGINAL_POSITIVE_TERMINAL')
        self.assertFalse(any('database.'+k+'.json' in value.private.values for k in j.SQL_KINDS))

    def test_private_fields_and_malformed_binding_refuse(self):
        for field,item in [('password','synthetic'),('ownerProcess',dict(OWNER,pid=True)),
            ('connectionSha256','C'*64),('directory',dict(device=True,inode=20))]:
            value=receipt('connection');value[field]=item
            with self.subTest(field=field),self.assertRaises(j.JournalStop):
                j.public_receipt('database.connection.json',value,OP,SOURCE)

    def test_files_are_only_public_inodes_of_the_exact_main_and_sidecars(self):
        for files in ({}, {'x-ui.db':dict(device=10,inode=99)},
                      {'x-ui.db':dict(DATABASE),'admin.json':dict(DIRECTORY)},
                      {'x-ui.db':dict(DATABASE),'x-ui.db-wal':dict(device=10,inode=True)}):
            value=receipt('connection');value['files']=files
            with self.subTest(files=files),self.assertRaises(j.JournalStop):
                j.public_receipt('database.connection.json',value,OP,SOURCE)

    def test_result_binds_original_owner_connection_directory_and_main(self):
        for field,item in [('ownerProcess',dict(OWNER,startTicks=457)),('connectionSha256','d'*64),
                           ('directory',dict(device=10,inode=99)),('database',dict(device=10,inode=99))]:
            value=journal('intent','connection');result=receipt('result');result[field]=item
            if field=='database':result['files']['x-ui.db']=item
            with self.subTest(field=field),self.assertRaisesRegex(j.JournalStop,'ORIGINAL_SQL_BINDING_REFUSED'):
                value.write('database.result.json',result)

    def test_unknown_result_is_preserved_when_read_only_reconciliation_proves_commit(self):
        value=journal('intent','connection','result');before=copy.deepcopy(value.private.values['database.result.json'])
        value.write('database.reconciliation.json',receipt('reconciliation',outcome='KNOWN_COMMITTED'))
        self.assertEqual(value.observe_original('database'),'ORIGINAL_SQL_RECONCILED_KNOWN_COMMITTED_NO_WRITE_AUTHORITY')
        self.assertEqual(value.private.values['database.result.json'],before)
        with self.assertRaises(j.JournalStop):value.write('database.result.json',receipt('result',outcome='KNOWN_COMMITTED'))

    def test_unknown_is_not_a_completed_reconciliation(self):
        value=journal('intent','connection','result')
        with self.assertRaises(j.JournalStop):value.write('database.reconciliation.json',receipt('reconciliation'))

    def test_contradictory_reconciliation_cannot_replace_known_original_result(self):
        value=journal('intent','connection')
        value.write('database.result.json',receipt('result',outcome='KNOWN_NOT_COMMITTED'))
        with self.assertRaisesRegex(j.JournalStop,'CONTRADICTORY_SQL_RESULT_REFUSED'):
            value.write('database.reconciliation.json',receipt('reconciliation',outcome='KNOWN_COMMITTED'))

    def test_reconciliation_needs_durable_original_result(self):
        value=journal('intent','connection')
        with self.assertRaisesRegex(j.JournalStop,'ORIGINAL_SQL_RESULT_REQUIRED'):
            value.write('database.reconciliation.json',receipt('reconciliation',outcome='KNOWN_COMMITTED'))

    def test_cleanup_observation_does_not_clear_connection_or_unknown(self):
        value=journal('intent','connection','result')
        value.write('database.observation.json',receipt('observation',outcome='CLEANED'))
        self.assertEqual(value.observe_original('database'),'ORIGINAL_SQL_RESULT_UNKNOWN_NO_REPLAY')
        with self.assertRaises(j.JournalStop):value.write('database.intent.json',receipt('intent'))

    def test_sql_kinds_cannot_be_used_in_other_action_namespaces(self):
        for action in ('credential','dbinit','service'):
            with self.subTest(action=action),self.assertRaises(j.JournalStop):
                j.public_receipt(action+'.connection.json',receipt('connection'),OP,SOURCE)


if __name__=='__main__':unittest.main(verbosity=2)
