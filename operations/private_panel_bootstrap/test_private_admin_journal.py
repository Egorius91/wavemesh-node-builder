"""Portable public-journal contract tests; no Linux custody/runtime claim."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('admin_journal',HERE/'private_admin_journal.py')
j=importlib.util.module_from_spec(spec);spec.loader.exec_module(j)
OP='a'*64
SOURCE='b'*64
REF=dict(pid=123,bootId='12345678-1234-1234-1234-123456789abc',startTicks=456)


def receipt(kind,action_name='credential',**extra):
    result=dict(schema=1,kind=kind.upper(),action=j.ACTIONS[action_name],operationSha256=OP,sourceSha256=SOURCE)
    if kind in ('process','exit'):result['process']=copy.deepcopy(REF)
    if kind=='exit':result['returncode']=0
    if kind=='observation':result['outcome']='UNKNOWN'
    if kind=='directory':result['directory']=dict(device=10,inode=20)
    result.update(extra)
    return result


def rows(*kinds,action='credential'):
    return {action+'.'+kind+'.json':receipt(kind,action) for kind in kinds}


class MemoryPrivate:
    """Only journal ordering is tested; no emulated POSIX security assertion."""
    def __init__(self):self.values={};self.writes=0
    def exists(self,name):return name in self.values
    def read(self,name):return copy.deepcopy(self.values[name])
    def write(self,name,value):
        if name in self.values:raise AssertionError('must never replace')
        self.values[name]=copy.deepcopy(value);self.writes+=1


class JournalContract(unittest.TestCase):
    def classify(self,values,**kw):return j.original_outcome('credential',values,OP,SOURCE,**kw)
    def wrapper(self):
        wrapper=object.__new__(j.OperationJournal)
        wrapper.operation_sha=OP;wrapper.source_sha=SOURCE;wrapper.private=MemoryPrivate()
        return wrapper

    def test_empty_state_does_not_authorize_creation(self):
        self.assertEqual(self.classify({}),'NO_ORIGINAL_INTENT_NO_WRITE_AUTHORITY')

    def test_original_intent_without_spawn_is_unknown(self):
        self.assertEqual(self.classify(rows('intent')),'ORIGINAL_OUTCOME_UNKNOWN_NO_REPLAY')

    def test_lost_process_reply_stays_unknown(self):
        self.assertEqual(self.classify(rows('intent','process')),'ORIGINAL_OUTCOME_UNKNOWN_NO_REPLAY')

    def test_only_exact_original_live_reference_may_be_waited(self):
        self.assertEqual(self.classify(rows('intent','process'),observed_live_reference=REF),
                         'ORIGINAL_PROCESS_OBSERVED_LIVE_NO_REPLAY')

    def test_reused_pid_or_boot_or_start_tick_refused(self):
        for field,value in [('pid',124),('bootId','22345678-1234-1234-1234-123456789abc'),('startTicks',457)]:
            with self.subTest(field=field),self.assertRaises(j.JournalStop):
                self.classify(rows('intent','process'),observed_live_reference=dict(REF,**{field:value}))

    def test_every_orphan_receipt_refused(self):
        for kind in ('process','exit','observation'):
            with self.subTest(kind=kind),self.assertRaises(j.JournalStop):self.classify(rows(kind))

    def test_exit_without_original_process_refused(self):
        with self.assertRaises(j.JournalStop):self.classify(rows('intent','exit'))

    def test_exit_must_bind_original_process(self):
        value=rows('intent','process','exit');value['credential.exit.json']['process']['startTicks']+=1
        with self.assertRaises(j.JournalStop):self.classify(value)

    def test_positive_terminal_classifies_original_only(self):
        self.assertEqual(self.classify(rows('intent','process','exit')),'ORIGINAL_POSITIVE_TERMINAL')

    def test_nonzero_terminal_never_authorizes_replay(self):
        value=rows('intent','process','exit');value['credential.exit.json']['returncode']=1
        self.assertEqual(self.classify(value),'ORIGINAL_NONZERO_TERMINAL')

    def test_absence_or_cleanup_observation_does_not_clear_intent(self):
        for outcome in ('ABSENT','EMPTY','CLEANED','KNOWN_NOT_COMMITTED','KNOWN_COMMITTED'):
            value=rows('intent','observation');value['credential.observation.json']['outcome']=outcome
            with self.subTest(outcome=outcome):
                self.assertEqual(self.classify(value),'ORIGINAL_OUTCOME_UNKNOWN_NO_REPLAY')

    def test_cross_operation_or_source_or_action_refused(self):
        for field,value in [('operationSha256','c'*64),('sourceSha256','c'*64),('action','DATABASE_SEED')]:
            with self.subTest(field=field),self.assertRaises(j.JournalStop):
                self.classify({'credential.intent.json':receipt('intent',**{field:value})})

    def test_private_values_are_never_valid_public_fields(self):
        for field in ('username','password','bcrypt','stderr','payload'):
            with self.subTest(field=field),self.assertRaises(j.JournalStop):
                self.classify({'credential.intent.json':receipt('intent',**{field:'synthetic forbidden value'})})

    def test_malformed_json_types_refused_with_fixed_exception(self):
        for value in (None,[],True,''):
            with self.subTest(value=value),self.assertRaises(j.JournalStop):self.classify(value)
        for value in ([],{},None,True):
            with self.subTest(outcome=value),self.assertRaises(j.JournalStop):
                self.classify({'credential.observation.json':receipt('observation',outcome=value)})
        for field,value in [('pid',True),('startTicks',False),('pid',0),('bootId','bad')]:
            with self.subTest(field=field,value=value),self.assertRaises(j.JournalStop):
                j.reference(dict(REF,**{field:value}))

    def test_names_cannot_escape_or_mix_action_journals(self):
        for name in ('../credential.intent.json','credential.intent.json/extra','database.intent.json'):
            with self.subTest(name=name),self.assertRaises(j.JournalStop):
                self.classify({name:receipt('intent')})

    def test_write_needs_durable_original_intent(self):
        for kind in ('process','exit','observation'):
            wrapper=self.wrapper()
            with self.subTest(kind=kind),self.assertRaises(j.JournalStop):
                wrapper.write('credential.'+kind+'.json',receipt(kind))
            self.assertEqual(wrapper.private.writes,0)

    def test_original_receipts_are_immutable(self):
        wrapper=self.wrapper();wrapper.write('credential.intent.json',receipt('intent'))
        with self.assertRaises(j.JournalStop):wrapper.write('credential.intent.json',receipt('intent'))
        self.assertEqual(wrapper.private.writes,1)

    def test_exit_binding_is_checked_before_receipt_write(self):
        wrapper=self.wrapper();wrapper.write('credential.intent.json',receipt('intent'))
        with self.assertRaises(j.JournalStop):wrapper.write('credential.exit.json',receipt('exit'))
        wrapper.write('credential.process.json',receipt('process'))
        bad=receipt('exit');bad['process']['pid']+=1
        with self.assertRaises(j.JournalStop):wrapper.write('credential.exit.json',bad)
        self.assertEqual(wrapper.private.writes,2)

    def test_all_four_actions_have_independent_original_receipts(self):
        wrapper=self.wrapper()
        # The four legacy process actions retain their original contract.
        # SQL-only settings has separate policy/connection tests.
        for action in ('credential','dbinit','database','service'):
            kinds=('intent','directory','process','exit') if action=='dbinit' else ('intent','process','exit')
            for kind in kinds:wrapper.write(action+'.'+kind+'.json',receipt(kind,action))
            self.assertEqual(wrapper.observe_original(action),'ORIGINAL_POSITIVE_TERMINAL')
        self.assertEqual(wrapper.private.writes,13)

    def test_database_initialization_needs_original_directory_and_does_not_settle_seed(self):
        wrapper=self.wrapper();wrapper.write('dbinit.intent.json',receipt('intent','dbinit'))
        with self.assertRaisesRegex(j.JournalStop,'ORIGINAL_DATABASE_DIRECTORY_RECEIPT_REQUIRED'):
            wrapper.write('dbinit.process.json',receipt('process','dbinit'))
        self.assertEqual(wrapper.private.writes,1)
        with self.assertRaisesRegex(j.JournalStop,'ORIGINAL_DATABASE_DIRECTORY_RECEIPT_REQUIRED'):
            j.original_outcome('dbinit',rows('intent','process',action='dbinit'),OP,SOURCE)
        for kind in ('directory','process','exit'):wrapper.write('dbinit.'+kind+'.json',receipt(kind,'dbinit'))
        self.assertEqual(wrapper.observe_original('dbinit'),'ORIGINAL_POSITIVE_TERMINAL')
        self.assertEqual(wrapper.observe_original('database'),'NO_ORIGINAL_INTENT_NO_WRITE_AUTHORITY')

    def test_orphan_or_foreign_database_directory_receipt_refuses(self):
        with self.assertRaisesRegex(j.JournalStop,'ORPHAN_RECEIPT_REFUSED'):
            j.original_outcome('dbinit',rows('directory',action='dbinit'),OP,SOURCE)
        for value in (dict(device=True,inode=20),dict(device=10,inode=0),dict(device=10,inode=20,password='synthetic')):
            with self.subTest(value=value),self.assertRaises(j.JournalStop):
                j.public_receipt('dbinit.directory.json',receipt('directory','dbinit',directory=value),OP,SOURCE)
        for action in ('credential','database','service'):
            with self.subTest(action=action),self.assertRaises(j.JournalStop):
                j.public_receipt(action+'.directory.json',receipt('directory',action),OP,SOURCE)

    def test_directory_cannot_be_added_to_repair_already_unknown_process(self):
        wrapper=self.wrapper()
        wrapper.private.values=rows('intent','process',action='dbinit')
        with self.assertRaisesRegex(j.JournalStop,'DIRECTORY_CANNOT_REPAIR_UNKNOWN_OR_TERMINAL_PROCESS'):
            wrapper.write('dbinit.directory.json',receipt('directory','dbinit'))
        self.assertEqual(wrapper.private.writes,0)

    def test_nonzero_initializer_and_cleanup_do_not_allow_new_intent(self):
        wrapper=self.wrapper()
        for kind in ('intent','directory','process'):wrapper.write('dbinit.'+kind+'.json',receipt(kind,'dbinit'))
        wrapper.write('dbinit.exit.json',receipt('exit','dbinit',returncode=1))
        wrapper.write('dbinit.observation.json',receipt('observation','dbinit',outcome='CLEANED'))
        self.assertEqual(wrapper.observe_original('dbinit'),'ORIGINAL_NONZERO_TERMINAL')
        with self.assertRaisesRegex(j.JournalStop,'ORIGINAL_RECEIPT_IMMUTABLE'):
            wrapper.write('dbinit.intent.json',receipt('intent','dbinit'))

    def test_missing_process_is_unknown_and_reused_process_stops(self):
        wrapper=self.wrapper()
        for kind in ('intent','process'):wrapper.write('credential.'+kind+'.json',receipt(kind))
        class Missing:
            @staticmethod
            def process_ref(pid):raise FileNotFoundError('synthetic process gone')
        wrapper.base=Missing
        self.assertEqual(wrapper.observe_original('credential'),'ORIGINAL_OUTCOME_UNKNOWN_NO_REPLAY')
        class Reused:
            @staticmethod
            def process_ref(pid):return dict(REF,startTicks=457)
        wrapper.base=Reused
        with self.assertRaises(j.JournalStop):wrapper.observe_original('credential')
        self.assertEqual(wrapper.private.writes,2)

    def test_qualified_linux_implementation_is_frozen_without_execution(self):
        self.assertEqual(hashlib.sha256(j.SHARED.read_bytes()).hexdigest(),j.SHARED_SHA)
        module=j.shared_source()
        self.assertTrue(callable(module.Private) and callable(module.process_ref))


if __name__=='__main__':unittest.main(verbosity=2)
