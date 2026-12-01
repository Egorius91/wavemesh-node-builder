"""Portable ordering/handle tests. No actual panel, Linux process or InitDB."""
import copy
import hashlib
import importlib.util
import os
from pathlib import Path
import pickle
import stat
import subprocess
import sys
from types import SimpleNamespace
import unittest
import uuid
from unittest.mock import Mock,call,patch

HERE=Path(__file__).resolve().parent
def load(name):
    spec=importlib.util.spec_from_file_location('initializer_test_'+name,HERE/(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
m=load('private_admin_initialization');j=load('private_admin_journal');c=load('private_admin_database_custody')
OP='a'*64;SOURCE='b'*64
REF=dict(pid=123,bootId='12345678-1234-1234-1234-123456789abc',startTicks=456)
DIR=dict(device=10,inode=20)


class MemoryPrivate:
    def __init__(self):self.values={}
    def exists(self,name):return name in self.values
    def read(self,name):return copy.deepcopy(self.values[name])
    def write(self,name,value):
        if name in self.values:raise AssertionError('immutable')
        self.values[name]=copy.deepcopy(value)


def journal(*,prepared=True):
    value=object.__new__(j.OperationJournal);value.operation_sha=OP;value.source_sha=SOURCE
    value.private=MemoryPrivate();value.base=SimpleNamespace(process_ref=Mock(return_value=dict(REF)))
    if prepared:
        value.write('dbinit.intent.json',m.row(value,'intent'))
        value.write('dbinit.directory.json',m.row(value,'directory',directory=DIR))
    return value


class Child:
    def __init__(self,*responses,returncode=0):
        self.pid=REF['pid'];self.responses=list(responses or [(b'',b'')]);self.returncode=None
        self.terminal_returncode=returncode;self.inputs=[]
    def poll(self):return self.returncode
    def communicate(self,*,input=None,timeout=None):
        self.inputs.append(input);value=self.responses.pop(0)
        if isinstance(value,Exception):raise value
        self.returncode=self.terminal_returncode;return value


def owner():
    value=SimpleNamespace(journal=journal(),_assert_owner=Mock(),_guard=Mock(),
        _verify_panel=Mock(),_directory_binding=Mock())
    value._record=lambda name,data:m.InitializationFlow._record(value,name,data)
    return value


def fresh_flow():
    value=object.__new__(m.InitializationFlow)
    value.journal=journal(prepared=False);value.claimed=False;value.original=None
    value.spawn_attempted=False;value.closed=False;value.fds={};value.directory=Path('/synthetic/x-ui')
    value.panel_fd=31;value.flow=SimpleNamespace(lock_fd=47)
    value._guard=Mock();value._assert_owner=Mock();value._verify_panel=Mock();value._open_anchor=Mock()
    def allocate():
        if not value.claimed or not value.journal.private.exists('dbinit.intent.json'):
            raise AssertionError('intent and claim must precede allocation')
        value.journal.write('dbinit.directory.json',m.row(value.journal,'directory',directory=DIR))
    value._create_directory=Mock(side_effect=allocate)
    return value


class InitializerContractTests(unittest.TestCase):
    def test_default_and_foreign_platform_refuse_before_native_or_flow_access(self):
        with self.assertRaisesRegex(m.InitializationStop,'INCLUDING_OWNER_ADMISSION_REQUIRED'):
            m.InitializationFlow(None,'unused')
        with patch.object(m.sys,'platform','win32'):
            with self.assertRaisesRegex(m.InitializationStop,'LINUX_ROOT_ONLY'):
                m.InitializationFlow(None,'unused',including_owner_admission=True)
        with patch.object(m.sys,'platform','linux'),patch.object(m.os,'geteuid',return_value=1000,create=True):
            with self.assertRaisesRegex(m.InitializationStop,'LINUX_ROOT_ONLY'):
                m.InitializationFlow(None,'unused',including_owner_admission=True)

    def test_child_environment_does_not_inherit_private_or_debug_variables(self):
        with patch.dict(os.environ,{'XUI_DEBUG':'true','XUI_DB_DSN':'synthetic-do-not-forward','PRIVATE_VALUE':'synthetic'},clear=True):
            value=m.environment('/synthetic/x-ui')
        self.assertEqual(value,dict(PATH='/usr/bin:/bin',HOME='/root',LANG='C',LC_ALL='C',
            XUI_DB_TYPE='sqlite',XUI_DB_FOLDER='/synthetic/x-ui',XUI_DEBUG='false',
            XUI_DB_JOURNAL_MODE='WAL',XUI_DB_SYNCHRONOUS='FULL'))

    def barrier(self,token):
        resource=SimpleNamespace(RLIMIT_CORE=4,setrlimit=Mock())
        with patch.dict(sys.modules,{'resource':resource}),patch.object(sys,'argv',['-c','31','47']),\
                patch.object(os,'read',return_value=token),patch.object(os,'umask') as mask,\
                patch.object(os,'set_inheritable') as inherit,patch.object(os,'execve') as execute:
            if token==b'G':exec(compile(m.BARRIER,'synthetic-barrier','exec'),{})
            else:
                with self.assertRaises(SystemExit) as caught:exec(compile(m.BARRIER,'synthetic-barrier','exec'),{})
                self.assertEqual(caught.exception.code,122)
            resource.setrlimit.assert_called_once_with(4,(0,0));mask.assert_called_once_with(0o077)
            return inherit.call_args_list,execute.call_args_list

    def test_barrier_eof_or_wrong_token_cannot_exec(self):
        for token in (b'',b'X'):
            with self.subTest(token=token):self.assertEqual(self.barrier(token),([],[]))

    def test_barrier_execs_same_fd_and_keeps_lock_without_credentials_or_server_args(self):
        inherit,execute=self.barrier(b'G')
        self.assertEqual(inherit,[call(31,True),call(47,True)])
        self.assertEqual(len(execute),1)
        args=execute[0].args
        self.assertEqual(args[:2],('/proc/self/fd/31',['x-ui','setting']))

    def test_timeout_keeps_original_and_never_resends_release(self):
        value=owner();child=Child(subprocess.TimeoutExpired('synthetic',0.01),(b'',b''))
        handle=m.OriginalInitialization(value,child)
        with self.assertRaises(m.InitializationPending) as caught:handle.wait(0.01)
        self.assertIs(caught.exception.handle,handle);self.assertIs(handle.child,child)
        self.assertEqual(handle.wait()['status'],'ORIGINAL_DBINIT_ZERO_REQUIRES_DATABASE_READBACK')
        self.assertEqual(child.inputs,[b'G',None]);self.assertTrue(handle.wait_accepted)
        self.assertEqual(value.journal.base.process_ref.call_count,1)
        value._verify_panel.assert_called_once_with()
        self.assertFalse(handle.wait()['seedCommitted']);self.assertEqual(child.inputs,[b'G',None])
        self.assertEqual(set(value.journal.private.values),{'dbinit.intent.json','dbinit.directory.json','dbinit.process.json','dbinit.exit.json'})

    def test_pipe_observation_error_is_unknown_without_another_release(self):
        value=owner();child=Child(OSError('synthetic observation failed'),(b'',b''))
        handle=m.OriginalInitialization(value,child)
        with self.assertRaises(m.InitializationPending):handle.wait()
        handle.wait();self.assertEqual(child.inputs,[b'G',None])

    def test_missing_original_process_reference_never_releases_barrier(self):
        value=owner();value.journal.base.process_ref.side_effect=FileNotFoundError('synthetic')
        child=Child();handle=m.OriginalInitialization(value,child)
        with self.assertRaises(m.InitializationPending) as caught:handle.wait()
        self.assertIs(caught.exception.handle,handle);self.assertEqual(child.inputs,[])
        self.assertFalse(handle.input_released);self.assertFalse(value.journal.private.exists('dbinit.process.json'))

    def test_different_pid_reference_refuses_before_input(self):
        value=owner();value.journal.base.process_ref.return_value=dict(REF,pid=124)
        child=Child();handle=m.OriginalInitialization(value,child)
        with self.assertRaisesRegex(m.InitializationStop,'ORIGINAL_INITIALIZER_REFERENCE_MISMATCH'):handle.wait()
        self.assertEqual(child.inputs,[])

    def test_lost_process_receipt_reply_reconciles_metadata_before_first_release(self):
        value=owner();original=value._record;lost=[True]
        def record(name,data):
            original(name,data)
            if name=='dbinit.process.json' and lost[0]:lost[0]=False;raise OSError('synthetic reply lost')
        value._record=record;child=Child();handle=m.OriginalInitialization(value,child)
        with self.assertRaises(m.InitializationPending):handle.wait()
        self.assertEqual(child.inputs,[]);handle.wait();self.assertEqual(child.inputs,[b'G'])
        self.assertEqual(value.journal.base.process_ref.call_count,1)

    def test_lost_exit_receipt_reply_keeps_collected_child_and_does_not_communicate_again(self):
        value=owner();original=value._record;lost=[True]
        def record(name,data):
            original(name,data)
            if name=='dbinit.exit.json' and lost[0]:lost[0]=False;raise OSError('synthetic reply lost')
        value._record=record;child=Child();handle=m.OriginalInitialization(value,child)
        with self.assertRaises(m.InitializationPending):handle.wait()
        self.assertTrue(handle.settled);self.assertFalse(handle.exit_recorded)
        handle.wait();self.assertTrue(handle.exit_recorded);self.assertEqual(child.inputs,[b'G'])

    def test_failed_fresh_admission_before_release_keeps_original_waitable(self):
        value=owner();value._guard.side_effect=[m.InitializationStop('synthetic stopped guard'),None,None]
        child=Child();handle=m.OriginalInitialization(value,child)
        with self.assertRaises(m.InitializationStop):handle.wait()
        self.assertEqual(child.inputs,[]);self.assertFalse(handle.input_released)
        handle.wait();self.assertEqual(child.inputs,[b'G'])

    def test_nonzero_original_is_recorded_and_never_accepted_as_seed(self):
        value=owner();child=Child(returncode=1);handle=m.OriginalInitialization(value,child)
        with self.assertRaisesRegex(m.InitializationStop,'ORIGINAL_DBINIT_NONZERO_NO_REPLAY'):handle.wait()
        self.assertEqual(value.journal.observe_original('dbinit'),'ORIGINAL_NONZERO_TERMINAL')
        self.assertTrue(handle.exit_recorded);self.assertFalse(handle.wait_accepted)

    def test_oversized_or_invalid_output_cannot_qualify_for_database_readback(self):
        for output in ((b'X'*65537,b''),(b'',b'X'*65537),('synthetic',b'')):
            value=owner();handle=m.OriginalInitialization(value,Child(output))
            with self.subTest(kind=type(output[0]).__name__),self.assertRaises(m.InitializationStop):handle.wait()
            self.assertFalse(handle.wait_accepted)
            flow=fresh_flow();flow.original=handle
            with self.assertRaisesRegex(m.InitializationStop,'ORIGINAL_ZERO_INITIALIZER_REQUIRED'):flow.database_custody()

    def test_invalid_wait_budget_cannot_release_input(self):
        child=Child();handle=m.OriginalInitialization(owner(),child)
        for timeout in (True,0,-1,31,float('nan')):
            with self.subTest(timeout=timeout),self.assertRaises(m.InitializationStop):handle.wait(timeout)
        self.assertEqual(child.inputs,[])

    def test_fresh_intent_and_directory_precede_retained_spawn_without_release(self):
        value=fresh_flow();child=Child()
        with patch.object(m.os.path,'lexists',return_value=False),patch.object(m.subprocess,'Popen',return_value=child) as popen:
            handle=value.create_original()
        self.assertIs(value.original,handle);self.assertTrue(value.claimed);self.assertEqual(child.inputs,[])
        self.assertTrue(value.journal.private.exists('dbinit.process.json'))
        self.assertEqual(popen.call_args.kwargs['pass_fds'],(31,47))
        self.assertEqual(popen.call_args.args[0][-2:],['31','47'])

    def test_allocation_failure_consumes_claim_and_cannot_spawn_on_retry(self):
        value=fresh_flow();value._create_directory.side_effect=OSError('synthetic allocation failed')
        with patch.object(m.os.path,'lexists',return_value=False),patch.object(m.subprocess,'Popen') as popen:
            with self.assertRaises(OSError):value.create_original()
            with self.assertRaisesRegex(m.InitializationStop,'NO_SECOND_DATABASE_INITIALIZER'):value.create_original()
            popen.assert_not_called()
        self.assertTrue(value.claimed);self.assertTrue(value.journal.private.exists('dbinit.intent.json'))

    def test_existing_directory_or_old_intent_never_gets_adopted(self):
        value=fresh_flow()
        with patch.object(m.os.path,'lexists',return_value=True),patch.object(m.subprocess,'Popen') as popen:
            with self.assertRaisesRegex(m.InitializationStop,'EXISTING_DATABASE_DIRECTORY_NO_INIT'):value.create_original()
            popen.assert_not_called()
        self.assertEqual(value.journal.private.values,{})
        value.journal.write('dbinit.intent.json',m.row(value.journal,'intent'))
        with patch.object(m.os.path,'lexists',return_value=False),patch.object(m.subprocess,'Popen') as popen:
            with self.assertRaisesRegex(m.InitializationStop,'ORIGINAL_DBINIT_INTENT_EXISTS_NO_REPLAY'):value.create_original()
            popen.assert_not_called()

    def test_spawn_exception_is_preserved_and_prevents_descriptor_cleanup_or_retry(self):
        value=fresh_flow()
        with patch.object(m.os.path,'lexists',return_value=False),patch.object(m.subprocess,'Popen',side_effect=OSError('synthetic unknown spawn')) as popen:
            with self.assertRaises(OSError):value.create_original()
            with self.assertRaises(m.InitializationPending) as caught:value.close()
            self.assertIs(caught.exception.handle,value)
            with self.assertRaises(m.InitializationStop):value.create_original()
            self.assertEqual(popen.call_count,1)

    def test_lost_reference_after_spawn_retains_exact_child_and_blocks_second_spawn(self):
        value=fresh_flow();value.journal.base.process_ref.side_effect=FileNotFoundError('synthetic missing ref')
        child=Child()
        with patch.object(m.os.path,'lexists',return_value=False),patch.object(m.subprocess,'Popen',return_value=child) as popen:
            with self.assertRaises(m.InitializationPending) as caught:value.create_original()
            self.assertIs(caught.exception.handle,value.original);self.assertIs(value.original.child,child)
            with self.assertRaises(m.InitializationStop):value.create_original()
            self.assertEqual(popen.call_count,1)

    def test_close_refuses_uncollected_child_and_unconfirmed_exit_receipt(self):
        for settled,recorded in ((False,False),(True,False)):
            value=fresh_flow();child=Child();child.returncode=0
            value.spawn_attempted=True;value.original=SimpleNamespace(child=child,settled=settled,exit_recorded=recorded)
            with self.subTest(settled=settled),patch.object(m.os,'close') as close:
                with self.assertRaises(m.InitializationPending):value.close()
                close.assert_not_called()

    def test_close_only_owned_descriptors_leaves_borrowed_flow_lock_and_is_idempotent(self):
        value=fresh_flow();value.custody=c;value.fds={31:DIR,32:dict(device=10,inode=21)}
        values=[SimpleNamespace(st_dev=10,st_ino=20),SimpleNamespace(st_dev=10,st_ino=21)]
        with patch.object(m.os,'fstat',side_effect=values),patch.object(m.os,'close') as close:
            value.close();value.close()
        self.assertEqual(close.call_args_list,[call(31),call(32)])
        self.assertNotIn(call(47),close.call_args_list)

    def test_live_objects_cannot_be_restored_by_pickle(self):
        for cls in (m.InitializationFlow,m.OriginalInitialization):
            with self.subTest(cls=cls),self.assertRaises(TypeError):pickle.dumps(object.__new__(cls))

    def test_digest_reads_retained_public_file_fd_and_rewinds_without_closing_it(self):
        path=HERE/('synthetic-public-digest-'+uuid.uuid4().hex+'.bin')
        raw=b'public-pinned-software-stand-in\0'*40000
        with path.open('xb') as stream:stream.write(raw)
        fd=os.open(path,os.O_RDONLY)
        try:
            os.lseek(fd,17,os.SEEK_SET)
            self.assertEqual(m.digest_fd(fd),hashlib.sha256(raw).hexdigest())
            self.assertEqual(os.read(fd,16),raw[:16])
        finally:
            try:os.close(fd)
            finally:
                self.assertEqual(path.resolve().parent,HERE.resolve())
                self.assertFalse(path.is_symlink());path.unlink()


if __name__=='__main__':unittest.main(verbosity=2)
