"""Portable state/order/failure checks. No Linux, FD or service proof here."""
import copy
import importlib.util
import json
from pathlib import Path
import pickle
import subprocess
import unittest
from unittest import mock

HERE=Path(__file__).resolve().parent
def load(name):
    spec=importlib.util.spec_from_file_location('test_'+name,HERE/(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
f=load('private_admin_flow');j=load('private_admin_journal')
OP='a'*64;SOURCE='b'*64
REF=dict(pid=123,bootId='12345678-1234-1234-1234-123456789abc',startTicks=456)


class MemoryPrivate:
    def __init__(self,events=None):self.values={};self.events=events if events is not None else []
    def exists(self,name):return name in self.values
    def read(self,name):return copy.deepcopy(self.values[name])
    def write(self,name,value):
        if name in self.values:raise AssertionError('immutable memory fixture')
        self.events.append('write:'+name);self.values[name]=copy.deepcopy(value)
    def close(self):self.events.append('global-close')


def journal(events=None,operation=OP):
    value=object.__new__(j.OperationJournal);value.operation_sha=operation;value.source_sha=SOURCE
    value.mode='synthetic-offline';value.machine_sha='c'*64;value.private=MemoryPrivate(events)
    class Base:
        calls=0
        def process_ref(self,pid):self.calls+=1;return dict(REF,pid=pid)
    value.base=Base();return value


def protocol():
    return dict(schema=1,operationSha256=OP,username='wm-edis-'+'A'*22,bcrypt='$2a$10$'+'B'*53)


def fake_flow(events=None,global_store=None,operation=OP):
    events=events if events is not None else []
    value=object.__new__(f.CredentialFlow);value.journal=journal(events,operation)
    value.owner_grant_sha='d'*64;value.create_claimed=False;value.closed=False;value.handles=[];value.fds=[]
    value.credential=HERE/'never-created-test-credential.json';value.parent_fd=90
    value.global_private=global_store if global_store is not None else MemoryPrivate(events)
    value._open_lock=lambda **kwargs:events.append('lock')
    value._guard=lambda:events.append('guard')
    value._verify_worker=lambda:events.append('worker-pin')
    value._verify_credential=lambda *args,**kwargs:events.append('credential-metadata')
    value._spawn=lambda *args,**kwargs:events.append('spawn') or 'known-original-handle'
    return value


class FakeChild:
    pid=123
    def __init__(self,*,timeout=False,stdout=f.PUBLIC_CREATE):
        self.returncode=None;self.calls=[];self.timeout=timeout;self.stdout=stdout
    def communicate(self,input=None,timeout=None):
        self.calls.append(input)
        if self.timeout and len(self.calls)==1:raise subprocess.TimeoutExpired('public-fixed-helper',timeout)
        self.returncode=0;return self.stdout,b''
    def poll(self):return self.returncode


class PortablePrivateFlow(unittest.TestCase):
    def setUp(self):
        # A symbolic flag only in mocked allocation-order tests. The production
        # constructor still refuses Windows; this cannot establish O_NOFOLLOW.
        flag=mock.patch.object(f.os,'O_NOFOLLOW',1<<30,create=True)
        flag.start();self.addCleanup(flag.stop)

    def test_default_does_not_authorize_an_intent(self):
        value=journal()
        for kwargs in ({},{'admitted':1},{'admitted':False}):
            with self.subTest(kwargs=kwargs),self.assertRaises(f.FlowStop):f.claim_fresh_intent(value,**kwargs)
        self.assertEqual(value.private.values,{})

    def test_saved_intent_after_cleanup_does_not_authorize_fresh_capability(self):
        value=journal();f.claim_fresh_intent(value,admitted=True)
        with self.assertRaises(f.FlowStop):f.claim_fresh_intent(value,admitted=True)
        self.assertEqual(set(value.private.values),{'credential.intent.json'})

    def test_fresh_capability_is_single_use(self):
        cap=f.claim_fresh_intent(journal(),admitted=True);launch=mock.Mock(return_value='handle')
        self.assertEqual(f.launch_fresh_once(cap,launch),'handle')
        with self.assertRaises(f.FlowStop):f.launch_fresh_once(cap,launch)
        launch.assert_called_once()

    def test_unknown_launch_consumes_capability_without_replay(self):
        cap=f.claim_fresh_intent(journal(),admitted=True);launch=mock.Mock(side_effect=TimeoutError('synthetic unknown'))
        with self.assertRaises(TimeoutError):f.launch_fresh_once(cap,launch)
        with self.assertRaises(f.FlowStop):f.launch_fresh_once(cap,launch)
        launch.assert_called_once()

    def test_capability_cannot_come_from_serialized_state_or_other_process(self):
        cap=f.claim_fresh_intent(journal(),admitted=True)
        with self.assertRaises(TypeError):pickle.dumps(cap)
        with self.assertRaises(f.FlowStop):f.launch_fresh_once({'journal':'synthetic'},mock.Mock())
        with mock.patch.object(f.os,'getpid',return_value=cap.pid+1),self.assertRaises(f.FlowStop):
            f.launch_fresh_once(cap,mock.Mock())

    def test_global_and_local_intents_precede_allocation_and_only_spawn(self):
        events=[];flow=fake_flow(events)
        with mock.patch.object(f.os.path,'lexists',return_value=False),\
                mock.patch.object(f.os,'open',side_effect=lambda *a,**kw:events.append('allocate') or 91) as opened,\
                mock.patch.object(f.os,'fsync'):
            self.assertEqual(flow.create_original(),'known-original-handle')
            with self.assertRaises(f.FlowStop):flow.create_original()
        self.assertLess(events.index('write:credential-owner.intent.json'),events.index('write:credential.intent.json'))
        self.assertLess(events.index('write:credential.intent.json'),events.index('allocate'))
        self.assertLess(events.index('allocate'),events.index('spawn'));self.assertEqual(events.count('spawn'),1)
        opened.assert_called_once()

    def test_new_operation_and_missing_file_do_not_reset_global_original(self):
        shared=MemoryPrivate();first=fake_flow(global_store=shared)
        with mock.patch.object(f.os.path,'lexists',return_value=False),\
                mock.patch.object(f.os,'open',return_value=91),mock.patch.object(f.os,'fsync'):
            first.create_original()
        original=copy.deepcopy(shared.values)
        second=fake_flow(global_store=shared,operation='e'*64)
        with mock.patch.object(f.os.path,'lexists',return_value=False),mock.patch.object(f.os,'open') as opened:
            with self.assertRaises(f.FlowStop):second.create_original()
            opened.assert_not_called()
        self.assertEqual(shared.values,original);self.assertEqual(second.journal.private.values,{})

    def test_allocation_failure_keeps_original_and_cannot_restart(self):
        shared=MemoryPrivate();flow=fake_flow(global_store=shared)
        with mock.patch.object(f.os.path,'lexists',return_value=False),\
                mock.patch.object(f.os,'open',side_effect=OSError('synthetic allocation failure')) as opened:
            with self.assertRaises(OSError):flow.create_original()
            with self.assertRaises(f.FlowStop):flow.create_original()
            opened.assert_called_once()
        self.assertIn('credential.intent.json',flow.journal.private.values)
        replacement=fake_flow(global_store=shared)
        with mock.patch.object(f.os.path,'lexists',return_value=False),mock.patch.object(f.os,'open') as opened:
            with self.assertRaises(f.FlowStop):replacement.create_original()
            opened.assert_not_called()

    def test_projection_is_typed_private_and_not_serializable(self):
        raw=json.dumps(protocol()).encode();value=f.PrivateProjection(raw,OP)
        self.assertEqual(set(value.for_private_sqlite()),{'schema','operationSha256','username','bcrypt'})
        self.assertNotIn(protocol()['username'],repr(value));self.assertNotIn(protocol()['bcrypt'],repr(value))
        with self.assertRaises(TypeError):pickle.dumps(value)

    def test_malformed_private_payload_never_reaches_error_text(self):
        raw=json.dumps(protocol()).encode();secret='synthetic-secret-never-return'
        values=[raw[:-1]+b',"schema":1}',json.dumps(dict(protocol(),password=secret)).encode(),b'x'*2049,
                json.dumps(dict(protocol(),operationSha256='f'*64)).encode()]
        for candidate in values:
            with self.subTest(size=len(candidate)),self.assertRaises(f.FlowStop) as caught:f.PrivateProjection(candidate,OP)
            self.assertNotIn(secret,str(caught.exception));self.assertNotIn(protocol()['bcrypt'],str(caught.exception))

    def test_timeout_keeps_original_handle_and_repoll_does_not_resend_input(self):
        flow=fake_flow();flow.journal.write('credential.intent.json',f._row(flow.journal,'intent'))
        child=FakeChild(timeout=True);handle=f.OriginalWorker(flow,child,99,98,b'public-input',reading=False)
        with mock.patch.object(f.os,'read',return_value=json.dumps(protocol()).encode()) as read:
            with self.assertRaises(f.FlowPending) as pending:handle.wait(timeout=1)
            self.assertIs(pending.exception.handle,handle)
            self.assertNotIn('credential.exit.json',flow.journal.private.values)
            value=handle.wait(timeout=1);self.assertIs(handle.wait(timeout=1),value)
            read.assert_called_once()
        self.assertEqual(child.calls,[b'public-input',None]);self.assertEqual(flow.journal.base.calls,1)
        self.assertEqual(flow.journal.read('credential.exit.json')['process'],REF)

    def test_unexpected_public_output_is_withheld(self):
        flow=fake_flow();flow.journal.write('credential.intent.json',f._row(flow.journal,'intent'))
        child=FakeChild(stdout=b'synthetic-private-output');handle=f.OriginalWorker(flow,child,99,98,b'public-input',reading=False)
        with mock.patch.object(f.os,'read') as read,self.assertRaises(f.FlowStop) as caught:handle.wait()
        read.assert_not_called();self.assertNotIn('synthetic-private-output',str(caught.exception))

    def test_close_cannot_drop_uncollected_or_live_original_handle(self):
        flow=fake_flow();child=FakeChild();handle=f.OriginalWorker(flow,child,99,98,b'public',reading=False)
        flow.handles=[handle];flow.fds=[91]
        with mock.patch.object(f.os,'close') as close:
            with self.assertRaises(f.FlowPending):flow.close()
            child.returncode=0
            with self.assertRaises(f.FlowPending):flow.close()
            close.assert_not_called()
            handle.settled=True;flow.close();flow.close();close.assert_called_once_with(91)
        self.assertTrue(flow.closed)

    def test_constructor_refuses_without_actual_admission_or_linux(self):
        with mock.patch.object(f.subprocess,'Popen') as popen,mock.patch.object(f.os,'open') as opened:
            with self.assertRaises(f.FlowStop):f.CredentialFlow(journal(),HERE/'unused')
            with mock.patch.object(f.sys,'platform','win32'),self.assertRaises(f.FlowStop):
                f.CredentialFlow(journal(),HERE/'unused',owner_grant_sha='d'*64,including_owner_admission=True)
            popen.assert_not_called();opened.assert_not_called()

    def test_global_reader_does_not_adopt_foreign_operation(self):
        flow=fake_flow();flow._claim_global()
        flow.owner_grant_sha='f'*64 # a new READ grant need not overwrite the old original grant.
        flow._verify_global()
        other=fake_flow(global_store=flow.global_private,operation='e'*64)
        with self.assertRaises(f.FlowStop):other._verify_global()
        self.assertEqual(flow.global_private.read('credential-owner.intent.json')['ownerGrantSha256'],'d'*64)
        flow.global_private.values['credential-owner.intent.json']['schema']=True
        with self.assertRaises(f.FlowStop):flow._verify_global()


if __name__=='__main__':unittest.main(verbosity=2)
