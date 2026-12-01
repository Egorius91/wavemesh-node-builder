"""Portable state/handle tests; kernel and systemctl are explicitly mocked."""
import copy
import importlib.util
import os
from pathlib import Path
import pickle
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,call,patch

HERE=Path(__file__).resolve().parent
def load(name):
    s=importlib.util.spec_from_file_location('control_test_'+name,HERE/(name+'.py'))
    v=importlib.util.module_from_spec(s);s.loader.exec_module(v);return v
m=load('private_admin_service_control');e=m.evidence;u=load('test_private_admin_service_unit')
OWNER=dict(u.REF,pid=600);CHILD=dict(u.REF,pid=700);SHA='c'*64


def running(*,later=False):
    ref=dict(u.REF,pid=124 if later else 123,startTicks=500 if later else 456)
    data=u.metadata(running=True);data['MainPID']=str(ref['pid'])
    if later:data['InvocationID']='d'*32
    return dict(status='OWNED_PANEL_RUNTIME_AND_LOOPBACK_METADATA',
        runtime=e.unit.active(data,ref,SHA),listener=dict(status='OWNED_IPV4_LOOPBACK_LISTENER_METADATA',
        port=u.POLICY['webPort'],inode=901 if later else 900,writeAuthority=False))


class MemoryPrivate:
    def __init__(self):self.values={};self.writes=[]
    def exists(self,name):return name in self.values
    def read(self,name):return copy.deepcopy(self.values[name])
    def write(self,name,value):
        if name in self.values:raise AssertionError('immutable')
        self.values[name]=copy.deepcopy(value);self.writes.append(name)


def evidence():
    journal=SimpleNamespace(operation_sha='a'*64,source_sha='b'*64,private=MemoryPrivate(),
        base=SimpleNamespace(process_ref=Mock(return_value=copy.deepcopy(CHILD))))
    return e.ServiceJournal(journal,owner_process=OWNER,owner_grant_sha='e'*64,unit_sha=SHA,policy_sha='f'*64)


class Child:
    def __init__(self,*responses,returncode=0):
        self.pid=CHILD['pid'];self.responses=list(responses or [(None,None)]);self.returncode=None
        self.terminal_returncode=returncode;self.inputs=[]
    def poll(self):return self.returncode
    def communicate(self,*,input=None,timeout=None):
        self.inputs.append(input);value=self.responses.pop(0)
        if isinstance(value,Exception):raise value
        self.returncode=self.terminal_returncode;return value


def owner():
    value=object.__new__(m.NativeServiceControl)
    value.owner_pid=os.getpid();value.closed=False;value.handles={};value.evidence=evidence()
    value.runtime=SimpleNamespace(journal=value.evidence.journal,flow=SimpleNamespace(lock_fd=47),
        expected_unit_sha=SHA,policy=dict(u.POLICY),stopped=Mock(),active=Mock(return_value=running()))
    value.systemctl_fd=31;value.systemctl_identity=(1,2)
    value._guard=Mock();value._verify_executables=Mock()
    return value


def begin(value,action='start',child=None):
    child=child or Child()
    with patch.object(m.subprocess,'Popen',return_value=child) as launch:handle=value.begin(action)
    return handle,launch


class EvidenceTests(unittest.TestCase):
    def test_namespace_refuses_unknown_action_kind_or_path(self):
        value=evidence()
        for action,kind in (('reload','intent'),('../start','intent'),('start','secret')):
            with self.assertRaises(e.ServiceJournalStop):value.name(action,kind)

    def test_public_shape_refuses_credentials_and_write_authority(self):
        value=evidence();row=value.row('start','intent',before=None)
        for key in ('username','password','writeAuthority'):
            with self.assertRaisesRegex(e.ServiceJournalStop,'PUBLIC_SERVICE_FIELDS_ONLY'):
                value.record('start','intent',dict(row,**{key:'synthetic-do-not-accept'}))

    def test_immutable_exact_record_settles_without_second_write(self):
        value=evidence();row=value.row('start','intent',before=None)
        value.record('start','intent',row);value.record('start','intent',copy.deepcopy(row))
        self.assertEqual(value.private.writes,['panel-control-start.intent.json'])

    def test_foreign_source_or_owner_cannot_rebind_existing_evidence(self):
        value=evidence();row=value.row('start','intent',before=None)
        for key,bad in (('sourceSha256','0'*64),('ownerProcess',CHILD)):
            with self.assertRaisesRegex(e.ServiceJournalStop,'SAME_ORIGINAL_SERVICE_BINDING_REQUIRED'):
                value.record('start','intent',dict(row,**{key:bad}))

    def test_controller_receipt_requires_original_intent(self):
        value=evidence()
        with self.assertRaises(KeyError):value.record('start','process',value.row('start','process',commandProcess=CHILD))

    def test_exit_must_belong_to_original_controller(self):
        value=evidence();value.record('start','intent',value.row('start','intent',before=None))
        value.record('start','process',value.row('start','process',commandProcess=CHILD))
        with self.assertRaisesRegex(e.ServiceJournalStop,'ORIGINAL_CONTROLLER_BINDING_REQUIRED'):
            value.record('start','exit',value.row('start','exit',commandProcess=dict(CHILD,startTicks=999),returncode=0))

    def test_runtime_readback_cannot_precede_controller_exit(self):
        value=evidence();value.record('start','intent',value.row('start','intent',before=None))
        with self.assertRaises(KeyError):
            value.record('start','readback',value.row('start','readback',observation=m.public_running(running())))

    def test_nonzero_controller_cannot_be_reported_as_accepted_runtime(self):
        value=evidence();value.record('start','intent',value.row('start','intent',before=None))
        value.record('start','process',value.row('start','process',commandProcess=CHILD))
        value.record('start','exit',value.row('start','exit',commandProcess=CHILD,returncode=1))
        with self.assertRaisesRegex(e.ServiceJournalStop,'ZERO_CONTROLLER_EXIT_BEFORE_RUNTIME_READBACK_REQUIRED'):
            value.record('start','readback',value.row('start','readback',observation=m.public_running(running())))

    def test_start_requires_stopped_intent_restart_requires_running_intent(self):
        value=evidence()
        for action,before in (('start',m.public_running(running())),('restart',None),('stop',None)):
            with self.assertRaises(e.ServiceJournalStop):value.record(action,'intent',value.row(action,'intent',before=before))

    def test_restart_readback_requires_new_invocation_and_process(self):
        value=evidence();before=m.public_running(running())
        value.record('restart','intent',value.row('restart','intent',before=before))
        value.record('restart','process',value.row('restart','process',commandProcess=CHILD))
        value.record('restart','exit',value.row('restart','exit',commandProcess=CHILD,returncode=0))
        with self.assertRaises(e.unit.UnitStop):value.record('restart','readback',value.row('restart','readback',observation=before))


class ControlTests(unittest.TestCase):
    def test_default_and_windows_refuse_before_runtime_access(self):
        class NoAccess:
            def __getattribute__(self,name):raise AssertionError('runtime accessed')
        for grant in (False,1,'yes',None):
            with self.assertRaisesRegex(m.ServiceControlStop,'INCLUDING_OWNER_ADMISSION_REQUIRED'):
                m.NativeServiceControl(NoAccess(),including_owner_admission=grant)
        with patch.object(m.sys,'platform','win32'):
            with self.assertRaisesRegex(m.ServiceControlStop,'LINUX_ROOT_ONLY'):
                m.NativeServiceControl(NoAccess(),including_owner_admission=True)

    def test_live_controller_and_original_handle_are_not_serializable(self):
        value=owner();handle,_=begin(value)
        for item in (value,handle):
            with self.assertRaises(TypeError):pickle.dumps(item)

    def test_launch_is_fixed_no_shell_no_inherited_private_environment(self):
        value=owner()
        with patch.dict(os.environ,{'PRIVATE_SENTINEL':'synthetic-do-not-forward','DBUS_SYSTEM_BUS_ADDRESS':'synthetic'}):
            handle,launch=begin(value)
        args=launch.call_args.args[0];kwargs=launch.call_args.kwargs
        self.assertEqual(args[:4],['/usr/bin/python3','-I','-B','-c']);self.assertEqual(args[4],m.BARRIER)
        self.assertEqual(args[5:],['31','47','start']);self.assertEqual(kwargs['pass_fds'],(31,47))
        self.assertEqual(kwargs['env'],dict(PATH='/usr/bin:/bin',LANG='C',LC_ALL='C'))
        self.assertEqual(kwargs['stdout'],subprocess.DEVNULL);self.assertEqual(kwargs['stderr'],subprocess.DEVNULL)
        self.assertNotIn('shell',kwargs);self.assertFalse(handle.input_released)

    def test_timeout_keeps_original_and_never_resends_release(self):
        value=owner();child=Child(subprocess.TimeoutExpired('synthetic',0.01),(None,None));handle,launch=begin(value,child=child)
        with self.assertRaises(m.ServiceControlPending) as caught:handle.wait(0.01)
        self.assertIs(caught.exception.handle,handle);self.assertIs(handle.child,child)
        result=handle.wait();self.assertTrue(handle.accepted);self.assertEqual(child.inputs,[b'G',None])
        self.assertFalse(result['loginVerified']);self.assertEqual(launch.call_count,1)
        self.assertEqual(value.runtime.journal.base.process_ref.call_count,1)
        handle.wait();self.assertEqual(child.inputs,[b'G',None])

    def test_pipe_error_retains_handle_without_second_release(self):
        value=owner();child=Child(OSError('synthetic'),(None,None));handle,_=begin(value,child=child)
        with self.assertRaises(m.ServiceControlPending):handle.wait()
        handle.wait();self.assertEqual(child.inputs,[b'G',None])

    def test_reference_loss_never_releases_barrier_or_spawns_replacement(self):
        value=owner();handle,launch=begin(value);value.runtime.journal.base.process_ref.side_effect=OSError('synthetic')
        with self.assertRaises(m.ServiceControlPending):handle.wait()
        self.assertEqual(handle.child.inputs,[]);self.assertFalse(handle.input_released);self.assertEqual(launch.call_count,1)
        value.runtime.journal.base.process_ref.side_effect=None;handle.wait()
        self.assertEqual(handle.child.inputs,[b'G'])

    def test_intent_reply_loss_resumes_same_claim_before_first_spawn(self):
        value=owner();original=value.evidence.private.write
        def lose(name,data):
            original(name,data)
            if name.endswith('.intent.json'):raise OSError('synthetic lost reply')
        value.evidence.private.write=lose
        with patch.object(m.subprocess,'Popen',return_value=Child()) as launch:
            with self.assertRaises(m.ServiceControlPending) as caught:value.begin('start')
            handle=caught.exception.handle;self.assertIs(value.handles['start'],handle);launch.assert_not_called()
            handle.wait();self.assertEqual(launch.call_count,1)
        self.assertEqual(value.evidence.private.writes.count('panel-control-start.intent.json'),1)

    def test_process_reply_loss_keeps_original_barrier_closed(self):
        value=owner();handle,_=begin(value);original=value.evidence.private.write
        def lose(name,data):
            original(name,data)
            if name.endswith('.process.json'):raise OSError('synthetic lost reply')
        value.evidence.private.write=lose
        with self.assertRaises(m.ServiceControlPending):handle.wait()
        self.assertEqual(handle.child.inputs,[]);handle.wait();self.assertEqual(handle.child.inputs,[b'G'])

    def test_exit_reply_loss_does_not_repeat_command(self):
        value=owner();handle,_=begin(value);original=value.evidence.private.write
        def lose(name,data):
            original(name,data)
            if name.endswith('.exit.json'):raise OSError('synthetic lost reply')
        value.evidence.private.write=lose
        with self.assertRaises(m.ServiceControlPending):handle.wait()
        handle.wait();self.assertEqual(handle.child.inputs,[b'G']);self.assertTrue(handle.accepted)

    def test_readback_reply_loss_reuses_same_observation(self):
        value=owner();handle,_=begin(value);original=value.evidence.private.write
        def lose(name,data):
            original(name,data)
            if name.endswith('.readback.json'):raise OSError('synthetic lost reply')
        value.evidence.private.write=lose
        with self.assertRaises(m.ServiceControlPending):handle.wait()
        self.assertEqual(value.runtime.active.call_count,1);value.runtime.active.side_effect=AssertionError('must reuse original observation')
        handle.wait();self.assertTrue(handle.accepted);self.assertEqual(handle.child.inputs,[b'G'])

    def test_zero_exit_with_runtime_not_ready_can_only_reobserve_same_child(self):
        value=owner();handle,_=begin(value);value.runtime.active.side_effect=[OSError('synthetic not ready'),running()]
        with self.assertRaises(m.ServiceControlPending):handle.wait()
        self.assertTrue(handle.exit_recorded);self.assertFalse(handle.accepted)
        handle.wait();self.assertEqual(handle.child.inputs,[b'G']);self.assertTrue(handle.accepted)

    def test_nonzero_exit_is_not_runtime_acceptance_or_retry_permission(self):
        value=owner();handle,_=begin(value,child=Child(returncode=1))
        with self.assertRaisesRegex(m.ServiceControlStop,'ORIGINAL_SERVICE_COMMAND_NONZERO_NO_REPLAY'):handle.wait()
        self.assertTrue(handle.exit_recorded);self.assertFalse(handle.accepted);value.runtime.active.assert_not_called()
        with self.assertRaises(m.ServiceControlStop):value.begin('restart')

    def test_unknown_spawn_is_consumed_and_cannot_spawn_again(self):
        value=owner()
        with patch.object(m.subprocess,'Popen',side_effect=OSError('synthetic spawn unknown')) as launch:
            with self.assertRaises(m.ServiceControlPending) as caught:value.begin('start')
            with self.assertRaisesRegex(m.ServiceControlStop,'ORIGINAL_SERVICE_SPAWN_UNKNOWN_NO_REPLAY'):caught.exception.handle.launch()
            self.assertEqual(launch.call_count,1)
        with self.assertRaises(m.ServiceControlStop):value.begin('start')

    def test_saved_records_are_not_a_fresh_command_capability(self):
        value=owner();value.evidence.record('start','intent',value.evidence.row('start','intent',before=None))
        with patch.object(m.subprocess,'Popen') as launch:
            with self.assertRaisesRegex(m.ServiceControlStop,'SAVED_SERVICE_EVIDENCE_CANNOT_AUTHORIZE_REPLAY'):value.begin('start')
            launch.assert_not_called()

    def test_unsettled_original_blocks_all_new_mutations_and_close(self):
        value=owner();handle,_=begin(value)
        for action in ('restart','stop'):
            with self.assertRaisesRegex(m.ServiceControlStop,'UNSETTLED_ORIGINAL_SERVICE_COMMAND_NO_NEW_MUTATION'):value.begin(action)
        with patch.object(m.os,'close') as closed:
            with self.assertRaises(m.ServiceControlStop):value.close()
            closed.assert_not_called()

    def test_controlled_restart_accepts_new_process_and_stop_accepts_stopped_unit(self):
        value=owner();first,_=begin(value);first.wait()
        restart,_=begin(value,'restart');value.runtime.active.return_value=running(later=True)
        # Release precondition observes the original runtime before systemctl.
        value.runtime.active.side_effect=[running(),running(later=True)]
        result=restart.wait();self.assertTrue(restart.accepted)
        self.assertNotEqual(first.observation['runtime'],result['observation']['runtime'])
        value.runtime.active.side_effect=None;value.runtime.active.return_value=running(later=True)
        stop,_=begin(value,'stop');self.assertEqual(stop.wait()['observation']['status'],'OWNED_PANEL_STOPPED_READBACK')
        self.assertTrue(stop.accepted)
        with self.assertRaises(m.ServiceControlStop):value.begin('restart')

    def test_same_runtime_after_restart_is_unverified_no_second_command(self):
        value=owner();first,_=begin(value);first.wait();handle,launch=begin(value,'restart')
        with self.assertRaises(m.ServiceControlPending):handle.wait()
        self.assertTrue(handle.exit_recorded);self.assertFalse(handle.accepted);self.assertEqual(launch.call_count,1)

    def test_external_manual_restart_is_not_adopted_as_our_original_runtime(self):
        for action in ('restart','stop'):
            value=owner();first,_=begin(value);first.wait();value.runtime.active.return_value=running(later=True)
            with patch.object(m.subprocess,'Popen') as launch:
                with self.assertRaisesRegex(m.ServiceControlStop,'LAST_ORIGINAL_ACCEPTED_PANEL_RUNTIME_REQUIRED'):value.begin(action)
                launch.assert_not_called()

    def test_wait_limit_rejects_bool_zero_or_unbounded_before_communicate(self):
        value=owner();handle,_=begin(value)
        for timeout in (True,0,-1,31,'10'):
            with self.assertRaises(m.ServiceControlStop):handle.wait(timeout)
        self.assertEqual(handle.child.inputs,[])

    def barrier(self,token,action='start'):
        resource=SimpleNamespace(RLIMIT_CORE=4,setrlimit=Mock())
        with patch.dict(sys.modules,{'resource':resource}),patch.object(sys,'argv',['-c','31','47',action]),\
             patch.object(os,'read',return_value=token),patch.object(os,'umask'),patch.object(os,'set_inheritable'),\
             patch.object(os,'execve') as execute:
            if token==b'G' and action in ('start','restart','stop'):exec(compile(m.BARRIER,'synthetic-barrier','exec'),{})
            else:
                with self.assertRaises(SystemExit):exec(compile(m.BARRIER,'synthetic-barrier','exec'),{})
            resource.setrlimit.assert_called_once_with(4,(0,0));return execute.call_args_list

    def test_barrier_eof_or_invalid_action_never_execs(self):
        for token,action in ((b'','start'),(b'X','start'),(b'G','enable')):
            self.assertEqual(self.barrier(token,action),[])

    def test_barrier_execs_same_controller_pid_fixed_unit_and_clean_environment(self):
        for action in ('start','restart','stop'):
            calls=self.barrier(b'G',action);self.assertEqual(len(calls),1)
            self.assertEqual(calls[0].args,('/proc/self/fd/31',['systemctl','--no-ask-password',action,'x-ui.service'],
                dict(PATH='/usr/bin:/bin',LANG='C',LC_ALL='C')))


if __name__=='__main__':unittest.main(verbosity=2)
