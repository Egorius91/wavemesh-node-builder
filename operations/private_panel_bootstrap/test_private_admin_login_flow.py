"""Private login handle/evidence faults; native kernel/child are explicitly mocked."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import pickle
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

HERE=Path(__file__).resolve().parent
def load(name):
    s=importlib.util.spec_from_file_location('login_test_'+name,HERE/(name+'.py'))
    v=importlib.util.module_from_spec(s);s.loader.exec_module(v);return v
m=load('private_admin_login_flow');a=m.audit;c=load('test_private_admin_service_control')
CHILD=copy.deepcopy(c.CHILD)
EXPECTED=m.control_core.public_running(c.running())
CHALLENGE=dict(schema=1,ordinal=1,serverPort=c.u.POLICY['webPort'],clientPort=49877)


def peer(ordinal=1):
    return dict(status='OWNED_ESTABLISHED_IPV4_LOOPBACK_PEER_METADATA',serverPort=CHALLENGE['serverPort'],
        clientPort=49876+ordinal,inode=1000+ordinal,writeAuthority=False,ordinal=ordinal,
        runtime=copy.deepcopy(EXPECTED['runtime']),listenerInode=EXPECTED['listener']['inode'])


def owner():
    value=object.__new__(m.NativePrivateLogin);value.owner_pid=os.getpid();value.closed=False;value.handles={}
    value.control=c.owner();value.runtime=value.control.runtime
    value.runtime.flow._verify_credential=Mock();value.runtime.established_peer=Mock(return_value=peer())
    value.control.handles['start']=SimpleNamespace(accepted=True,observation=copy.deepcopy(EXPECTED))
    value.evidence=a.LoginJournal(value.control,m.flow_core.WORKER_SHA);value._guard=Mock()
    value._same_runtime=Mock(return_value=copy.deepcopy(EXPECTED))
    return value


class Child:
    def __init__(self,*responses,returncode=0):
        self.pid=CHILD['pid'];self.returncode=None;self.terminal_returncode=returncode
        self.responses=list(responses or [(a.PUBLIC_STDOUT,b'')]);self.inputs=[];self.stdin=SimpleNamespace(close=Mock())
    def poll(self):return self.returncode
    def communicate(self,*,input=None,timeout=None):
        self.inputs.append(input);out=self.responses.pop(0)
        if isinstance(out,Exception):raise out
        self.returncode=self.terminal_returncode;return out


def handle(*,child=None):
    value=owner();h=m.OriginalPrivateLogin(value,'initial',EXPECTED);value.handles['initial']=h
    h.child=child or Child();h.reference=copy.deepcopy(CHILD);h.spawn_attempted=True;h.reader=11
    h._private_input=b'synthetic-private-projection-never-publish';h._receive_challenge=Mock()
    h.record('intent',expectedRuntime=h.expected);h.record('process',process=h.reference)
    return value,h


def set_peer(h,ordinal):
    h.pending=dict(CHALLENGE,ordinal=ordinal,clientPort=49876+ordinal)
    h.peer_proof=None;h.ack_attempted=False;h.ack_bytes=None
    h.owner.runtime.established_peer.return_value=peer(ordinal)


def approve_three(h):
    with patch.object(m.os,'write',return_value=1):
        for ordinal in range(1,4):set_peer(h,ordinal);h._advance_peer()


class LoginEvidenceTests(unittest.TestCase):
    def test_exact_intent_settles_without_second_write(self):
        value=owner();data=value.evidence.row('initial','intent',expectedRuntime=EXPECTED)
        value.evidence.record('initial','intent',data);value.evidence.record('initial','intent',copy.deepcopy(data))
        self.assertEqual(value.evidence.private.writes,['panel-login-initial.intent.json'])

    def test_public_evidence_refuses_password_projection_or_unknown_kind(self):
        value=owner();data=value.evidence.row('initial','intent',expectedRuntime=EXPECTED)
        for key in ('password','username','expectedProjection'):
            with self.assertRaisesRegex(a.LoginJournalStop,'PUBLIC_LOGIN_FIELDS_ONLY'):
                value.evidence.record('initial','intent',dict(data,**{key:'synthetic'}))
        with self.assertRaises(a.LoginJournalStop):value.evidence.name('initial','replay')

    def test_peer_requires_original_child_and_sequential_approval(self):
        value,h=handle()
        with self.assertRaises(m.LoginFlowPending):h.record('peer-2',process=CHILD,peer=peer(2))
        with self.assertRaisesRegex(a.LoginJournalStop,'ORIGINAL_LOGIN_CHILD_REQUIRED'):
            value.evidence.record('initial','peer-1',value.evidence.row('initial','peer-1',process=dict(CHILD,startTicks=999),peer=peer()))

    def test_peer_must_bind_original_panel_and_listener(self):
        value,h=handle();bad=peer();bad['listenerInode']+=1
        with self.assertRaises(m.LoginFlowPending):h.record('peer-1',process=CHILD,peer=bad)
        self.assertFalse(value.evidence.exists('initial','peer-1'))

    def test_known_single_approval_byte_requires_existing_peer(self):
        value,h=handle()
        with self.assertRaises(m.LoginFlowPending):h.record('approved-1',process=CHILD,ordinal=1,bytesWritten=1)
        h.record('peer-1',process=CHILD,peer=peer())
        for size in (True,0,2):
            with self.assertRaises(m.LoginFlowPending):h.record('approved-1',process=CHILD,ordinal=1,bytesWritten=size)

    def test_nonzero_helper_cannot_create_login_readback(self):
        value,h=handle();h.record('exit',process=CHILD,returncode=75)
        with self.assertRaises(m.LoginFlowPending):h.record('readback',runtime=EXPECTED,proof=a.PUBLIC_PROOF)

    def test_terminal_child_cannot_add_more_peer_approvals(self):
        value,h=handle();h.record('exit',process=CHILD,returncode=75)
        with self.assertRaises(m.LoginFlowPending):h.record('peer-1',process=CHILD,peer=peer())

    def test_saved_record_with_different_intent_digest_is_refused_on_read(self):
        value,h=handle();name=value.evidence.name('initial','process')
        value.evidence.private.values[name]['intentSha256']='0'*64
        with self.assertRaisesRegex(a.LoginJournalStop,'ORIGINAL_LOGIN_INTENT_DIGEST_REQUIRED'):value.evidence.read('initial','process')


class LoginHandleTests(unittest.TestCase):
    def test_peer_is_durable_before_the_single_approval_byte(self):
        value,h=handle();set_peer(h,1)
        def write(fd,data):
            self.assertTrue(value.evidence.exists('initial','peer-1'));self.assertEqual(data,b'G')
            self.assertEqual(h.approved,[]);return 1
        with patch.object(m.os,'write',side_effect=write) as sent:h._advance_peer()
        sent.assert_called_once();self.assertEqual(len(h.approved),1)
        self.assertTrue(value.evidence.exists('initial','approved-1'))

    def test_lost_peer_receipt_reply_does_not_send_until_settled_and_resampled(self):
        value,h=handle();set_peer(h,1);original=value.evidence.private.write
        def lose(name,data):
            original(name,data)
            if name.endswith('.peer-1.json'):raise OSError('synthetic lost reply')
        value.evidence.private.write=lose
        with patch.object(m.os,'write',return_value=1) as sent:
            with self.assertRaises(m.LoginFlowPending):h._advance_peer()
            sent.assert_not_called();h._advance_peer();sent.assert_called_once()
        self.assertEqual(value.runtime.established_peer.call_count,2);self.assertEqual(len(h.approved),1)

    def test_lost_approval_receipt_reply_never_resends_G(self):
        value,h=handle();set_peer(h,1);original=value.evidence.private.write
        def lose(name,data):
            original(name,data)
            if name.endswith('.approved-1.json'):raise OSError('synthetic lost reply')
        value.evidence.private.write=lose
        with patch.object(m.os,'write',return_value=1) as sent:
            with self.assertRaises(m.LoginFlowPending):h._advance_peer()
            self.assertTrue(h.ack_attempted);self.assertEqual(h.ack_bytes,1)
            value.runtime.established_peer.side_effect=AssertionError('already sent approval cannot be recreated')
            h._advance_peer();sent.assert_called_once()
        self.assertEqual(len(h.approved),1)

    def test_unknown_approval_write_is_consumed_and_cannot_be_replayed(self):
        value,h=handle();set_peer(h,1)
        with patch.object(m.os,'write',side_effect=OSError('synthetic write unknown')) as sent:
            with self.assertRaises(m.LoginFlowPending):h._advance_peer()
            with self.assertRaisesRegex(m.LoginFlowStop,'ORIGINAL_PEER_APPROVAL_WRITE_UNKNOWN_NO_REPLAY'):h._advance_peer()
            sent.assert_called_once()
        self.assertEqual(h.approved,[]);self.assertFalse(value.evidence.exists('initial','approved-1'))

    def test_own_child_birth_change_refuses_before_approval_write(self):
        value,h=handle();set_peer(h,1);value.runtime.journal.base.process_ref.return_value=dict(CHILD,startTicks=999)
        with patch.object(m.os,'write') as sent:
            with self.assertRaisesRegex(m.LoginFlowStop,'SAME_ORIGINAL_LOGIN_CHILD_REQUIRED'):h._advance_peer()
            sent.assert_not_called()

    def test_panel_change_after_peer_metadata_loss_is_not_new_approval(self):
        value,h=handle();set_peer(h,1);h.peer_proof=peer();value.runtime.established_peer.return_value=dict(peer(),inode=9999)
        with patch.object(m.os,'write') as sent:
            with self.assertRaisesRegex(m.LoginFlowStop,'ORIGINAL_ESTABLISHED_PEER_REQUIRED_AFTER_METADATA_LOSS'):h._advance_peer()
            sent.assert_not_called()

    def test_kernel_peer_refusal_never_writes_approval(self):
        value,h=handle();set_peer(h,1);value.runtime.established_peer.side_effect=RuntimeError('synthetic peer absent')
        with patch.object(m.os,'write') as sent:
            with self.assertRaises(RuntimeError):h._advance_peer()
            sent.assert_not_called()

    def test_timeout_keeps_original_input_and_original_child(self):
        child=Child(subprocess.TimeoutExpired('synthetic',0.01),(a.PUBLIC_STDOUT,b''));value,h=handle(child=child);approve_three(h)
        h._advance_peer=Mock()
        with patch.object(m.time,'monotonic',side_effect=[0,0,1]):
            with self.assertRaises(m.LoginFlowPending) as caught:h.wait(0.1)
        self.assertIs(caught.exception.handle,h);self.assertIs(h.child,child)
        result=h.wait();self.assertEqual(child.inputs,[b'synthetic-private-projection-never-publish',None])
        self.assertTrue(h.accepted);self.assertEqual(result['loginPosts'],1)

    def test_unknown_approval_can_reap_terminal_original_without_any_new_G(self):
        child=Child((b'',b'fixed refusal'),returncode=75);child.returncode=75
        value,h=handle(child=child);set_peer(h,1);h.input_released=True;h.ack_attempted=True;h.ack_bytes=None
        with patch.object(m.os,'write') as sent:
            with self.assertRaisesRegex(m.LoginFlowStop,'ORIGINAL_PRIVATE_LOGIN_NONZERO_NO_REPLAY'):h.wait()
            sent.assert_not_called()
        self.assertTrue(h.collected);self.assertTrue(h.exit_recorded);self.assertFalse(h.accepted)

    def test_zero_exit_with_missing_parent_kernel_proofs_is_not_acceptance(self):
        value,h=handle();h.child.returncode=0;h.input_released=True
        with self.assertRaisesRegex(m.LoginFlowStop,'THREE_ORIGINAL_KERNEL_APPROVALS_REQUIRED'):h.wait()
        self.assertTrue(h.exit_recorded);self.assertFalse(h.accepted)

    def test_lost_exit_reply_settles_without_another_child_or_login_input(self):
        value,h=handle();approve_three(h);h.child.returncode=0;h.input_released=True;original=value.evidence.private.write
        def lose(name,data):
            original(name,data)
            if name.endswith('.exit.json'):raise OSError('synthetic lost reply')
        value.evidence.private.write=lose
        with self.assertRaises(m.LoginFlowPending):h.wait()
        h.wait();self.assertEqual(h.child.inputs,[None]);self.assertTrue(h.accepted)

    def test_private_or_unexpected_helper_output_is_never_public_acceptance(self):
        value,h=handle(child=Child((b'synthetic-private-value',b'')));approve_three(h)
        h.child.returncode=0;h.input_released=True
        with self.assertRaisesRegex(m.LoginFlowStop,'FIXED_PUBLIC_PRIVATE_LOGIN_OUTPUT_REQUIRED'):h.wait()
        self.assertFalse(value.evidence.exists('initial','readback'));self.assertFalse(h.accepted)

    def test_close_refuses_unsettled_original_without_closing_any_fd(self):
        value,h=handle()
        with patch.object(m.os,'close') as closed:
            with self.assertRaisesRegex(m.LoginFlowStop,'ORIGINAL_LOGIN_CHILD_MUST_BE_SETTLED_BEFORE_CLOSE'):h.close()
            closed.assert_not_called()

    def test_live_login_owner_and_handle_are_not_serializable(self):
        value,h=handle()
        for item in (value,h):
            with self.assertRaises(TypeError):pickle.dumps(item)

    def test_challenge_duplicates_extra_private_fields_and_wrong_order_refuse(self):
        for raw in (b'{"schema":1,"schema":1,"ordinal":1,"serverPort":21553,"clientPort":49877}\n',
                    b'{"schema":1,"ordinal":1,"serverPort":21553,"clientPort":49877,"password":"synthetic"}\n',
                    b'{"schema":1,"ordinal":2,"serverPort":21553,"clientPort":49877}\n'):
            value,h=handle();h._receive_challenge=lambda:m.OriginalPrivateLogin._receive_challenge(h)
            with patch.object(m.os,'read',return_value=raw):
                with self.assertRaises(m.LoginFlowStop):h._receive_challenge()


class LoginOwnerTests(unittest.TestCase):
    def test_default_and_windows_refuse_before_private_attributes(self):
        class NoAccess:
            def __getattribute__(self,name):raise AssertionError('private attributes accessed')
        for grant in (False,1,'yes',None):
            with self.assertRaisesRegex(m.LoginFlowStop,'INCLUDING_OWNER_ADMISSION_REQUIRED'):m.NativePrivateLogin(NoAccess(),including_owner_admission=grant)
        with patch.object(m.sys,'platform','win32'):
            with self.assertRaisesRegex(m.LoginFlowStop,'LINUX_ROOT_ONLY'):m.NativePrivateLogin(NoAccess(),including_owner_admission=True)

    def test_saved_intent_cannot_authorize_login_replay(self):
        value=owner();value.evidence.record('initial','intent',value.evidence.row('initial','intent',expectedRuntime=EXPECTED))
        with patch.object(m.OriginalPrivateLogin,'launch') as launch:
            with self.assertRaisesRegex(m.LoginFlowStop,'SAVED_PRIVATE_LOGIN_CANNOT_AUTHORIZE_REPLAY'):value.begin('initial')
            launch.assert_not_called()

    def test_restart_login_requires_accepted_initial_login(self):
        value=owner();value.control.handles['restart']=SimpleNamespace(accepted=True,observation=EXPECTED)
        with patch.object(m.OriginalPrivateLogin,'launch') as launch:
            with self.assertRaisesRegex(m.LoginFlowStop,'ACCEPTED_INITIAL_PRIVATE_LOGIN_REQUIRED'):value.begin('restart')
            launch.assert_not_called()

    def test_initial_login_cannot_adopt_already_restarted_service(self):
        value=owner();value.control.handles['restart']=SimpleNamespace(accepted=True,observation=EXPECTED)
        with patch.object(m.OriginalPrivateLogin,'launch') as launch:
            with self.assertRaisesRegex(m.LoginFlowStop,'INITIAL_LOGIN_BEFORE_CONTROLLED_RESTART_REQUIRED'):value.begin('initial')
            launch.assert_not_called()

    def test_one_original_claim_is_retained_before_launch_and_blocks_second(self):
        value=owner()
        def inspect(h):
            self.assertIs(value.handles['initial'],h);return h
        with patch.object(m.OriginalPrivateLogin,'launch',autospec=True,side_effect=inspect) as launch:
            h=value.begin('initial')
            with self.assertRaisesRegex(m.LoginFlowStop,'NO_SECOND_ORIGINAL_PRIVATE_LOGIN'):value.begin('initial')
            launch.assert_called_once()
        self.assertIs(value.handles['initial'],h)


if __name__=='__main__':unittest.main(verbosity=2)
