"""Portable sampler control flow with explicit kernel mocks; NOT native proof."""
from contextlib import ExitStack
import copy
import importlib.util
import os
from pathlib import Path
import pickle
import unittest
from unittest.mock import Mock,patch
import uuid

HERE=Path(__file__).resolve().parent
def load(name):
    s=importlib.util.spec_from_file_location('runtime_test_'+name,HERE/(name+'.py'))
    v=importlib.util.module_from_spec(s);s.loader.exec_module(v);return v
m=load('private_admin_service_runtime');u=load('test_private_admin_service_unit');tcp=load('test_private_admin_service_sockets')
REF=dict(u.REF)


def sampler_without_native_admission():
    value=object.__new__(m.NativeServiceRuntime);value._guard=Mock()
    value.owner_pid=os.getpid();value.closed=False;value.readers=[]
    value.policy=dict(u.POLICY);value.expected_unit_sha='c'*64
    return value


class RuntimeControlTests(unittest.TestCase):
    def kernel_mocks(self,*,second_unit=None,second_process=None,links_after=None,pinned_error=None,tcp4=None):
        stack=ExitStack();self.addCleanup(stack.close)
        current=u.metadata(running=True)
        stack.enter_context(patch.object(m,'unit_snapshot',side_effect=[current,current if second_unit is None else second_unit]))
        pinned=stack.enter_context(patch.object(m,'pinned_process',return_value=dict(REF),side_effect=pinned_error))
        stack.enter_context(patch.object(m,'socket_links',side_effect=[list(tcp.LINKS),list(tcp.LINKS) if links_after is None else links_after]))
        stack.enter_context(patch.object(m,'read_bounded',side_effect=[tcp.table(tcp.row()) if tcp4 is None else tcp4,tcp.EMPTY]))
        stack.enter_context(patch.object(m.process,'_process',return_value=(dict(REF) if second_process is None else second_process,'S')))
        stack.enter_context(patch.object(m.process,'_boot',return_value=REF['bootId']))
        return pinned

    def test_default_admission_refuses_before_private_attributes(self):
        class NoPrivateAccess:
            def __getattribute__(self,name):raise AssertionError('private attributes read before guard')
        for value in (False,1,'yes',None):
            with self.assertRaisesRegex(m.RuntimeStop,'INCLUDING_OWNER_ADMISSION_REQUIRED'):
                m.NativeServiceRuntime(NoPrivateAccess(),including_owner_admission=value)

    def test_windows_native_constructor_refuses_before_private_attributes(self):
        class NoPrivateAccess:
            def __getattribute__(self,name):raise AssertionError('private attributes read on Windows')
        with patch.object(m.sys,'platform','win32'):
            with self.assertRaisesRegex(m.RuntimeStop,'LINUX_ROOT_ONLY'):
                m.NativeServiceRuntime(NoPrivateAccess(),including_owner_admission=True)

    def test_live_sampler_cannot_be_serialized(self):
        with self.assertRaises(TypeError):pickle.dumps(sampler_without_native_admission())

    def test_mocked_kernel_sequence_combines_unit_process_and_owned_listener(self):
        self.kernel_mocks();value=sampler_without_native_admission();out=value.active()
        self.assertEqual(out['runtime']['process'],REF);self.assertEqual(out['listener']['inode'],tcp.INODE)
        self.assertFalse(out['writeAuthority']);self.assertEqual(out['serviceMutations'],0)
        self.assertEqual(value._guard.call_count,2)

    def test_inactive_unit_refuses_before_process_inspection(self):
        with patch.object(m,'unit_snapshot',return_value=u.metadata()),patch.object(m,'pinned_process') as pinned:
            with self.assertRaisesRegex(m.RuntimeStop,'OWNED_PANEL_NOT_RUNNING'):sampler_without_native_admission().active()
            pinned.assert_not_called()

    def test_stopped_readback_requires_full_fixed_process_census(self):
        value=sampler_without_native_admission();value.journal=type('Journal',(),dict(machine_sha='a'*64,mode='synthetic-offline'))()
        with patch.object(m,'unit_snapshot',return_value=u.metadata()),patch.object(m.admission,'inspect_stopped_panel',
                return_value=dict(fixedPanelProcessesObserved=0)) as census:
            self.assertEqual(value.stopped()['fixedPanelProcessesObserved'],0)
            census.assert_called_once_with('a'*64,mode='synthetic-offline',expected_owned_unit_sha='c'*64)

    def test_inactive_unit_without_clean_process_census_is_not_stopped_proof(self):
        value=sampler_without_native_admission();value.journal=type('Journal',(),dict(machine_sha='a'*64,mode='synthetic-offline'))()
        with patch.object(m,'unit_snapshot',return_value=u.metadata()),patch.object(m.admission,'inspect_stopped_panel',
                side_effect=m.admission.ServiceAdmissionStop('synthetic surviving panel child')):
            with self.assertRaises(m.admission.ServiceAdmissionStop):value.stopped()

    def test_unit_change_during_bracket_is_not_accepted(self):
        self.kernel_mocks(second_unit=dict(u.metadata(running=True),InvocationID='d'*32))
        with self.assertRaisesRegex(m.RuntimeStop,'UNIT_CHANGED_DURING_KERNEL_READBACK'):sampler_without_native_admission().active()

    def test_pid_birth_change_during_bracket_is_not_accepted(self):
        self.kernel_mocks(second_process=dict(REF,startTicks=900))
        with self.assertRaisesRegex(m.RuntimeStop,'SAME_RUNNING_PANEL_REQUIRED'):sampler_without_native_admission().active()

    def test_listener_must_remain_in_same_process_fd_set(self):
        self.kernel_mocks(links_after=[])
        with self.assertRaisesRegex(m.RuntimeStop,'OWNED_LISTENER_DISAPPEARED'):sampler_without_native_admission().active()

    def test_wrong_pinned_executable_does_not_produce_runtime(self):
        self.kernel_mocks(pinned_error=m.RuntimeStop('PINNED_PANEL_EXECUTABLE_DIGEST_REQUIRED'))
        with self.assertRaisesRegex(m.RuntimeStop,'PINNED_PANEL_EXECUTABLE_DIGEST_REQUIRED'):sampler_without_native_admission().active()

    def test_wildcard_listener_refuses_without_private_file_access(self):
        self.kernel_mocks(tcp4=tcp.table(tcp.row(address='00000000')))
        with patch.object(m.os,'open') as opened:
            with self.assertRaises(m.sockets.SocketStop):sampler_without_native_admission().active()
            opened.assert_not_called()

    def test_stale_runtime_refuses_before_opening_credential_descriptor(self):
        value=sampler_without_native_admission();value.active=Mock(return_value=dict(runtime={'new':True},listener={'inode':2}))
        with patch.object(m.os,'open') as opened:
            with self.assertRaisesRegex(m.RuntimeStop,'FRESH_EXPECTED_RUNTIME_REQUIRED'):
                value.open_credential_reader(dict(runtime={'old':True},listener={'inode':1}))
            opened.assert_not_called()

    def peer_sampler(self):
        value=sampler_without_native_admission()
        observed=dict(runtime=m.unit.active(u.metadata(running=True),REF,'c'*64),
            listener=dict(status='OWNED_IPV4_LOOPBACK_LISTENER_METADATA',port=u.POLICY['webPort'],inode=tcp.INODE,writeAuthority=False))
        value.active=Mock(return_value=copy.deepcopy(observed))
        challenge=dict(schema=1,ordinal=1,serverPort=u.POLICY['webPort'],clientPort=tcp.CLIENT)
        return value,observed,challenge

    def peer_kernel(self,*,links_after=None,owned=True):
        stack=ExitStack();self.addCleanup(stack.close)
        stack.enter_context(patch.object(m,'socket_links',side_effect=[tcp.LINKS if owned else [],
            tcp.LINKS if links_after is None else links_after]))
        stack.enter_context(patch.object(m,'read_bounded',return_value=tcp.table(tcp.row(state='01',remote=tcp.LO,remote_port=tcp.CLIENT))))

    def test_exact_owned_established_four_tuple_is_bracketed_by_same_runtime(self):
        value,expected,challenge=self.peer_sampler();self.peer_kernel()
        out=value.established_peer(expected,challenge)
        self.assertEqual(out['inode'],tcp.INODE);self.assertEqual(out['clientPort'],tcp.CLIENT)
        self.assertEqual(out['runtime'],expected['runtime']);self.assertFalse(out['writeAuthority'])
        self.assertEqual(value.active.call_count,2)

    def test_invalid_or_private_peer_challenge_refuses_before_kernel_access(self):
        value,expected,challenge=self.peer_sampler()
        for bad in (dict(challenge,password='synthetic'),dict(challenge,ordinal=True),dict(challenge,serverPort=80),dict(challenge,clientPort=0)):
            with self.assertRaisesRegex(m.RuntimeStop,'FIXED_PUBLIC_PEER_CHALLENGE_REQUIRED'):value.established_peer(expected,bad)
        value.active.assert_not_called()

    def test_stale_peer_runtime_refuses_before_socket_census(self):
        value,expected,challenge=self.peer_sampler();expected['runtime']['invocationId']='d'*32
        with patch.object(m,'socket_links') as links:
            with self.assertRaisesRegex(m.RuntimeStop,'FRESH_EXPECTED_RUNTIME_REQUIRED'):value.established_peer(expected,challenge)
            links.assert_not_called()

    def test_foreign_established_connection_is_not_adopted(self):
        value,expected,challenge=self.peer_sampler();self.peer_kernel(owned=False)
        with self.assertRaises(m.sockets.SocketStop):value.established_peer(expected,challenge)

    def test_established_peer_must_remain_in_original_pid_fd_set(self):
        value,expected,challenge=self.peer_sampler();self.peer_kernel(links_after=[])
        with self.assertRaisesRegex(m.RuntimeStop,'OWNED_CONNECTED_PEER_DISAPPEARED'):value.established_peer(expected,challenge)

    def test_panel_restart_during_peer_readback_is_not_approval(self):
        value,expected,challenge=self.peer_sampler();self.peer_kernel();later=copy.deepcopy(expected)
        later['runtime']['invocationId']='d'*32;value.active.side_effect=[expected,later]
        with self.assertRaisesRegex(m.RuntimeStop,'PANEL_CHANGED_DURING_PEER_READBACK'):value.established_peer(expected,challenge)

    def public_fixture(self):
        root=HERE/('synthetic-runtime-fd-'+uuid.uuid4().hex);root.mkdir();fds=[]
        def cleanup():
            for fd in fds:
                try:os.close(fd)
                except OSError:pass
            self.assertEqual(root.resolve().parent,HERE.resolve());self.assertTrue(root.name.startswith('synthetic-runtime-fd-'))
            self.assertFalse(root.is_symlink())
            for path in root.iterdir():
                self.assertIn(path.name,('first','second'));self.assertFalse(path.is_symlink());path.unlink()
            root.rmdir()
        self.addCleanup(cleanup)
        for name in ('first','second'):(root/name).write_bytes(b'synthetic-public-fixture-no-credentials')
        return root,fds

    def test_reader_release_requires_original_process_before_any_close(self):
        value=sampler_without_native_admission();value.owner_pid+=1
        with patch.object(m.os,'close') as closed:
            with self.assertRaisesRegex(m.RuntimeStop,'ORIGINAL_NATIVE_RUNTIME_OWNER_REQUIRED'):value.release_credential_reader(123)
            closed.assert_not_called()

    def test_mismatching_reader_inode_never_closes_unrelated_fd(self):
        root,fds=self.public_fixture();first=os.open(root/'first',os.O_RDONLY);second=os.open(root/'second',os.O_RDONLY);fds.extend((first,second))
        value=sampler_without_native_admission();value.readers=[(second,m.identity(os.fstat(first)))]
        with self.assertRaisesRegex(m.RuntimeStop,'ORIGINAL_PRIVATE_READER_DESCRIPTOR_REQUIRED'):value.release_credential_reader(second)
        self.assertEqual(m.identity(os.fstat(second)),m.identity((root/'second').stat()))

    def test_own_reader_release_and_close_are_idempotent_resource_cleanup(self):
        root,fds=self.public_fixture();fd=os.open(root/'first',os.O_RDONLY);fds.append(fd)
        value=sampler_without_native_admission();value.readers=[(fd,m.identity(os.fstat(fd)))]
        value.release_credential_reader(fd);self.assertEqual(value.readers,[])
        with self.assertRaises(OSError):os.fstat(fd)
        value.close();value.close();self.assertTrue(value.closed)


if __name__=='__main__':unittest.main(verbosity=2)
