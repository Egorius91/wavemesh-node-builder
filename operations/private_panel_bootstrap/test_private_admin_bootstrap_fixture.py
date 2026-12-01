"""Portable fixture gates/result/UNKNOWN handling; no guest or installer runs."""
import copy
import importlib.util
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

HERE=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('fixture_contract',HERE/'native_private_bootstrap_fixture.py')
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
REF=dict(pid=123,bootId='12345678-1234-1234-1234-123456789abc',startTicks=456)


class Pending(Exception):
    def __init__(self,handle):self.handle=handle;super().__init__('synthetic pending')


def fixture():
    value=object.__new__(m.NativeFixture)
    value.phase='SYNTHETIC_STAGE';value.operation='a'*64;value.source='b'*64
    value.manifest=dict(builderCommit='c'*40);value.completed=False;value.cleanup_result=None
    value.flow=value.initializer=value.seed=value.settings=value.runtime=value.control=value.login=value.journal=None
    value.children=[];value.policy=dict(schema=1,operationSha256=value.operation,webPort=19090)
    value.machine='d'*64;value.save=Mock();return value


class FixtureContractTests(unittest.TestCase):
    def test_default_admission_refuses_before_input_path_access(self):
        class NoPath:
            def __fspath__(self):raise AssertionError('input path accessed')
        for grant in (False,1,'yes',None):
            with self.assertRaisesRegex(m.FixtureStop,'INCLUDING_OWNER_ADMISSION_REQUIRED'):
                m.NativeFixture(NoPath(),including_owner_admission=grant)

    def test_windows_refuses_before_input_path_or_module_load(self):
        class NoPath:
            def __fspath__(self):raise AssertionError('input path accessed')
        with patch.object(m.sys,'platform','win32'),patch.object(m,'load') as loaded:
            with self.assertRaisesRegex(m.FixtureStop,'FRESH_OFFLINE_LINUX_VM_ONLY'):
                m.NativeFixture(NoPath(),including_owner_admission=True)
            loaded.assert_not_called()

    def test_untyped_error_does_not_export_even_uppercase_private_value(self):
        out=m.public_error(RuntimeError('SYNTHETIC_PRIVATE_SENTINEL'))
        self.assertEqual(out,dict(exceptionType='RuntimeError'))

    def test_known_fixed_fixture_code_is_public(self):
        self.assertEqual(m.public_error(m.FixtureStop('FIXED_GATE_REFUSED')),
            dict(exceptionType='FixtureStop',fixedReason='FIXED_GATE_REFUSED'))

    def test_helper_directory_avoids_shared_tmp_and_is_operation_bound(self):
        path=m.trusted_helper_directory('a'*64)
        self.assertEqual(str(path),'/usr/local/lib/wm-private-bootstrap-'+'a'*64)
        for value in ('../foreign','A'*64,'a'*63,None):
            with self.assertRaises(m.FixtureStop):m.trusted_helper_directory(value)

    def test_wait_continues_exact_original_handle_after_pending(self):
        value=fixture();handle=SimpleNamespace(child=object(),wait=Mock())
        handle.wait.side_effect=[Pending(handle),dict(status='original only')]
        with patch.object(m.time,'monotonic',side_effect=[0,0,1]):result=value.wait_original(handle)
        self.assertEqual(result,dict(status='original only'));self.assertEqual(handle.wait.call_count,2)

    def test_wait_does_not_follow_foreign_pending_handle(self):
        value=fixture();other=SimpleNamespace(child=object(),wait=Mock());handle=SimpleNamespace(child=object(),wait=Mock(side_effect=Pending(other)))
        with self.assertRaises(Pending):value.wait_original(handle)
        handle.wait.assert_called_once();other.wait.assert_not_called()

    def test_unknown_spawn_without_original_child_is_not_replayed(self):
        value=fixture();handle=SimpleNamespace(child=None,wait=Mock());handle.wait.side_effect=Pending(handle)
        with self.assertRaises(Pending):value.wait_original(handle)
        handle.wait.assert_called_once()

    def test_original_window_expiry_does_not_invoke_another_wait_or_spawn(self):
        value=fixture();handle=SimpleNamespace(child=object(),wait=Mock())
        with patch.object(m.time,'monotonic',side_effect=[0,31]):
            with self.assertRaisesRegex(m.FixtureStop,'ORIGINAL_CHILD_WINDOW_EXPIRED_NO_REPLAY'):value.wait_original(handle)
        handle.wait.assert_not_called()

    def test_unverified_original_service_blocks_new_cleanup_stop(self):
        value=fixture();value.control=SimpleNamespace(handles={'start':SimpleNamespace(accepted=False)},begin=Mock(),close=Mock())
        with self.assertRaisesRegex(m.FixtureStop,'UNVERIFIED_ORIGINAL_SERVICE_REQUIRES_OUTER_VM_CLEANUP'):value.cleanup()
        value.control.begin.assert_not_called();value.control.close.assert_not_called()

    def test_unsettled_private_login_blocks_stop_and_keeps_original_owner(self):
        value=fixture();value.login=SimpleNamespace(close=Mock(side_effect=Pending(object())))
        value.control=SimpleNamespace(handles={'start':SimpleNamespace(accepted=True)},begin=Mock(),close=Mock())
        with self.assertRaises(Pending):value.cleanup()
        value.control.begin.assert_not_called();value.control.close.assert_not_called()

    def test_pipeline_failure_cannot_turn_into_pass_after_successful_cleanup(self):
        value=fixture();value.pipeline=Mock(side_effect=RuntimeError('synthetic private response body'));value.cleanup=Mock()
        self.assertEqual(value.run(),1)
        name,out=value.save.call_args.args
        self.assertEqual(name,'GUEST-RESULT.json');self.assertFalse(out['guestOnlyPassed']);self.assertFalse(out['hostCleanupVerified'])
        self.assertNotIn('synthetic private response body',str(out));value.cleanup.assert_called_once()

    def test_cleanup_failure_overrides_completed_pipeline(self):
        value=fixture()
        def finish():value.completed=True
        value.pipeline=Mock(side_effect=finish);value.cleanup=Mock(side_effect=m.FixtureStop('OUTER_VM_CLEANUP_REQUIRED'))
        self.assertEqual(value.run(),1);out=value.save.call_args.args[1]
        self.assertFalse(out['guestOnlyPassed']);self.assertIsNotNone(out['cleanupFailure'])

    def test_guest_success_still_explicitly_requires_host_cleanup_and_not_beta(self):
        value=fixture()
        def finish():value.completed=True
        value.pipeline=Mock(side_effect=finish);value.cleanup=Mock()
        self.assertEqual(value.run(),0);out=value.save.call_args.args[1]
        self.assertEqual(out['status'],'GUEST_PASS_REQUIRES_OWN_HOST_VM_DISCARD')
        self.assertFalse(out['hostCleanupVerified']);self.assertFalse(out['fullBetaAccepted'])

    def test_public_originals_never_reads_or_serializes_private_projection(self):
        class Original:
            reference=copy.deepcopy(REF);settled=True;exit_recorded=True;accepted=False
            child=SimpleNamespace(poll=lambda:74)
            @property
            def projection(self):raise AssertionError('private projection read')
        value=fixture();value.flow=SimpleNamespace(handles=[Original()])
        out=value.public_originals()
        self.assertEqual(out['credential-0']['returncode'],74);self.assertEqual(out['credential-0']['process'],REF)
        self.assertNotIn('projection',str(out))


if __name__=='__main__':unittest.main(verbosity=2)
