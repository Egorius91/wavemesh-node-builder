"""Portable metadata fixtures only, never real Linux /proc observations."""
import copy
import importlib.util
from pathlib import Path
import unittest
from unittest import mock

HERE=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('portable_owner_absence',HERE/'private_admin_owner_absence.py')
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
BOOT='12345678-1234-1234-1234-123456789abc'
OTHER_BOOT='87654321-1234-1234-1234-123456789abc'
ORIGINAL=dict(pid=123,bootId=BOOT,startTicks=456)
OBSERVER=dict(pid=987,bootId=BOOT,startTicks=789)


def stat(pid=123,state=b'S',ticks=b'456',comm=b'public'):
    return str(pid).encode()+b' ('+comm+b') '+b' '.join([state]+[b'0']*18+[ticks]+[b'0']*5)+b'\n'


class Metadata:
    def __init__(self,targets,*,observer=None,boots=None,observers=None):
        self.targets=list(targets);self.observer=dict(observer or OBSERVER)
        self.boots=list(boots or [self.observer['bootId']]*2)
        self.observers=list(observers or [(dict(self.observer),'R')]*2);self.calls=[]
    def boot(self):return self.boots.pop(0)
    def process(self,pid,boot):
        self.calls.append((pid,boot))
        value=self.observers.pop(0) if pid==self.observer['pid'] else self.targets.pop(0)
        if isinstance(value,BaseException):raise value
        return copy.deepcopy(value)
    def observe(self,original=None):return m._sample(original or ORIGINAL,self.observer['pid'],self.boot,self.process)


class OwnerAbsenceTests(unittest.TestCase):
    def test_parser_discards_parentheses_spaces_newlines_and_private_comm(self):
        value,state=m.parse_stat(stat(comm=b'synthetic ) private(\n'),123,BOOT)
        self.assertEqual(value,ORIGINAL);self.assertEqual(state,'S');self.assertNotIn('private',repr(value))

    def test_parser_refuses_wrong_pid_and_malformed_fields(self):
        for raw in (b'',b'123 no parentheses',stat(pid=124),stat(state=b'SS'),b'123 (x) R 1',b'x'*8193):
            with self.subTest(raw=raw[:40]),self.assertRaises(m.OwnerAbsenceStop):m.parse_stat(raw,123,BOOT)

    def test_parser_refuses_invalid_ticks_and_boot(self):
        for ticks in (b'0',b'-1',b'True',b'1'*21):
            with self.assertRaises(m.OwnerAbsenceStop):m.parse_stat(stat(ticks=ticks),123,BOOT)
        with self.assertRaises(m.OwnerAbsenceStop):m.parse_stat(stat(),123,'invalid')

    def test_twice_absent_same_boot(self):
        env=Metadata([FileNotFoundError(),ProcessLookupError()]);out=env.observe()
        self.assertEqual(out,dict(observerProcess=OBSERVER,ownerAbsence=dict(kind='PID_ABSENT_SAME_BOOT')))
        self.assertEqual(len(env.calls),4)

    def test_previous_boot_does_not_read_old_pid(self):
        observer=dict(OBSERVER,bootId=OTHER_BOOT);env=Metadata([],observer=observer);out=env.observe()
        self.assertEqual(out['ownerAbsence'],{'kind':'PREVIOUS_BOOT'})
        self.assertEqual([x[0] for x in env.calls],[observer['pid']]*2)

    def test_live_original_owner_refuses(self):
        env=Metadata([(dict(ORIGINAL),'S')])
        with self.assertRaisesRegex(m.OwnerAbsenceStop,'LIVE_OR_REFERENCE_CONTRADICTORY'):env.observe()

    def test_zombie_and_dead_target_require_actual_absence(self):
        for state in ('Z','X','x'):
            env=Metadata([(dict(ORIGINAL,startTicks=900),state)])
            with self.assertRaisesRegex(m.OwnerAbsenceStop,'MUST_BE_ABSENT_OR_REUSED'):env.observe()

    def test_earlier_reused_reference_refuses(self):
        env=Metadata([(dict(ORIGINAL,startTicks=455),'S')])
        with self.assertRaisesRegex(m.OwnerAbsenceStop,'LIVE_OR_REFERENCE_CONTRADICTORY'):env.observe()

    def test_later_pid_reuse_keeps_reference_despite_scheduling_state_change(self):
        current=dict(ORIGINAL,startTicks=900);env=Metadata([(current,'S'),(current,'R')]);out=env.observe()
        self.assertEqual(out['ownerAbsence'],dict(kind='PID_REUSED_SAME_BOOT',observedProcess=current))

    def test_absence_then_different_process_is_not_stable_evidence(self):
        env=Metadata([FileNotFoundError(),(dict(ORIGINAL,startTicks=900),'S')])
        with self.assertRaisesRegex(m.OwnerAbsenceStop,'TARGET_METADATA_CHANGED'):env.observe()

    def test_reused_process_disappearance_or_replacement_refuses(self):
        current=dict(ORIGINAL,startTicks=900)
        for later in (FileNotFoundError(),(dict(ORIGINAL,startTicks=901),'S'),(current,'Z')):
            env=Metadata([(current,'S'),later])
            with self.assertRaisesRegex(m.OwnerAbsenceStop,'TARGET_METADATA_CHANGED'):env.observe()

    def test_boot_change_during_observation_refuses(self):
        env=Metadata([FileNotFoundError()],boots=[BOOT,OTHER_BOOT])
        with self.assertRaisesRegex(m.OwnerAbsenceStop,'BOOT_CONTINUITY'):env.observe()

    def test_observer_birth_or_state_change_refuses(self):
        for later in ((dict(OBSERVER,startTicks=790),'R'),(OBSERVER,'Z')):
            env=Metadata([FileNotFoundError()],observers=[(OBSERVER,'R'),later])
            with self.assertRaisesRegex(m.OwnerAbsenceStop,'OBSERVER_CONTINUITY'):env.observe()

    def test_inaccessible_target_is_never_absence(self):
        for error in (PermissionError('synthetic'),OSError('synthetic')):
            env=Metadata([error])
            with self.assertRaises(OSError):env.observe()

    def test_wrong_target_pid_or_boot_refuses(self):
        for current in (dict(ORIGINAL,pid=124,startTicks=900),dict(ORIGINAL,bootId=OTHER_BOOT,startTicks=900)):
            env=Metadata([(current,'R')])
            with self.assertRaisesRegex(m.OwnerAbsenceStop,'TARGET_PROCESS_BINDING'):env.observe()

    def test_invalid_original_refuses_before_readers(self):
        for original in ({},dict(ORIGINAL,pid=True),dict(ORIGINAL,private='no')):
            with mock.patch.object(m,'_boot') as boot,mock.patch.object(m,'_process') as process:
                with self.assertRaises(m.OwnerAbsenceStop):m._sample(original,987,boot,process)
                boot.assert_not_called();process.assert_not_called()

    def test_original_dict_is_snapshotted_before_reader_callbacks(self):
        original=dict(ORIGINAL);env=Metadata([FileNotFoundError(),FileNotFoundError()])
        def boot():original['pid']=789;return BOOT
        out=m._sample(original,987,boot,env.process)
        self.assertEqual(out['ownerAbsence'],dict(kind='PID_ABSENT_SAME_BOOT'))
        self.assertEqual([c[0] for c in env.calls],[987,123,987,123])

    def test_default_and_non_boolean_admission_refuse_before_metadata(self):
        for admission in (False,1,'yes',None):
            with mock.patch.object(m,'_boot') as boot,mock.patch.object(m,'_process') as process:
                with self.assertRaisesRegex(m.OwnerAbsenceStop,'INCLUDING_OWNER_ADMISSION_REQUIRED'):
                    m.observe_original_owner_absence(ORIGINAL,including_owner_admission=admission)
                boot.assert_not_called();process.assert_not_called()

    def test_windows_and_unprivileged_native_entry_refuse_before_metadata(self):
        for platform,uid in (('win32',0),('linux',1000)):
            with mock.patch.object(m.sys,'platform',platform),mock.patch.object(m.os,'geteuid',return_value=uid,create=True),mock.patch.object(m,'_boot') as boot:
                with self.assertRaisesRegex(m.OwnerAbsenceStop,'LINUX_ROOT_ONLY'):
                    m.observe_original_owner_absence(ORIGINAL,including_owner_admission=True)
                boot.assert_not_called()


if __name__=='__main__':unittest.main(verbosity=2)
