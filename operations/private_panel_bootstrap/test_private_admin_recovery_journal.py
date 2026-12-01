"""Public recovery receipt contract only; no native death proof or SQL reader."""
import copy
import importlib.util
from pathlib import Path
import unittest

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('recovery_base_fixture',HERE/'test_private_admin_sql_journal.py')
b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
j=b.j
OBSERVER=dict(pid=987,bootId=b.OWNER['bootId'],startTicks=789)
MATCH='ORIGINAL_PRIVATE_ADMIN_MATCHED_READ_ONLY'
EMPTY='EMPTY_FRESH_USERS_READ_ONLY'


def recovery(state=MATCH):
    value=b.receipt('connection');value['kind']='RECOVERY'
    value.update(observerProcess=dict(OBSERVER),ownerAbsence=dict(kind='PID_ABSENT_SAME_BOOT'),observedState=state)
    return value


class RecoveryJournalTests(unittest.TestCase):
    def test_missing_result_stays_missing_after_matching_observation(self):
        value=b.journal('intent','connection');before=copy.deepcopy(value.private.values)
        value.write('database.recovery.json',recovery())
        self.assertNotIn('database.result.json',value.private.values)
        for key,row in before.items():self.assertEqual(value.private.values[key],row)
        state=value.observe_original('database')
        self.assertIn('OBSERVED_'+MATCH,state);self.assertNotIn('KNOWN_COMMITTED',state)
        self.assertTrue(state.endswith('NO_WRITE_AUTHORITY'))

    def test_unknown_stays_immutable_for_match_and_empty(self):
        for state in (MATCH,EMPTY):
            value=b.journal('intent','connection','result');before=copy.deepcopy(value.private.values)
            value.write('database.recovery.json',recovery(state))
            for key,row in before.items():self.assertEqual(value.private.values[key],row)
            classification=value.observe_original('database')
            self.assertNotIn('KNOWN_COMMITTED',classification);self.assertNotIn('KNOWN_NOT_COMMITTED',classification)

    def test_recovery_requires_intent_and_original_connection(self):
        for kinds in ((),('intent',)):
            value=b.journal(*kinds);before=copy.deepcopy(value.private.values)
            with self.assertRaises(j.JournalStop):value.write('database.recovery.json',recovery())
            self.assertEqual(value.private.values,before)

    def test_operation_and_source_cannot_be_substituted(self):
        for field in ('operationSha256','sourceSha256'):
            value=b.journal('intent','connection');row=recovery();row[field]='d'*64
            with self.assertRaises(j.JournalStop):value.write('database.recovery.json',row)

    def test_original_connection_and_inodes_cannot_be_substituted(self):
        for field,item in [('ownerProcess',dict(b.OWNER,startTicks=457)),('connectionSha256','d'*64),
                           ('directory',dict(device=10,inode=99)),('database',dict(device=10,inode=99))]:
            value=b.journal('intent','connection');row=recovery();row[field]=item
            if field=='database':row['files']['x-ui.db']=item
            with self.assertRaises(j.JournalStop):value.write('database.recovery.json',row)

    def test_no_live_unknown_or_secret_metadata_proof(self):
        for proof in ({}, {'kind':'LIVE'}, {'kind':'ZOMBIE'}, {'kind':'UNAVAILABLE'},
                      {'kind':'PID_ABSENT_SAME_BOOT','argv':'private'}, {'kind':True}):
            row=recovery();row['ownerAbsence']=proof
            with self.assertRaises(j.JournalStop):j.public_receipt('database.recovery.json',row,b.OP,b.SOURCE)

    def test_absence_proof_requires_same_boot_and_distinct_observer_pid(self):
        for observer in (dict(OBSERVER,pid=b.OWNER['pid']),dict(OBSERVER,bootId='87654321-1234-1234-1234-123456789abc')):
            row=recovery();row['observerProcess']=observer
            with self.assertRaises(j.JournalStop):j.public_receipt('database.recovery.json',row,b.OP,b.SOURCE)

    def test_previous_boot_is_distinct_from_same_boot(self):
        row=recovery();row['ownerAbsence']={'kind':'PREVIOUS_BOOT'}
        with self.assertRaises(j.JournalStop):j.public_receipt('database.recovery.json',row,b.OP,b.SOURCE)
        row['observerProcess']['bootId']='87654321-1234-1234-1234-123456789abc'
        self.assertEqual(j.public_receipt('database.recovery.json',row,b.OP,b.SOURCE),row)

    def test_pid_reuse_requires_later_exact_old_pid_same_boot(self):
        row=recovery();row['ownerAbsence']={'kind':'PID_REUSED_SAME_BOOT','observedProcess':dict(b.OWNER,startTicks=900)}
        self.assertEqual(j.public_receipt('database.recovery.json',row,b.OP,b.SOURCE),row)
        for replacement in (dict(b.OWNER),dict(b.OWNER,startTicks=455),dict(b.OWNER,pid=124,startTicks=900),
                            dict(b.OWNER,bootId='87654321-1234-1234-1234-123456789abc',startTicks=900)):
            bad=copy.deepcopy(row);bad['ownerAbsence']['observedProcess']=replacement
            with self.assertRaises(j.JournalStop):j.public_receipt('database.recovery.json',bad,b.OP,b.SOURCE)

    def test_reused_observer_itself_must_match_its_reference(self):
        row=recovery();row['observerProcess']=dict(b.OWNER,startTicks=900)
        row['ownerAbsence']={'kind':'PID_REUSED_SAME_BOOT','observedProcess':dict(b.OWNER,startTicks=901)}
        with self.assertRaises(j.JournalStop):j.public_receipt('database.recovery.json',row,b.OP,b.SOURCE)
        row['ownerAbsence']['observedProcess']['startTicks']=900
        self.assertEqual(j.public_receipt('database.recovery.json',row,b.OP,b.SOURCE),row)

    def test_no_secret_payload_or_fabricated_commit_field(self):
        for field in ('username','password','verifier','outcome','returncode','writeAuthority'):
            row=recovery();row[field]='synthetic'
            with self.assertRaises(j.JournalStop):j.public_receipt('database.recovery.json',row,b.OP,b.SOURCE)

    def test_observation_is_not_sql_commit_outcome(self):
        for state in ('KNOWN_COMMITTED','KNOWN_NOT_COMMITTED','UNKNOWN',None,True):
            row=recovery();row['observedState']=state
            with self.assertRaises(j.JournalStop):j.public_receipt('database.recovery.json',row,b.OP,b.SOURCE)

    def test_files_and_observer_are_public_exact_bindings(self):
        for field,item in [('files',{}),('files',{'x-ui.db':dict(b.DATABASE),'admin.json':dict(b.DIRECTORY)}),
                           ('observerProcess',dict(OBSERVER,pid=True)),('observerProcess',dict(OBSERVER,private='no'))]:
            row=recovery();row[field]=item
            with self.assertRaises(j.JournalStop):j.public_receipt('database.recovery.json',row,b.OP,b.SOURCE)

    def test_existing_recovery_cannot_be_replaced_with_new_observer(self):
        value=b.journal('intent','connection');original=recovery();value.write('database.recovery.json',original)
        replacement=recovery();replacement['observerProcess']['pid']=988
        with self.assertRaisesRegex(j.JournalStop,'ORIGINAL_RECEIPT_IMMUTABLE'):
            value.write('database.recovery.json',replacement)
        self.assertEqual(value.read('database.recovery.json'),original)

    def test_recovery_cannot_fill_missing_original_result(self):
        value=b.journal('intent','connection');value.write('database.recovery.json',recovery())
        with self.assertRaisesRegex(j.JournalStop,'RECOVERY_CANNOT_REPAIR_ORIGINAL_SQL_RESULT'):
            value.write('database.result.json',b.receipt('result',outcome='KNOWN_COMMITTED'))
        self.assertNotIn('database.result.json',value.private.values)

    def test_recovery_cannot_promote_unknown_by_new_original_reconciliation(self):
        value=b.journal('intent','connection','result');value.write('database.recovery.json',recovery())
        with self.assertRaisesRegex(j.JournalStop,'RECOVERY_CANNOT_REPAIR_ORIGINAL_SQL_RESULT'):
            value.write('database.reconciliation.json',b.receipt('reconciliation',outcome='KNOWN_COMMITTED'))
        self.assertEqual(value.read('database.result.json')['outcome'],'UNKNOWN')

    def test_known_result_and_prior_reconciliation_conflicts_refuse(self):
        for outcome,state in [('KNOWN_COMMITTED',MATCH),('KNOWN_NOT_COMMITTED',EMPTY)]:
            for prior_reconciliation in (False,True):
                value=b.journal('intent','connection')
                value.write('database.result.json',b.receipt('result',outcome='UNKNOWN' if prior_reconciliation else outcome))
                if prior_reconciliation:value.write('database.reconciliation.json',b.receipt('reconciliation',outcome=outcome))
                before=copy.deepcopy(value.private.values)
                with self.assertRaisesRegex(j.JournalStop,'RECOVERY_CONFLICTS_WITH_KNOWN_SQL_EVIDENCE'):
                    value.write('database.recovery.json',recovery(EMPTY if state==MATCH else MATCH))
                self.assertEqual(value.private.values,before)
                value.write('database.recovery.json',recovery(state))

    def test_legacy_process_exit_and_other_namespaces_cannot_be_recovery(self):
        value=b.journal('intent','process','exit')
        with self.assertRaisesRegex(j.JournalStop,'SQL_CONNECTION_CANNOT_USE_OS_PROCESS_EXIT'):
            value.write('database.recovery.json',recovery())
        for action in ('credential','dbinit','service'):
            with self.assertRaises(j.JournalStop):j.public_receipt(action+'.recovery.json',recovery(),b.OP,b.SOURCE)

    def test_recovery_does_not_repair_orphan_live_reconciliation(self):
        value=b.journal('intent','connection')
        value.private.values['database.reconciliation.json']=b.receipt('reconciliation',outcome='KNOWN_COMMITTED')
        with self.assertRaisesRegex(j.JournalStop,'ORIGINAL_SQL_RESULT_REQUIRED'):
            value.write('database.recovery.json',recovery())


if __name__=='__main__':unittest.main(verbosity=2)
