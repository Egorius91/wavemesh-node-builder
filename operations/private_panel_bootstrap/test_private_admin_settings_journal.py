"""Separate public-settings SQL receipts; no Linux/runtime assertions."""
import copy
import importlib.util
from pathlib import Path
import unittest

HERE=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('settings_receipt_base',HERE/'test_private_admin_sql_journal.py')
b=importlib.util.module_from_spec(s);s.loader.exec_module(b);j=b.j
POLICY='d'*64


def receipt(kind,*,outcome='UNKNOWN'):
    value=b.receipt(kind,outcome=outcome);value['action']='PANEL_CONFIGURE';value['policySha256']=POLICY
    return value


def journal(*kinds):
    value=b.journal()
    for kind in kinds:value.write('settings.'+kind+'.json',receipt(kind))
    return value


class SettingsJournalTests(unittest.TestCase):
    def test_intent_never_authorizes_configuration_or_implies_connection(self):
        value=journal('intent')
        self.assertEqual(value.observe_original('settings'),'ORIGINAL_SETTINGS_SQL_CONNECTION_UNKNOWN_NO_REPLAY')
        self.assertEqual(value.observe_original('database'),'NO_ORIGINAL_INTENT_NO_WRITE_AUTHORITY')

    def test_settings_and_private_seed_receipts_are_independent(self):
        value=b.journal('intent','connection','result');before=copy.deepcopy(value.private.values)
        for kind in ('intent','connection','result'):value.write('settings.'+kind+'.json',receipt(kind))
        self.assertEqual(value.observe_original('database'),'ORIGINAL_SQL_RESULT_UNKNOWN_NO_REPLAY')
        self.assertEqual(value.observe_original('settings'),'ORIGINAL_SETTINGS_SQL_RESULT_UNKNOWN_NO_REPLAY')
        for name,row in before.items():self.assertEqual(value.private.values[name],row)

    def test_connection_requires_original_intent_and_exact_policy(self):
        value=journal()
        with self.assertRaises(j.JournalStop):value.write('settings.connection.json',receipt('connection'))
        value=journal('intent');row=receipt('connection');row['policySha256']='e'*64
        with self.assertRaisesRegex(j.JournalStop,'ORIGINAL_SETTINGS_POLICY_BINDING_REFUSED'):
            value.write('settings.connection.json',row)
        self.assertNotIn('settings.connection.json',value.private.values)

    def test_result_requires_original_connection(self):
        value=journal('intent')
        with self.assertRaisesRegex(j.JournalStop,'ORIGINAL_SQL_CONNECTION_REQUIRED'):
            value.write('settings.result.json',receipt('result'))

    def test_result_binds_owner_connection_directory_database_and_policy(self):
        changes=[('ownerProcess',dict(b.OWNER,startTicks=457)),('connectionSha256','e'*64),
                 ('directory',dict(device=10,inode=99)),('database',dict(device=10,inode=99)),('policySha256','e'*64)]
        for field,item in changes:
            value=journal('intent','connection');row=receipt('result');row[field]=item
            if field=='database':row['files']['x-ui.db']=item
            with self.assertRaisesRegex(j.JournalStop,'ORIGINAL_SQL_BINDING_REFUSED'):
                value.write('settings.result.json',row)

    def test_process_exit_cleanup_or_private_user_recovery_cannot_settle_settings(self):
        for kind in ('process','exit','observation','directory','recovery'):
            with self.assertRaises(j.JournalStop):j.receipt_name('settings.'+kind+'.json')

    def test_unknown_result_is_immutable_after_separate_read_only_reconciliation(self):
        value=journal('intent','connection','result');before=value.read('settings.result.json')
        value.write('settings.reconciliation.json',receipt('reconciliation',outcome='KNOWN_COMMITTED'))
        self.assertEqual(value.read('settings.result.json'),before)
        self.assertEqual(value.observe_original('settings'),'ORIGINAL_SETTINGS_SQL_RECONCILED_KNOWN_COMMITTED_NO_WRITE_AUTHORITY')
        with self.assertRaisesRegex(j.JournalStop,'ORIGINAL_RECEIPT_IMMUTABLE'):
            value.write('settings.result.json',receipt('result',outcome='KNOWN_COMMITTED'))

    def test_contradictory_known_result_is_not_rewritten(self):
        value=journal('intent','connection');value.write('settings.result.json',receipt('result',outcome='KNOWN_NOT_COMMITTED'))
        with self.assertRaisesRegex(j.JournalStop,'CONTRADICTORY_SQL_RESULT_REFUSED'):
            value.write('settings.reconciliation.json',receipt('reconciliation',outcome='KNOWN_COMMITTED'))

    def test_policy_is_required_public_digest_without_private_payload(self):
        for row in (dict(receipt('intent'),password='synthetic'),dict(receipt('intent'),policySha256=True),
                    dict(receipt('intent'),policySha256='D'*64)):
            with self.assertRaises(j.JournalStop):j.public_receipt('settings.intent.json',row,b.OP,b.SOURCE)
        row=receipt('intent');del row['policySha256']
        with self.assertRaises(j.JournalStop):j.public_receipt('settings.intent.json',row,b.OP,b.SOURCE)

    def test_no_second_intent_or_connection_for_same_settings_operation(self):
        value=journal('intent','connection')
        for kind in ('intent','connection'):
            with self.assertRaisesRegex(j.JournalStop,'ORIGINAL_RECEIPT_IMMUTABLE'):
                value.write('settings.'+kind+'.json',receipt(kind))

    def test_settings_policy_does_not_silently_change_legacy_database_shape(self):
        row=receipt('intent');row['action']='DATABASE_SEED'
        with self.assertRaises(j.JournalStop):j.public_receipt('database.intent.json',row,b.OP,b.SOURCE)

    def test_reconciliation_requires_original_result_and_known_observation(self):
        value=journal('intent','connection')
        with self.assertRaisesRegex(j.JournalStop,'ORIGINAL_SQL_RESULT_REQUIRED'):
            value.write('settings.reconciliation.json',receipt('reconciliation',outcome='KNOWN_COMMITTED'))
        value.write('settings.result.json',receipt('result'))
        with self.assertRaises(j.JournalStop):value.write('settings.reconciliation.json',receipt('reconciliation'))

    def test_action_and_source_binding_cannot_be_substituted(self):
        for field,item in [('action','DATABASE_SEED'),('sourceSha256','c'*64),('operationSha256','c'*64)]:
            row=receipt('intent');row[field]=item
            with self.assertRaises(j.JournalStop):j.public_receipt('settings.intent.json',row,b.OP,b.SOURCE)


if __name__=='__main__':unittest.main(verbosity=2)
