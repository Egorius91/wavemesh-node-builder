"""Pure unit text/metadata fixtures; no systemd, Linux process or service run."""
import copy
import importlib.util
import os
from pathlib import Path
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('panel_unit_spec',HERE/'private_admin_service_unit.py')
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
POLICY=dict(schema=1,operationSha256='a'*64,webPort=21553)
BOOT='12345678-1234-1234-1234-123456789abc'
REF=dict(pid=123,bootId=BOOT,startTicks=456)


def metadata(*,running=False):
    return dict(Id='x-ui.service',LoadState='loaded',ActiveState='active' if running else 'inactive',
        SubState='running' if running else 'dead',MainPID='123' if running else '0',
        InvocationID='b'*32 if running else '',NRestarts='0',FragmentPath=m.FRAGMENT,
        DropInPaths='',NeedDaemonReload='no',UnitFileState='disabled')


def encoded(value):return ''.join(k+'='+v+'\n' for k,v in value.items()).encode('ascii')


class ServiceUnitTests(unittest.TestCase):
    def test_fixed_edis_db_log_paths_and_pinned_installed_panel(self):
        spec=m.specification('edis-component',POLICY)
        self.assertEqual(spec['databaseDirectory'],'/etc/x-ui');self.assertEqual(spec['logDirectory'],'/etc/wavemesh/x-ui/logs')
        text=m.render('edis-component',POLICY).decode('ascii')
        self.assertIn('ExecStart=/usr/bin/env -i PATH=/usr/bin:/bin ',text)
        self.assertIn(' /usr/local/x-ui/x-ui\n',text);self.assertIn('UMask=0077\n',text)
        self.assertIn('LimitCORE=0\n',text);self.assertIn('StandardOutput=null\n',text)

    def test_synthetic_paths_are_bound_to_operation(self):
        spec=m.specification('synthetic-offline',POLICY);root='/tmp/wm-edis-private-seed-'+'a'*64
        self.assertEqual(spec['databaseDirectory'],root+'/database');self.assertEqual(spec['logDirectory'],root+'/logs')

    def test_manager_environment_poison_is_not_rendered_or_inherited(self):
        before=m.render('synthetic-offline',POLICY)
        with patch.dict(os.environ,{'XUI_PORT':'65535','HTTP_PROXY':'SYNTHETIC_PRIVATE_SENTINEL','XUI_DEBUG':'true'}):
            after=m.render('synthetic-offline',POLICY)
        self.assertEqual(before,after);self.assertNotIn(b'SYNTHETIC_PRIVATE_SENTINEL',after)
        self.assertIn(b'XUI_DEBUG=false',after);self.assertIn(b'XUI_LOG_LEVEL=error',after)

    def test_no_arbitrary_mode_address_path_or_boolean_port(self):
        with self.assertRaises(m.UnitStop):m.render('any-server',POLICY)
        for value in (dict(POLICY,webListen='0.0.0.0'),dict(POLICY,logDirectory='/tmp/foreign'),dict(POLICY,webPort=True)):
            with self.assertRaises(m.policy_core.SettingsStop):m.render('edis-component',value)

    def test_render_hash_is_deterministic_and_binds_public_policy(self):
        self.assertEqual(m.unit_sha('edis-component',POLICY),m.unit_sha('edis-component',dict(POLICY)))
        self.assertNotEqual(m.unit_sha('edis-component',POLICY),m.unit_sha('edis-component',dict(POLICY,webPort=21554)))

    def test_complete_metadata_round_trip(self):
        value=metadata();self.assertEqual(m.parse_show(encoded(value)),value)
        self.assertEqual(m.parse_show(encoded(value)+b'\n\n'),value)
        self.assertFalse(m.stopped(value)['writeAuthority'])

    def test_metadata_duplicate_extra_missing_nul_encoding_or_bounds_refuse(self):
        raw=encoded(metadata())
        for bad in (raw+b'Id=x-ui.service\n',raw+b'Password=SYNTHETIC\n',b'Id=x-ui.service\n',raw+b'\0',b'\xff',b'x'*16385):
            with self.assertRaises(m.UnitStop):m.parse_show(bad)

    def test_stopped_snapshot_cannot_be_running_or_have_main_pid(self):
        for changes in (dict(MainPID='123'),dict(ActiveState='active'),dict(SubState='running')):
            with self.assertRaises(m.UnitStop):m.stopped(dict(metadata(),**changes))

    def test_foreign_unit_fragment_dropin_or_reload_required_refuse(self):
        for key,value in [('Id','foreign.service'),('FragmentPath','/tmp/foreign.service'),('DropInPaths','/tmp/foreign.conf'),
                          ('NeedDaemonReload','yes'),('LoadState','not-found'),('UnitFileState','masked')]:
            with self.assertRaises(m.UnitStop):m.stopped(dict(metadata(),**{key:value}))

    def test_active_requires_exact_pid_and_valid_public_process_reference(self):
        digest=m.unit_sha('edis-component',POLICY)
        out=m.active(metadata(running=True),REF,digest);self.assertEqual(out['process'],REF);self.assertFalse(out['writeAuthority'])
        for ref in (dict(REF,pid=124),dict(REF,pid=True),dict(REF,startTicks=0),dict(REF,bootId='bad'),dict(REF,private='no')):
            with self.assertRaises(m.UnitStop):m.active(metadata(running=True),ref,digest)

    def test_automatic_restart_never_passes_baseline_acceptance(self):
        with self.assertRaisesRegex(m.UnitStop,'UNEXPECTED_AUTOMATIC_PANEL_RESTART'):
            m.active(dict(metadata(running=True),NRestarts='1'),REF,'c'*64)

    def test_invocation_id_and_main_pid_are_canonical(self):
        for changes in (dict(InvocationID=''),dict(InvocationID='0'*32),dict(InvocationID='B'*32),dict(MainPID='00123'),dict(MainPID=True)):
            with self.assertRaises(m.UnitStop):m.active(dict(metadata(running=True),**changes),REF,'c'*64)

    def test_controlled_restart_has_two_distinct_real_identity_shapes(self):
        before=m.active(metadata(running=True),REF,'c'*64)
        after=m.active(dict(metadata(running=True),MainPID='124',InvocationID='d'*32),dict(REF,pid=124,startTicks=900),'c'*64)
        self.assertEqual(m.restarted(before,after),dict(status='PANEL_RESTART_METADATA_CHANGED',writeAuthority=False))

    def test_reused_pid_requires_later_birth_and_new_invocation(self):
        before=m.active(metadata(running=True),REF,'c'*64)
        after=m.active(dict(metadata(running=True),InvocationID='d'*32),dict(REF,startTicks=900),'c'*64)
        m.restarted(before,after)
        for ticks in (456,455):
            bad=copy.deepcopy(after);bad['process']['startTicks']=ticks
            with self.assertRaises(m.UnitStop):m.restarted(before,bad)

    def test_restart_cannot_change_unit_digest_boot_or_keep_invocation(self):
        before=m.active(metadata(running=True),REF,'c'*64)
        after=m.active(dict(metadata(running=True),MainPID='124',InvocationID='d'*32),dict(REF,pid=124,startTicks=900),'c'*64)
        for key,value in [('unit','foreign.service'),('unitSha256','e'*64),('invocationId','b'*32),('writeAuthority',True)]:
            bad=copy.deepcopy(after);bad[key]=value
            with self.assertRaises(m.UnitStop):m.restarted(before,bad)
        bad=copy.deepcopy(after);bad['process']['bootId']='87654321-1234-1234-1234-123456789abc'
        with self.assertRaises(m.UnitStop):m.restarted(before,bad)

    def test_unvalidated_runtime_shape_never_becomes_restart_proof(self):
        before=m.active(metadata(running=True),REF,'c'*64)
        for bad in ({'status':'PANEL_UNIT_RUNNING_METADATA_VALIDATED'},dict(before,private='no')):
            with self.assertRaises(m.UnitStop):m.restarted(before,bad)

    def test_snapshot_and_process_inputs_are_not_mutated_or_aliased(self):
        value=metadata(running=True);reference=dict(REF);before=copy.deepcopy(value)
        out=m.active(value,reference,'c'*64);reference['pid']=999
        self.assertEqual(value,before);self.assertEqual(out['process'],REF)


if __name__=='__main__':unittest.main(verbosity=2)
