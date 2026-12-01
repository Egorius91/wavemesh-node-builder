"""Portable service-metadata contract tests; no systemd/runtime proof."""
import importlib.util
from pathlib import Path
import unittest
from unittest import mock

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('service_admission',HERE/'private_admin_service_admission.py')
s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)


def absent():return dict(Id='x-ui.service',LoadState='not-found',ActiveState='inactive',SubState='dead',
                         MainPID='0',FragmentPath='',DropInPaths='',NeedDaemonReload='no')


def encoded(row):return ('\n'.join(k+'='+v for k,v in row.items())+'\n').encode()


class ServiceAdmissionContract(unittest.TestCase):
    def test_absence_only_classifies_observed_metadata(self):
        row=s.parse_unit(encoded(absent()),4)
        self.assertEqual(s.validate_stopped(row),'PANEL_UNIT_ABSENT_READ_ONLY')

    def test_active_or_inconsistent_runtime_is_refused(self):
        for field,value in [('ActiveState','active'),('SubState','running'),('MainPID','123'),('MainPID','00'),
                            ('NeedDaemonReload','yes')]:
            with self.subTest(field=field,value=value),self.assertRaises(s.ServiceAdmissionStop):
                s.validate_stopped(dict(absent(),**{field:value}))

    def test_owned_stopped_loaded_unit_requires_exact_source_pin(self):
        row=dict(absent(),LoadState='loaded',FragmentPath=str(s.UNIT_FILE))
        with self.assertRaises(s.ServiceAdmissionStop):s.validate_stopped(row)
        with self.assertRaises(s.ServiceAdmissionStop):
            s.validate_stopped(row,expected_owned_unit_sha='a'*64,observed_owned_unit_sha='b'*64)
        self.assertEqual(s.validate_stopped(row,expected_owned_unit_sha='a'*64,observed_owned_unit_sha='a'*64),
                         'OWNED_PANEL_UNIT_STOPPED_READ_ONLY')

    def test_hidden_dropins_or_foreign_fragment_are_refused(self):
        for field,value in [('DropInPaths','/etc/systemd/system/x-ui.service.d/foreign.conf'),
                            ('FragmentPath','/usr/lib/systemd/system/x-ui.service')]:
            row=dict(absent(),LoadState='loaded',FragmentPath=str(s.UNIT_FILE),**({} if field=='FragmentPath' else {field:value}))
            row[field]=value
            with self.subTest(field=field),self.assertRaises(s.ServiceAdmissionStop):
                s.validate_stopped(row,expected_owned_unit_sha='a'*64,observed_owned_unit_sha='a'*64)

    def test_orphan_unit_pin_cannot_turn_absence_into_adoption(self):
        with self.assertRaises(s.ServiceAdmissionStop):
            s.validate_stopped(absent(),expected_owned_unit_sha='a'*64,observed_owned_unit_sha='a'*64)

    def test_duplicate_missing_unknown_or_private_fields_refused(self):
        raw=encoded(absent())
        candidates=[raw+b'MainPID=0\n',raw+b'Password=synthetic forbidden\n',encoded({k:v for k,v in absent().items() if k!='Id'}),
                    encoded(dict(absent(),Id='foreign.service')),b'\xff',b'\0',b'x'*8193]
        for candidate in candidates:
            with self.subTest(size=len(candidate)),self.assertRaises(s.ServiceAdmissionStop):s.parse_unit(candidate,0)

    def test_transport_failure_or_loaded_unit_error_is_refused(self):
        for code in (-1,1,255,True):
            with self.subTest(code=code),self.assertRaises(s.ServiceAdmissionStop):s.parse_unit(encoded(absent()),code)
        with self.assertRaises(s.ServiceAdmissionStop):s.parse_unit(encoded(dict(absent(),LoadState='loaded')),4)

    def test_nonlinux_refuses_before_service_or_filesystem_read(self):
        with mock.patch.object(s.sys,'platform','win32'),mock.patch.object(s.subprocess,'run') as run,\
                mock.patch.object(s.Path,'read_text') as read:
            with self.assertRaises(s.ServiceAdmissionStop):s.inspect_stopped_panel('a'*64,mode='edis-component')
            run.assert_not_called();read.assert_not_called()


if __name__=='__main__':unittest.main(verbosity=2)
