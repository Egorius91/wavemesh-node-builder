"""Future admitted fresh disposable offline VM fixture; never a deploy command.

No default execution grant. Host must verify the actual functional owner grant,
frozen source/input, stand lease/resources/deadline and final owned-VM discard.
Guest PASS alone is insufficient. Real servers/credentials/PKI are excluded.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path,PurePosixPath
import re
import socket
import stat
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
def load(name):
    s=importlib.util.spec_from_file_location('bootstrap_fixture_'+name,HERE/(name+'.py'))
    v=importlib.util.module_from_spec(s);s.loader.exec_module(v);return v
ARCHIVE_SHA='bf80a75d67c8ee1f20d9a238aca6526ec883d65eae7c3b6c845c28ebb06b4175'
PANEL_SHA='40f0cdbb62ddd957c351ccb58730b90e5aaceee65e7d90ebc30139bc8573ddef'
XRAY_SHA='a27e3f95ab6ce270956d0cecd32eda4686a811afc71c64a6a734a3dede14883e'
TARGETS=('/usr/local/x-ui','/etc/x-ui','/usr/bin/x-ui','/etc/systemd/system/x-ui.service',
    '/etc/systemd/system/x-ui.service.d','/etc/default/x-ui','/var/log/x-ui',
    '/etc/systemd/system/multi-user.target.wants/x-ui.service')
RELOAD_BARRIER=r'''import os,sys,resource
resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
if os.read(0,1)!=b'G':sys.exit(122)
os.execve('/usr/bin/systemctl',['systemctl','--no-ask-password','daemon-reload'],
          {'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
'''


class FixtureStop(RuntimeError):pass
def need(condition,reason='PRIVATE_BOOTSTRAP_FIXTURE_REFUSED'):
    if not condition:raise FixtureStop(reason)
def sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for value in iter(lambda:f.read(1024*1024),b''):h.update(value)
    return h.hexdigest()
def unique(pairs):
    result={}
    for key,value in pairs:
        need(key not in result,'DUPLICATE_PUBLIC_MANIFEST_KEY');result[key]=value
    return result
def trusted_helper_directory(operation):
    need(type(operation) is str and re.fullmatch('[a-f0-9]{64}',operation) is not None,'HELPER_OPERATION_DIGEST_REQUIRED')
    # /usr/local ancestors may belong to staff or permit group writes. Keep
    # those existing permissions intact and require the same strict custody
    # checks under the system library root before creating only our directory.
    return PurePosixPath('/usr/lib')/('wm-private-bootstrap-'+operation)
def public_error(exc):
    result=dict(exceptionType=type(exc).__name__)
    fixed_types={'FixtureStop','FlowStop','SeedFlowStop','SettingsFlowStop','RuntimeStop','UnitStop',
        'ServiceControlStop','LoginFlowStop','JournalStop','ServiceAdmissionStop','DatabaseCustodyStop',
        'InitializationStop','LoginJournalStop','ServiceJournalStop','SettingsStop','SeedStop'}
    if type(exc).__name__ in fixed_types and len(exc.args)==1 and type(exc.args[0]) is str and re.fullmatch('[A-Z][A-Z0-9_]{0,160}',exc.args[0]):
        result['fixedReason']=exc.args[0]
    if type(getattr(exc,'sqlite_errorcode',None)) is int:result['sqliteErrorCode']=exc.sqlite_errorcode
    return result


class NativeFixture:
    def __init__(self,root,*,including_owner_admission=False):
        need(type(including_owner_admission) is bool and including_owner_admission,'INCLUDING_OWNER_ADMISSION_REQUIRED')
        need(sys.platform=='linux' and os.geteuid()==0 and socket.gethostname()=='wm-local-test','FRESH_OFFLINE_LINUX_VM_ONLY')
        self.root=Path(root)
        need(re.fullmatch('/tmp/wm-private-panel-input-[a-f0-9]{16}',str(self.root)) is not None
             and self.root.resolve()==self.root and not self.root.is_symlink(),'FIXED_PRIVATE_FIXTURE_INPUT_REQUIRED')
        self._private_directory(self.root)
        self.manifest=self.read('MANIFEST.json')
        self._validate_manifest()
        self.operation=self.manifest['operationSha256'];self.source=self.manifest['sourceSha256']
        self.machine=self.manifest['machineSha256'];self.grant=self.manifest['ownerGrantSha256']
        need(self.root.name=='wm-private-panel-input-'+self.operation[:16],'OPERATION_INPUT_BINDING_REQUIRED')
        need(hashlib.sha256(Path('/etc/machine-id').read_bytes().strip()).hexdigest()==self.machine,'FIXED_GUEST_MACHINE_REQUIRED')
        self.parent=Path('/tmp')/('wm-edis-private-seed-'+self.operation)
        self.helper_directory=Path(str(trusted_helper_directory(self.operation)))
        self.helper=self.helper_directory/'private-admin-linux-amd64'
        self.policy=dict(schema=1,operationSha256=self.operation,webPort=19090)
        self.phase='PRECHECK';self.children=[];self.journal=None;self.flow=None;self.initializer=None
        self.seed=None;self.settings=None;self.runtime=None;self.control=None;self.login=None
        self.completed=False;self.cleanup_result=None

    def __repr__(self):return '<disposable native private-bootstrap fixture>'
    def __reduce__(self):raise TypeError('NATIVE_FIXTURE_IS_LIVE_ONLY')
    def _private_directory(self,path):
        info=path.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0 and stat.S_IMODE(info.st_mode)==0o700
             and not path.is_symlink(),'PRIVATE_OWNED_INPUT_DIRECTORY_REQUIRED')
    def read(self,name):
        need(re.fullmatch(r'[A-Z][A-Z0-9-]*\.json',name) is not None,'FIXED_PUBLIC_INPUT_RECORD_NAME')
        fd=os.open(self.root/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        with os.fdopen(fd,'rb') as f:
            info=os.fstat(f.fileno())
            need(stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and info.st_nlink==1
                 and stat.S_IMODE(info.st_mode)==0o600 and 0<info.st_size<=256*1024,'PRIVATE_PUBLIC_RECORD_CUSTODY_REQUIRED')
            raw=f.read(256*1024+1);need(len(raw)==info.st_size,'BOUNDED_PUBLIC_INPUT_RECORD_REQUIRED')
        return json.loads(raw,object_pairs_hook=unique)
    def save(self,name,value):
        need(re.fullmatch(r'[A-Z][A-Z0-9-]*\.json',name) is not None,'FIXED_PUBLIC_OUTPUT_RECORD_NAME')
        data=json.dumps(value,sort_keys=True,separators=(',',':')).encode('ascii')+b'\n'
        fd=os.open(self.root/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
        parent=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(parent)
        finally:os.close(parent)
    def _validate_manifest(self):
        v=self.manifest
        need(type(v) is dict and set(v)=={'schema','operationSha256','ownerGrantSha256','machineSha256','builderCommit','files','sourceSha256'}
             and type(v['schema']) is int and v['schema']==1,'EXACT_PUBLIC_FIXTURE_MANIFEST_REQUIRED')
        for k in ('operationSha256','ownerGrantSha256','machineSha256','sourceSha256'):
            need(type(v[k]) is str and re.fullmatch('[a-f0-9]{64}',v[k]) is not None,'FIXTURE_DIGEST_REQUIRED')
        need(type(v['builderCommit']) is str and re.fullmatch('[a-f0-9]{40}',v['builderCommit']) is not None,'BUILDER_SOURCE_COMMIT_REQUIRED')
        need(type(v['files']) is dict and 20<=len(v['files'])<=2048,'FROZEN_PUBLIC_PAYLOAD_FILES_REQUIRED')
        for name,pin in v['files'].items():
            parsed=PurePosixPath(name)
            need(type(name) is str and str(parsed)==name and not parsed.is_absolute() and '..' not in parsed.parts
                 and not any(p in ('.git','.env') or p.endswith('.dpapi') for p in parsed.parts)
                 and (parsed.parts[0]=='builder' or name in ('runtime.tar.gz','private-admin-linux-amd64')),
                 'PUBLIC_FROZEN_PAYLOAD_PATH_REQUIRED')
            need(type(pin) is str and re.fullmatch('[a-f0-9]{64}',pin) is not None,'PAYLOAD_DIGEST_REQUIRED')
            path=self.root/name;need(path.resolve()==path and not path.is_symlink(),'EXACT_PAYLOAD_FILE_PATH_REQUIRED')
            info=path.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and info.st_nlink==1
                 and not info.st_mode&0o6022 and 0<=info.st_size<=512*1024*1024,'ROOT_PUBLIC_PAYLOAD_CUSTODY_REQUIRED')
            need(sha(path)==pin,'FROZEN_PUBLIC_PAYLOAD_DIGEST_MISMATCH')
        for path in (self.root/'builder').rglob('*'):
            need(not path.is_symlink(),'NO_PAYLOAD_SYMLINKS')
            if path.is_file():need(path.relative_to(self.root).as_posix() in v['files'],'UNLISTED_BUILDER_SOURCE_FILE')
        need(v['files'].get('runtime.tar.gz')==ARCHIVE_SHA,'EXACT_PINNED_RUNTIME_ARCHIVE_REQUIRED')
        need(v['files'].get('private-admin-linux-amd64')==load('private_admin_flow').WORKER_SHA,'EXACT_PRIVATE_HELPER_REQUIRED')
        need(hashlib.sha256(json.dumps(v['files'],sort_keys=True,separators=(',',':')).encode()).hexdigest()==v['sourceSha256'],
             'FROZEN_PAYLOAD_TABLE_BINDING_REQUIRED')
        need(bool((self.root/'private-admin-linux-amd64').stat().st_mode&0o100),'EXECUTABLE_PINNED_HELPER_REQUIRED')

    def admit(self):
        need(all(not os.path.lexists(p) for p in (*TARGETS,str(self.parent),str(self.helper_directory))),'FRESH_INSTALL_TARGETS_MUST_BE_ABSENT')
        observed=load('private_admin_service_admission').inspect_stopped_panel(self.machine,mode='synthetic-offline')
        for port in (19090,2096):
            p=subprocess.run(['/usr/bin/ss','-H','-ltn','sport = :'+str(port)],capture_output=True,timeout=10,
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
            need(p.returncode==0 and p.stdout.strip()==p.stderr==b'','FRESH_PANEL_AND_SUBSCRIPTION_PORTS_REQUIRED')
        journal=load('private_admin_journal');base=journal.shared_source()
        self.save('ADMITTED.json',dict(schema=1,operationSha256=self.operation,sourceSha256=self.source,
            ownerGrantSha256=self.grant,machineSha256=self.machine,builderCommit=self.manifest['builderCommit'],
            originalWrapper=base.process_ref(os.getppid()),targetsAbsent=[*TARGETS,str(self.helper_directory)],privateRootAbsent=True,
            service=observed,realData=False,guestAcceptance=False))

    def installed(self):
        admitted=self.read('ADMITTED.json')
        need(admitted['operationSha256']==self.operation and admitted['sourceSha256']==self.source
             and admitted['ownerGrantSha256']==self.grant and admitted['machineSha256']==self.machine,'SAME_ORIGINAL_INSTALL_ADMISSION_REQUIRED')
        base=load('private_admin_journal').shared_source()
        need(base.process_ref(os.getppid())==admitted['originalWrapper'],'SAME_LIVE_INSTALLER_WRAPPER_REQUIRED')
        path=self.root/'builder/tools/import_pinned_xui_release.py'
        spec=importlib.util.spec_from_file_location('fixture_actual_pinned_importer',path)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        with (self.root/'runtime.tar.gz').open('rb') as stream:rows=module.validate_archive(stream,ARCHIVE_SHA,PANEL_SHA,XRAY_SHA)
        for row in rows:
            path=Path('/usr/local').joinpath(*row['name'].split('/'));info=path.lstat()
            need(info.st_uid==info.st_gid==0 and not info.st_mode&0o6022 and not path.is_symlink(),'INSTALLED_PACKAGE_ROOT_CUSTODY_REQUIRED')
            if row['directory']:need(stat.S_ISDIR(info.st_mode),'INSTALLED_PACKAGE_DIRECTORY_REQUIRED')
            else:need(stat.S_ISREG(info.st_mode) and info.st_size==row['size'] and sha(path)==row['sha256'],'INSTALLED_ARCHIVE_MEMBER_DIGEST_REQUIRED')
        unit=Path('/etc/systemd/system/x-ui.service');info=unit.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and info.st_nlink==1 and not info.st_mode&0o022,'OWN_IMPORTED_UNIT_REQUIRED')
        text=unit.read_text()
        need('ExecStart=/usr/local/x-ui/x-ui' in text and 'WorkingDirectory=/usr/local/x-ui' in text
             and not any(s.startswith(('ExecStartPre=','ExecStartPost=','ExecStop=')) for s in text.splitlines()),'PREPARE_ONLY_IMPORTED_UNIT_REQUIRED')
        manager=Path('/usr/bin/x-ui');info=manager.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and not info.st_mode&0o6022
             and info.st_mode&0o100,'OWNED_IMPORTED_MANAGER_REQUIRED')
        text=manager.read_text();need(text.startswith('#!/usr/bin/env bash\n') and 'systemctl start x-ui' in text
            and 'curl' not in text and 'wget' not in text,'LOCAL_ONLY_IMPORTED_MANAGER_REQUIRED')
        result=dict(status='ACTUAL_BUILDER_PINNED_FILES_VERIFIED',members=len(rows),panelSha256=PANEL_SHA,xraySha256=XRAY_SHA,
            originalUnitSha256=sha(unit),originalUnitInode=dict(device=unit.stat().st_dev,inode=unit.stat().st_ino),
            managerSha256=sha(manager),legacySeedCalled=False,serviceStarted=False)
        self.save('INSTALLED.json',result);return result

    def install_helper(self):
        need(not os.path.lexists(self.helper_directory),'FRESH_TRUSTED_HELPER_DIRECTORY_REQUIRED')
        current=self.helper_directory.parent
        while True:
            info=current.lstat()
            need(stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0 and not info.st_mode&0o022
                 and not current.is_symlink(),'TRUSTED_HELPER_ANCESTORS_REQUIRED')
            if current==Path('/'):break
            current=current.parent
        pin=load('private_admin_flow').WORKER_SHA
        self.save('HELPER-INTENT.json',dict(operationSha256=self.operation,sourceSha256=self.source,sha256=pin,
            directory=str(self.helper_directory),freshDirectoryRequired=True))
        self.helper_directory.mkdir(mode=0o700)
        fd=os.open(self.helper,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o700)
        with os.fdopen(fd,'wb') as out,(self.root/'private-admin-linux-amd64').open('rb') as source:
            size=0
            for block in iter(lambda:source.read(1024*1024),b''):
                size+=len(block);need(size<=16*1024*1024,'PINNED_HELPER_SIZE_BOUND');out.write(block)
            out.flush();os.fsync(out.fileno())
        need(sha(self.helper)==pin,'INSTALLED_PRIVATE_HELPER_DIGEST_REQUIRED')
        directory=os.open(self.helper_directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(directory)
        finally:os.close(directory)
        info=self.helper.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and info.st_nlink==1
             and stat.S_IMODE(info.st_mode)==0o700,'INSTALLED_PRIVATE_HELPER_CUSTODY_REQUIRED')
        self.save('HELPER-INSTALLED.json',dict(status='PINNED_HELPER_IN_TRUSTED_OPERATION_DIRECTORY',
            sha256=pin,bytes=size,file=dict(device=info.st_dev,inode=info.st_ino),path=str(self.helper)))

    def prepare_unit(self,installed):
        unit_core=load('private_admin_service_unit');path=Path(unit_core.FRAGMENT)
        new=unit_core.render('synthetic-offline',self.policy);expected=unit_core.unit_sha('synthetic-offline',self.policy)
        row=load('private_admin_service_runtime').unit_snapshot()
        need(row['ActiveState']=='inactive' and row['SubState']=='dead' and row['MainPID']=='0' and row['DropInPaths']=='',
             'INSTALLED_PANEL_MUST_NOT_START_DURING_PREPARATION')
        fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC)
        with os.fdopen(fd,'r+b',buffering=0) as f:
            info=os.fstat(f.fileno())
            need(dict(device=info.st_dev,inode=info.st_ino)==installed['originalUnitInode']
                 and sha(path)==installed['originalUnitSha256'],'ORIGINAL_IMPORTED_UNIT_BEFORE_REWRITE_REQUIRED')
            self.save('UNIT-INTENT.json',dict(oldSha256=installed['originalUnitSha256'],newSha256=expected,
                originalInode=installed['originalUnitInode'],bytes=len(new),operationSha256=self.operation,sourceSha256=self.source))
            f.seek(0);f.truncate();need(f.write(new)==len(new),'COMPLETE_OWN_UNIT_WRITE_REQUIRED');f.flush();os.fsync(f.fileno())
        need(sha(path)==expected,'NEW_PRIVATE_UNIT_READBACK_REQUIRED')
        self.reload_original()
        stopped=load('private_admin_service_admission').inspect_stopped_panel(self.machine,mode='synthetic-offline',expected_owned_unit_sha=expected)
        row=load('private_admin_service_runtime').unit_snapshot();unit_core.stopped(row)
        need(row['UnitFileState']=='disabled','FRESH_OWN_UNIT_MUST_REMAIN_DISABLED')
        self.save('UNIT-PREPARED.json',dict(status='OWN_PRIVATE_UNIT_RELOADED_AND_STOPPED',unitSha256=expected,service=stopped,unit=row))
        return expected

    def reload_original(self):
        base=load('private_admin_journal').shared_source()
        self.save('RELOAD-INTENT.json',dict(action='DAEMON_RELOAD',operationSha256=self.operation,sourceSha256=self.source))
        child=subprocess.Popen(['/usr/bin/python3','-I','-B','-c',RELOAD_BARRIER],stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
        retained=dict(child=child,released=False,collected=False,reference=None);self.children.append(retained)
        reference=base.process_ref(child.pid);retained['reference']=reference
        self.save('RELOAD-PROCESS.json',dict(process=reference));retained['released']=True
        try:output=child.communicate(input=b'G',timeout=30)
        except subprocess.TimeoutExpired:raise FixtureStop('ORIGINAL_DAEMON_RELOAD_UNKNOWN_RETAIN_HANDLE_NO_REPLAY') from None
        retained['collected']=True
        self.save('RELOAD-EXIT.json',dict(process=reference,returncode=child.returncode))
        need(child.returncode==0 and output==(None,None),'ORIGINAL_DAEMON_RELOAD_ZERO_REQUIRED')

    def wait_original(self,handle,limit=30):
        end=time.monotonic()+limit
        while True:
            remaining=end-time.monotonic();need(remaining>0,'ORIGINAL_CHILD_WINDOW_EXPIRED_NO_REPLAY')
            try:return handle.wait(timeout=min(5,remaining))
            except Exception as exc:
                if getattr(exc,'handle',None) is not handle:raise
                if getattr(handle,'child',None) is None:raise

    def no_subscription_listener(self):
        p=subprocess.run(['/usr/bin/ss','-H','-ltn','sport = :2096'],capture_output=True,timeout=10,
            env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
        need(p.returncode==0 and p.stdout.strip()==p.stderr==b'','SUBSCRIPTION_SERVER_MUST_REMAIN_DISABLED')

    def pipeline(self):
        self.phase='INSTALLED_READBACK';installed=self.installed()
        self.phase='PRIVATE_UNIT_PREPARATION';unit_sha=self.prepare_unit(installed)
        self.phase='TRUSTED_PRIVATE_HELPER';self.install_helper()
        need(not os.path.lexists(self.parent),'NO_EXISTING_SYNTHETIC_PRIVATE_OPERATION')
        self.parent.mkdir(mode=0o700);(self.parent/'logs').mkdir(mode=0o700)
        self.journal=load('private_admin_journal').OperationJournal(self.parent/'state',self.operation,self.source,self.machine,
            mode='synthetic-offline',create=True)
        self.flow=load('private_admin_flow').CredentialFlow(self.journal,self.helper,
            owner_grant_sha=self.grant,including_owner_admission=True,owned_unit_sha=unit_sha)
        self.phase='ORIGINAL_PRIVATE_CREDENTIAL';creator=self.flow.create_original();projection=self.wait_original(creator)
        self.phase='ORIGINAL_SCHEMA_INITIALIZER'
        self.initializer=load('private_admin_initialization').InitializationFlow(self.flow,Path('/usr/local/x-ui/x-ui'),including_owner_admission=True)
        initialized=self.initializer.create_original();self.wait_original(initialized)
        self.phase='ORIGINAL_PRIVATE_SQL_SEED'
        self.seed=load('private_admin_seed_flow').SeedFlow(self.initializer,projection,including_owner_admission=True)
        original_seed=self.seed.open_original();original_seed.execute_once();original_seed.reconcile()
        need(original_seed.reconciled_outcome=='KNOWN_COMMITTED','KNOWN_ORIGINAL_SEED_REQUIRED');self.seed.close()
        self.phase='ORIGINAL_PUBLIC_PANEL_SETTINGS'
        self.settings=load('private_admin_settings_flow').PanelSettingsFlow(self.seed,self.policy,including_owner_admission=True)
        original_settings=self.settings.open_original();original_settings.execute_once();original_settings.reconcile()
        need(original_settings.reconciled_outcome=='KNOWN_COMMITTED','KNOWN_ORIGINAL_SETTINGS_REQUIRED');self.settings.close()
        self.runtime=load('private_admin_service_runtime').NativeServiceRuntime(self.settings,including_owner_admission=True)
        self.control=load('private_admin_service_control').NativeServiceControl(self.runtime,including_owner_admission=True)
        self.phase='ORIGINAL_SERVICE_START';started=self.wait_original(self.control.begin('start'));self.no_subscription_listener()
        self.login=load('private_admin_login_flow').NativePrivateLogin(self.control,including_owner_admission=True)
        self.phase='ORIGINAL_PRIVATE_LOGIN';logged=self.wait_original(self.login.begin('initial'))
        self.phase='ORIGINAL_CONTROLLED_RESTART';restarted=self.wait_original(self.control.begin('restart'));self.no_subscription_listener()
        self.phase='ORIGINAL_PRIVATE_RESTART_LOGIN';relogged=self.wait_original(self.login.begin('restart'))
        self.save('BEFORE-CLEANUP.json',dict(status='NATIVE_PRIVATE_BOOTSTRAP_BEFORE_CLEANUP',started=started,
            initialLogin=logged,restarted=restarted,restartLogin=relogged,credentialCreates=1,privateUserSeedTransactions=1,
            publicSettingsTransactions=1,loginPosts=2,realData=False,fullBetaAccepted=False))
        self.completed=True

    def cleanup(self):
        self.phase='OWN_GUEST_CLEANUP'
        if self.login is not None:self.login.close()
        if self.control is not None:
            if self.control.handles:
                need(all(h.accepted for h in self.control.handles.values()),'UNVERIFIED_ORIGINAL_SERVICE_REQUIRES_OUTER_VM_CLEANUP')
                if 'stop' not in self.control.handles:self.wait_original(self.control.begin('stop'))
            self.control.close()
        if self.runtime is not None:self.runtime.close()
        if self.settings is not None:self.settings.close()
        if self.seed is not None:self.seed.close()
        if self.initializer is not None:self.initializer.close()
        if self.flow is not None:self.flow.close()
        if self.journal is not None:self.journal.close()
        for original in self.children:
            need(original['collected'] and original['child'].poll() is not None,'ORIGINAL_RELOAD_MUST_BE_TERMINAL')
        unit=load('private_admin_service_unit');expected=unit.unit_sha('synthetic-offline',self.policy)
        stopped=load('private_admin_service_admission').inspect_stopped_panel(self.machine,mode='synthetic-offline',expected_owned_unit_sha=expected)
        row=load('private_admin_service_runtime').unit_snapshot();unit.stopped(row)
        need(row['UnitFileState']=='disabled','OWN_UNIT_MUST_REMAIN_DISABLED_AFTER_CLEANUP')
        self.no_subscription_listener()
        self.cleanup_result=dict(status='OWN_GUEST_SERVICE_STOPPED_ORIGINAL_CHILDREN_AND_FDS_CLOSED',service=stopped,unit=row,
            privateCredentialDatabaseLogsRetainedOnlyInOwnedDisposableOverlay=True,requiresHostVmClosureAndOverlayDiscard=True)
        self.save('GUEST-CLEANUP.json',self.cleanup_result)

    def run(self):
        failure=None;cleanup_failure=None
        try:self.pipeline()
        except Exception as exc:failure=dict(phase=self.phase,**public_error(exc))
        try:self.cleanup()
        except Exception as exc:cleanup_failure=dict(phase=self.phase,**public_error(exc))
        passed=self.completed and failure is None and cleanup_failure is None
        self.save('GUEST-RESULT.json',dict(status='GUEST_PASS_REQUIRES_OWN_HOST_VM_DISCARD' if passed else 'FAIL_REQUIRES_OWN_HOST_VM_CLEANUP',
            operationSha256=self.operation,sourceSha256=self.source,builderCommit=self.manifest['builderCommit'],
            failure=failure,cleanupFailure=cleanup_failure,originalProcesses=self.public_originals(),guestOnlyPassed=passed,hostCleanupVerified=False,
            realServerTouched=False,realData=False,fullBetaAccepted=False))
        return 0 if passed else 1

    def public_originals(self):
        result={}
        def append(name,handle):
            child=getattr(handle,'child',None)
            result[name]=dict(process=copy_reference(getattr(handle,'reference',None)),
                returncode=None if child is None else child.poll(),
                collected=bool(getattr(handle,'collected',getattr(handle,'settled',False))),
                exitRecorded=getattr(handle,'exit_recorded',None),
                accepted=getattr(handle,'accepted',getattr(handle,'wait_accepted',None)))
            if hasattr(handle,'approved'):result[name]['knownParentApprovals']=len(handle.approved)
        if self.flow is not None:
            for index,handle in enumerate(self.flow.handles):append('credential-'+str(index),handle)
        if self.initializer is not None and self.initializer.original is not None:append('dbinit',self.initializer.original)
        if self.control is not None:
            for name,handle in self.control.handles.items():append('service-'+name,handle)
        if self.login is not None:
            for name,handle in self.login.handles.items():append('login-'+name,handle)
        return result


def copy_reference(value):
    if value is None:return None
    load('private_admin_journal').reference(value)
    return {k:value[k] for k in ('pid','bootId','startTicks')}


def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=('admit','run'));p.add_argument('input')
    p.add_argument('--including-owner-admission',action='store_true');args=p.parse_args()
    try:
        fixture=NativeFixture(args.input,including_owner_admission=args.including_owner_admission)
        if args.action=='admit':fixture.admit();return 0
        return fixture.run()
    except Exception:
        print('PRIVATE_BOOTSTRAP_FIXTURE_STOP',file=sys.stderr);return 1


if __name__=='__main__':sys.exit(main())
