"""Native one-owner start/restart/stop with retained original command handles.

Default denied. No CLI, credential read, login or automatic mutation retry. A
timeout retains the same systemctl child; a successful exit needs kernel readback.
"""
import copy
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys

HERE=Path(__file__).resolve().parent
def load(name):
    s=importlib.util.spec_from_file_location('service_control_'+name,HERE/(name+'.py'))
    v=importlib.util.module_from_spec(s);s.loader.exec_module(v);return v
evidence=load('private_admin_service_journal')
BARRIER=r'''import os,sys,resource
resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
if os.read(0,1)!=b'G':sys.exit(122)
executable=int(sys.argv[1]);lock=int(sys.argv[2]);action=sys.argv[3]
if action not in ('start','restart','stop'):sys.exit(123)
os.set_inheritable(executable,True);os.set_inheritable(lock,True)
os.execve('/proc/self/fd/'+str(executable),['systemctl','--no-ask-password',action,'x-ui.service'],
          {'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
'''


class ServiceControlStop(RuntimeError):pass
class ServiceControlPending(ServiceControlStop):
    def __init__(self,handle):
        self.handle=handle;super().__init__('ORIGINAL_SERVICE_COMMAND_PENDING_OR_UNVERIFIED_NO_REPLAY')
def need(condition,reason='PRIVATE_PANEL_SERVICE_CONTROL_REFUSED'):
    if not condition:raise ServiceControlStop(reason)


def public_running(value):
    return dict(status='OWNED_PANEL_RUNNING_READBACK',runtime=copy.deepcopy(value['runtime']),listener=copy.deepcopy(value['listener']))


class OriginalServiceCommand:
    def __init__(self,owner,action,before):
        self.owner=owner;self.action=action;self.before=copy.deepcopy(before)
        self.child=None;self.spawn_attempted=False;self.reference=None;self.input_released=False
        self.collected=False;self.exit_recorded=False;self.observation=None;self.accepted=False
    def __repr__(self):return '<original service command; no credential data>'
    def __reduce__(self):raise TypeError('ORIGINAL_SERVICE_COMMAND_IS_LIVE_ONLY')

    def record(self,kind,**extra):
        value=self.owner.evidence.row(self.action,kind,**extra)
        try:self.owner.evidence.record(self.action,kind,value)
        except Exception:raise ServiceControlPending(self) from None

    def launch(self):
        self.owner._guard()
        if self.child is not None:return self
        need(not self.spawn_attempted,'ORIGINAL_SERVICE_SPAWN_UNKNOWN_NO_REPLAY')
        self.owner._precondition(self.action,self.before)
        self.record('intent',before=self.before)
        self.owner._verify_executables()
        self.spawn_attempted=True
        try:
            self.child=subprocess.Popen(['/usr/bin/python3','-I','-B','-c',BARRIER,
                str(self.owner.systemctl_fd),str(self.owner.runtime.flow.lock_fd),self.action],
                stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                pass_fds=(self.owner.systemctl_fd,self.owner.runtime.flow.lock_fd),close_fds=True,
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
        except Exception:raise ServiceControlPending(self) from None
        return self

    def wait(self,timeout=10):
        need(type(timeout) in (int,float) and 0<timeout<=30,'BOUNDED_ORIGINAL_CONTROLLER_WAIT_REQUIRED')
        self.owner._guard()
        if self.child is None:self.launch()
        if not self.collected:
            if self.reference is None:
                try:self.reference=self.owner.runtime.journal.base.process_ref(self.child.pid)
                except Exception:raise ServiceControlPending(self) from None
                evidence.j.reference(self.reference)
                need(self.reference['pid']==self.child.pid,'ORIGINAL_CONTROLLER_PID_REQUIRED')
            self.record('process',commandProcess=self.reference)
            first=not self.input_released
            if first:
                self.owner._precondition(self.action,self.before);self.owner._verify_executables()
            self.input_released=True
            try:output=self.child.communicate(input=b'G' if first else None,timeout=timeout)
            except (subprocess.TimeoutExpired,OSError):raise ServiceControlPending(self) from None
            need(output==(None,None),'CONTROLLER_OUTPUT_MUST_BE_DISCARDED')
            self.collected=True
        need(type(self.child.returncode) is int,'ORIGINAL_CONTROLLER_TERMINAL_REQUIRED')
        self.record('exit',commandProcess=self.reference,returncode=self.child.returncode);self.exit_recorded=True
        need(self.child.returncode==0,'ORIGINAL_SERVICE_COMMAND_NONZERO_NO_REPLAY')
        if self.observation is None:
            try:self.observation=self.owner._observe(self.action,self.before)
            except Exception:raise ServiceControlPending(self) from None
        self.record('readback',observation=self.observation);self.accepted=True
        return dict(status='ORIGINAL_SERVICE_COMMAND_AND_READBACK_ACCEPTED',action=self.action,
                    process=copy.deepcopy(self.reference),observation=copy.deepcopy(self.observation),
                    loginVerified=False,credentialWrites=0)


class NativeServiceControl:
    def __init__(self,runtime,*,including_owner_admission=False):
        need(type(including_owner_admission) is bool and including_owner_admission,'INCLUDING_OWNER_ADMISSION_REQUIRED')
        need(sys.platform=='linux' and os.geteuid()==0,'LINUX_ROOT_ONLY')
        self.owner_pid=os.getpid();self.runtime=runtime;self.closed=False;self.handles={}
        self.systemctl_fd=None;self.systemctl_identity=None
        self._guard()
        self.owner_reference=runtime.journal.base.process_ref(self.owner_pid)
        evidence.j.reference(self.owner_reference);need(self.owner_reference['pid']==self.owner_pid,'ACTUAL_SERVICE_OWNER_REFERENCE_REQUIRED')
        self.evidence=evidence.ServiceJournal(runtime.journal,owner_process=self.owner_reference,
            owner_grant_sha=runtime.flow.owner_grant_sha,unit_sha=runtime.expected_unit_sha,policy_sha=runtime.policy_sha)

    def __repr__(self):return '<native private-panel lifecycle owner>'
    def __reduce__(self):raise TypeError('NATIVE_SERVICE_CONTROL_IS_LIVE_ONLY')

    def _guard(self):
        need(not self.closed and os.getpid()==self.owner_pid and sys.platform=='linux' and os.geteuid()==0,
             'SAME_NATIVE_SERVICE_OWNER_REQUIRED');self.runtime._guard()

    def _verify_executables(self):
        self._guard();path=Path('/usr/bin/systemctl')
        for launcher in (path,Path('/usr/bin/python3').resolve()):
            need(launcher.is_absolute() and launcher.resolve()==launcher,'TRUSTED_FIXED_LAUNCHER_PATH_REQUIRED')
            for node in (launcher,*launcher.parents):
                info=node.lstat()
                need(info.st_uid==info.st_gid==0 and not info.st_mode&0o022 and not stat.S_ISLNK(info.st_mode),
                     'TRUSTED_ROOT_LAUNCHER_REQUIRED')
            need(stat.S_ISREG(launcher.stat().st_mode) and launcher.stat().st_mode&0o100,'EXECUTABLE_LAUNCHER_REQUIRED')
        if self.systemctl_fd is None:
            self.systemctl_fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
            info=os.fstat(self.systemctl_fd);self.systemctl_identity=(info.st_dev,info.st_ino)
        info=os.fstat(self.systemctl_fd);named=path.lstat()
        need((info.st_dev,info.st_ino)==self.systemctl_identity==(named.st_dev,named.st_ino)
             and stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and info.st_nlink==1
             and info.st_mode&0o100 and not info.st_mode&0o022,'SAME_SYSTEMCTL_EXECUTABLE_REQUIRED')

    def _precondition(self,action,before):
        self._guard()
        if action=='start':self.runtime.stopped();need(before is None,'FRESH_STOPPED_START_REQUIRED')
        else:
            current=public_running(self.runtime.active())
            need(current==before,'ORIGINAL_OWNED_PANEL_RUNTIME_REQUIRED')

    def _observe(self,action,before):
        self._guard()
        if action=='stop':
            self.runtime.stopped()
            return dict(status='OWNED_PANEL_STOPPED_READBACK',unitSha256=self.runtime.expected_unit_sha,writeAuthority=False)
        value=public_running(self.runtime.active())
        need(value['listener']['port']==self.runtime.policy['webPort'],'CONFIGURED_PANEL_PORT_REQUIRED')
        if action=='restart':evidence.unit.restarted(before['runtime'],value['runtime'])
        return value

    def begin(self,action):
        self._guard();need(action in evidence.ACTIONS,'FIXED_SERVICE_ACTION_REQUIRED')
        need(action not in self.handles,'NO_SECOND_ORIGINAL_SERVICE_ACTION')
        need(all(h.accepted for h in self.handles.values()),'UNSETTLED_ORIGINAL_SERVICE_COMMAND_NO_NEW_MUTATION')
        if action=='start':need(not self.handles,'INITIAL_START_ONLY')
        else:
            need('start' in self.handles and 'stop' not in self.handles,'ORIGINAL_ACCEPTED_START_REQUIRED')
        need(not any(self.evidence.exists(action,k) for k in evidence.KINDS),'SAVED_SERVICE_EVIDENCE_CANNOT_AUTHORIZE_REPLAY')
        before=None if action=='start' else public_running(self.runtime.active())
        if action!='start':
            previous=self.handles.get('restart',self.handles['start'])
            need(before==previous.observation,'LAST_ORIGINAL_ACCEPTED_PANEL_RUNTIME_REQUIRED')
        self._precondition(action,before)
        handle=OriginalServiceCommand(self,action,before);self.handles[action]=handle
        return handle.launch()

    def close(self):
        if self.closed:return
        self._guard()
        need(all(h.child is not None and h.exit_recorded and h.child.poll() is not None for h in self.handles.values()),
             'ORIGINAL_CONTROLLER_MUST_BE_SETTLED_BEFORE_CLOSE')
        if self.systemctl_fd is not None:
            info=os.fstat(self.systemctl_fd)
            need((info.st_dev,info.st_ino)==self.systemctl_identity,'ORIGINAL_SYSTEMCTL_DESCRIPTOR_REQUIRED')
            os.close(self.systemctl_fd);self.systemctl_fd=None
        self.closed=True
