"""One original private login after start, and one after controlled restart.

No CLI/default grant. Clear passwords are read only inside the pinned Go child.
Parent pipes carry a private verifier projection or public TCP metadata. Unknown
login outcomes retain the original child and never authorize another login POST.
"""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
def load(name):
    s=importlib.util.spec_from_file_location('panel_login_'+name,HERE/(name+'.py'))
    v=importlib.util.module_from_spec(s);s.loader.exec_module(v);return v
audit=load('private_admin_login_journal');control_core=load('private_admin_service_control');flow_core=load('private_admin_flow')


class LoginFlowStop(RuntimeError):pass
class LoginFlowPending(LoginFlowStop):
    def __init__(self,handle):
        self.handle=handle;super().__init__('ORIGINAL_PRIVATE_LOGIN_PENDING_OR_UNVERIFIED_NO_REPLAY')
def need(condition,reason='PRIVATE_PANEL_LOGIN_FLOW_REFUSED'):
    if not condition:raise LoginFlowStop(reason)
def identity(value):return value.st_dev,value.st_ino


class OriginalPrivateLogin:
    def __init__(self,owner,stage,expected):
        self.owner=owner;self.stage=stage;self.expected=copy.deepcopy(expected)
        self.child=None;self.spawn_attempted=False;self.reference=None;self.input_released=False
        self.collected=False;self.output=None;self.exit_recorded=False;self.accepted=False
        self.fds={};self.reader=None;self.challenge_read=None;self.challenge_write=None
        self.approval_read=None;self.approval_write=None;self._private_input=None
        self.buffer=b'';self.pending=None;self.peer_proof=None;self.ack_attempted=False;self.ack_bytes=None
        self.approved=[];self.readback=None;self.closed=False
    def __repr__(self):return '<original private login; all private values withheld>'
    def __reduce__(self):raise TypeError('ORIGINAL_PRIVATE_LOGIN_IS_LIVE_ONLY')

    def record(self,kind,**extra):
        try:self.owner.evidence.record(self.stage,kind,self.owner.evidence.row(self.stage,kind,**extra))
        except Exception:raise LoginFlowPending(self) from None

    def _retain(self,fd):
        self.fds[fd]=None;self.fds[fd]=identity(os.fstat(fd));return fd
    def _close_fd(self,fd):
        need(fd in self.fds and self.fds[fd] is not None and identity(os.fstat(fd))==self.fds[fd],
             'ORIGINAL_LOGIN_PIPE_DESCRIPTOR_REQUIRED')
        os.close(fd);del self.fds[fd]

    def launch(self):
        self.owner._guard();need(not self.closed,'ORIGINAL_LOGIN_CLOSED')
        if self.child is not None:
            self._close_child_ends();return self
        need(not self.spawn_attempted,'ORIGINAL_PRIVATE_LOGIN_SPAWN_UNKNOWN_NO_REPLAY')
        self.owner._same_runtime(self.expected)
        self.record('intent',expectedRuntime=self.expected)
        native=self.owner.runtime;native.flow._verify_worker()
        if self.reader is None:self.reader=native.open_credential_reader(self.expected)
        if self.challenge_read is None:
            read,write=os.pipe();self.challenge_read=self._retain(read);self.challenge_write=self._retain(write)
            os.fchmod(write,0o600);os.set_blocking(read,False)
        if self.approval_read is None:
            read,write=os.pipe();self.approval_read=self._retain(read);self.approval_write=self._retain(write)
            os.fchmod(write,0o600)
        self._private_input=json.dumps(dict(schema=1,operationSha256=native.journal.operation_sha,
            machineSha256=native.journal.machine_sha,hostnameSha256=hashlib.sha256(os.uname().nodename.encode()).hexdigest(),
            mode=native.journal.mode,credentialFd=self.reader,challengeFd=self.challenge_write,
            approvalFd=self.approval_read,lockFd=native.flow.lock_fd,parentPid=os.getpid(),port=native.policy['webPort'],
            expectedProjection=native.creator.projection.for_private_sqlite()),separators=(',',':')).encode('utf-8')
        need(len(self._private_input)<=4096,'BOUNDED_PRIVATE_LOGIN_INPUT_REQUIRED')
        self.spawn_attempted=True
        try:
            self.child=subprocess.Popen(['/proc/self/fd/'+str(native.flow.worker_fd),'--login-original-private-panel'],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,close_fds=True,
                cwd=native.flow.parent,pass_fds=(native.flow.worker_fd,native.flow.lock_fd,self.reader,
                    self.challenge_write,self.approval_read),env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
        except Exception:raise LoginFlowPending(self) from None
        self._close_child_ends();return self

    def _close_child_ends(self):
        for attr in ('challenge_write','approval_read'):
            fd=getattr(self,attr)
            if fd is not None:
                self._close_fd(fd);setattr(self,attr,None)

    def _reference(self):
        if self.reference is None:
            try:reference=self.owner.runtime.journal.base.process_ref(self.child.pid)
            except Exception:raise LoginFlowPending(self) from None
            audit.j.reference(reference);need(reference['pid']==self.child.pid,'ORIGINAL_LOGIN_CHILD_PID_REQUIRED')
            self.reference=reference
        self.record('process',process=self.reference)

    def _live_child(self):
        need(self.child.poll() is None,'ORIGINAL_LOGIN_CHILD_MUST_REMAIN_LIVE')
        try:reference=self.owner.runtime.journal.base.process_ref(self.child.pid)
        except Exception:raise LoginFlowPending(self) from None
        need(reference==self.reference,'SAME_ORIGINAL_LOGIN_CHILD_REQUIRED')

    def _receive_challenge(self):
        if self.pending is not None:return
        try:raw=os.read(self.challenge_read,513)
        except BlockingIOError:return
        need(type(raw) is bytes,'PUBLIC_PEER_PIPE_BYTES_REQUIRED')
        self.buffer+=raw;need(len(self.buffer)<=512,'PUBLIC_PEER_PIPE_BOUNDS')
        if b'\n' not in self.buffer:return
        line,self.buffer=self.buffer.split(b'\n',1)
        try:
            def unique(pairs):
                d={}
                for key,value in pairs:
                    need(key not in d,'DUPLICATE_PEER_CHALLENGE_FIELDS');d[key]=value
                return d
            value=json.loads(line,object_pairs_hook=unique)
        except (ValueError,TypeError):raise LoginFlowStop('PUBLIC_PEER_CHALLENGE_FORMAT_REFUSED') from None
        ordinal=len(self.approved)+1
        need(type(value) is dict and set(value)=={'schema','ordinal','serverPort','clientPort'}
             and type(value['schema']) is int and value['schema']==1 and type(value['ordinal']) is int
             and value['ordinal']==ordinal and 1<=ordinal<=3 and type(value['serverPort']) is int
             and value['serverPort']==self.owner.runtime.policy['webPort'] and type(value['clientPort']) is int
             and 1<=value['clientPort']<=65535,'SEQUENTIAL_FIXED_PUBLIC_PEER_CHALLENGE_REQUIRED')
        self.pending=value;self.peer_proof=None;self.ack_attempted=False;self.ack_bytes=None

    def _advance_peer(self):
        self._receive_challenge()
        if self.pending is None:return
        ordinal=self.pending['ordinal']
        if not self.ack_attempted:
            self._live_child()
            proof=self.owner.runtime.established_peer(self.expected,self.pending)
            if self.peer_proof is None:self.peer_proof=proof
            else:need(proof==self.peer_proof,'ORIGINAL_ESTABLISHED_PEER_REQUIRED_AFTER_METADATA_LOSS')
            self.record('peer-'+str(ordinal),process=self.reference,peer=self.peer_proof)
            self._live_child();self.owner.runtime.flow._verify_credential(self.reader,nonempty=True)
            # Commit this local one-byte attempt before write. Any write error
            # is UNKNOWN and can never authorize another G for that connection.
            self.ack_attempted=True
            try:self.ack_bytes=os.write(self.approval_write,b'G')
            except OSError:raise LoginFlowPending(self) from None
        need(type(self.ack_bytes) is int and self.ack_bytes==1,'ORIGINAL_PEER_APPROVAL_WRITE_UNKNOWN_NO_REPLAY')
        self.record('approved-'+str(ordinal),process=self.reference,ordinal=ordinal,bytesWritten=1)
        self.approved.append(copy.deepcopy(self.peer_proof));self.pending=None;self.peer_proof=None

    def wait(self,timeout=10):
        need(type(timeout) in (int,float) and 0<timeout<=30,'BOUNDED_ORIGINAL_LOGIN_WAIT_REQUIRED')
        self.owner._guard();need(not self.closed,'ORIGINAL_LOGIN_CLOSED')
        if self.child is None:self.launch()
        self._close_child_ends();deadline=time.monotonic()+timeout
        if not self.collected:self._reference()
        while not self.collected:
            if self.input_released:
                # Settle a known approval even after child exit. An unknown
                # approval can only wait/reap this child, never send another G.
                settle_known=self.pending is not None and self.ack_attempted and self.ack_bytes==1
                may_approve=self.child.poll() is None and not (self.pending is not None and self.ack_attempted)
                if settle_known or may_approve:
                    try:self._advance_peer()
                    except LoginFlowPending:raise
                    except Exception:raise LoginFlowPending(self) from None
            remaining=deadline-time.monotonic()
            if remaining<=0:raise LoginFlowPending(self)
            first=not self.input_released
            if first:self.owner._same_runtime(self.expected)
            self.input_released=True
            try:
                self.output=self.child.communicate(input=self._private_input if first else None,timeout=min(0.03,remaining))
                self.collected=True
            except subprocess.TimeoutExpired:continue
            except (OSError,ValueError):
                # Finish the same input pipe, without resending the private
                # payload. EOF lets an incomplete input fail inside Go.
                if self.child.stdin is not None:
                    try:self.child.stdin.close()
                    except (OSError,ValueError):pass
                    self.child.stdin=None
                raise LoginFlowPending(self) from None
        self._private_input=None
        need(type(self.child.returncode) is int,'ORIGINAL_LOGIN_CHILD_TERMINAL_REQUIRED')
        self.record('exit',process=self.reference,returncode=self.child.returncode);self.exit_recorded=True
        need(self.child.returncode==0,'ORIGINAL_PRIVATE_LOGIN_NONZERO_NO_REPLAY')
        need(self.output==(audit.PUBLIC_STDOUT,b''),'FIXED_PUBLIC_PRIVATE_LOGIN_OUTPUT_REQUIRED')
        need(len(self.approved)==3 and self.pending is None and self.buffer==b'','THREE_ORIGINAL_KERNEL_APPROVALS_REQUIRED')
        if self.readback is None:self.readback=self.owner._same_runtime(self.expected)
        self.record('readback',runtime=self.readback,proof=copy.deepcopy(audit.PUBLIC_PROOF));self.accepted=True
        return dict(audit.PUBLIC_PROOF,stage=self.stage,runtime=copy.deepcopy(self.readback),writeAuthority=False)

    def close(self):
        if self.closed:return
        self.owner._guard()
        need(self.child is not None and self.collected and self.exit_recorded and self.child.poll() is not None,
             'ORIGINAL_LOGIN_CHILD_MUST_BE_SETTLED_BEFORE_CLOSE')
        for fd in list(self.fds):self._close_fd(fd)
        if self.reader is not None:self.owner.runtime.release_credential_reader(self.reader);self.reader=None
        self._private_input=None;self.output=None;self.closed=True


class NativePrivateLogin:
    def __init__(self,control,*,including_owner_admission=False):
        need(type(including_owner_admission) is bool and including_owner_admission,'INCLUDING_OWNER_ADMISSION_REQUIRED')
        need(sys.platform=='linux' and os.geteuid()==0,'LINUX_ROOT_ONLY')
        self.owner_pid=os.getpid();self.control=control;self.runtime=control.runtime
        self.closed=False;self.handles={};self._guard()
        self.evidence=audit.LoginJournal(control,flow_core.WORKER_SHA)
    def __repr__(self):return '<native original private-login owner>'
    def __reduce__(self):raise TypeError('NATIVE_PRIVATE_LOGIN_IS_LIVE_ONLY')
    def _guard(self):
        need(not self.closed and os.getpid()==self.owner_pid and sys.platform=='linux' and os.geteuid()==0,
             'SAME_NATIVE_PRIVATE_LOGIN_OWNER_REQUIRED');self.control._guard()
        need(self.control.owner_pid==self.owner_pid,'SAME_SERVICE_AND_LOGIN_OWNER_REQUIRED')
    def _same_runtime(self,expected):
        self._guard();value=control_core.public_running(self.runtime.active())
        need(value==expected,'SAME_ORIGINAL_PANEL_RUNTIME_FOR_PRIVATE_LOGIN_REQUIRED');return value
    def begin(self,stage):
        self._guard();need(stage in audit.STAGES,'FIXED_PRIVATE_LOGIN_STAGE_REQUIRED')
        need(stage not in self.handles,'NO_SECOND_ORIGINAL_PRIVATE_LOGIN')
        need(all(h.accepted for h in self.handles.values()),'UNSETTLED_PRIVATE_LOGIN_BLOCKS_NEW_ATTEMPT')
        need('stop' not in self.control.handles,'OWN_PANEL_MUST_NOT_BE_STOPPED')
        action='start' if stage=='initial' else 'restart'
        need(action in self.control.handles and self.control.handles[action].accepted,'ACCEPTED_OWN_SERVICE_ACTION_REQUIRED')
        if stage=='initial':need(not self.handles and 'restart' not in self.control.handles,'INITIAL_LOGIN_BEFORE_CONTROLLED_RESTART_REQUIRED')
        else:need('initial' in self.handles and self.handles['initial'].accepted,'ACCEPTED_INITIAL_PRIVATE_LOGIN_REQUIRED')
        need(not any(self.evidence.exists(stage,k) for k in audit.KINDS),'SAVED_PRIVATE_LOGIN_CANNOT_AUTHORIZE_REPLAY')
        expected=self.control.handles[action].observation;self._same_runtime(expected)
        handle=OriginalPrivateLogin(self,stage,expected);self.handles[stage]=handle
        return handle.launch()
    def close(self):
        if self.closed:return
        self._guard()
        for handle in self.handles.values():handle.close()
        self.closed=True
