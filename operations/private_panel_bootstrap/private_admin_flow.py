"""Private credential supervisor; no CLI and no implicit runtime authority.

Actual including owner grant, source/package pins and isolated writer admission
are mandatory caller responsibilities. Public receipts never carry private data.
Only this process's fresh capability may spawn the original credential writer.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

HERE=Path(__file__).resolve().parent
WORKER_SHA='4e9cacca46897a4555527f4e6897fa2795086e114adb2c115f26d7fb993594c9'
PUBLIC_CREATE=b'{"status":"PRIVATE_CREDENTIAL_SYNCED_PRIVATE_PROTOCOL_WRITTEN"}\n'
PUBLIC_READ=b'{"status":"EXISTING_PRIVATE_PROTOCOL_WRITTEN_READ_ONLY"}\n'
PUBLIC_STOP=b'PRIVATE_ADMIN_STOP_RECONCILE_ORIGINAL_OPERATION\n'
_TOKEN=object()


class FlowStop(RuntimeError):pass


class FlowPending(FlowStop):
    def __init__(self,handle=None):
        self.handle=handle
        super().__init__('PRIVATE_ADMIN_ORIGINAL_PENDING_OR_UNKNOWN_NO_REPLAY')


def need(condition,reason='PRIVATE_ADMIN_FLOW_REFUSED'):
    if not condition:raise FlowStop(reason)


def _digest(value):
    need(type(value) is str and re.fullmatch('[a-f0-9]{64}',value))
    return value


def _load(name):
    spec=importlib.util.spec_from_file_location('private_flow_'+name,HERE/(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value)
    return value


def _row(journal,kind,**extra):
    return dict(schema=1,kind=kind.upper(),action='CREDENTIAL_CREATE',
                operationSha256=journal.operation_sha,sourceSha256=journal.source_sha,**extra)


class _FreshIntent:
    __slots__=('journal','pid','used','token')
    def __init__(self,journal,token):
        need(token is _TOKEN)
        self.journal=journal;self.pid=os.getpid();self.used=False;self.token=token
    def __repr__(self):return '<private-admin fresh capability>'
    def __reduce__(self):raise TypeError('PRIVATE_ADMIN_CAPABILITY_NOT_SERIALIZABLE')
    def consume(self):
        need(self.token is _TOKEN and not self.used and self.pid==os.getpid(),'NO_FRESH_ORIGINAL_SPAWN_AUTHORITY')
        self.used=True


def claim_fresh_intent(journal,*,admitted=False):
    """Caller has already admitted/locked environment; state alone grants nothing."""
    need(type(admitted) is bool and admitted,'INCLUDING_OWNER_ADMISSION_REQUIRED')
    need(not journal._original_receipts('credential'),'ORIGINAL_INTENT_EXISTS_NO_REPLAY')
    journal.write('credential.intent.json',_row(journal,'intent'))
    return _FreshIntent(journal,_TOKEN)


def launch_fresh_once(capability,launch):
    need(type(capability) is _FreshIntent)
    # Consume before allocation/spawn, including exceptions with unknown outcome.
    capability.consume()
    return launch()


class PrivateProjection:
    __slots__=('_value',)
    def __init__(self,raw,operation):
        need(type(raw) is bytes and 0<len(raw)<=2048)
        def pairs(items):
            value={}
            for key,item in items:
                need(key not in value);value[key]=item
            return value
        try:
            value=json.loads(raw,object_pairs_hook=pairs)
            _load('private_admin_sqlite').validate_protocol(value,operation)
        except Exception:raise FlowStop('PRIVATE_ADMIN_PRIVATE_PROTOCOL_REFUSED') from None
        self._value=value
    def __repr__(self):return '<private-admin projection; values withheld>'
    def __reduce__(self):raise TypeError('PRIVATE_ADMIN_PROJECTION_NOT_SERIALIZABLE')
    def for_private_sqlite(self):return dict(self._value)


class OriginalWorker:
    """Retain the exact child and descriptors across observation timeouts."""
    def __init__(self,flow,child,read_fd,credential_fd,public_input,*,reading):
        self.flow=flow;self.child=child;self.read_fd=read_fd;self.credential_fd=credential_fd
        self.public_input=public_input;self.reading=reading;self.reference=None
        self.input_released=False;self.settled=False;self.projection=None;self.output=None
    def __repr__(self):return '<private-admin original child; values withheld>'
    def retain_reference(self):
        if self.reference is None:
            try:self.reference=self.flow.journal.base.process_ref(self.child.pid)
            except Exception:raise FlowPending(self) from None
            _load('private_admin_journal').reference(self.reference)
            need(self.reference['pid']==self.child.pid,'ORIGINAL_CHILD_REFERENCE_MISMATCH')
        if not self.reading:
            expected=_row(self.flow.journal,'process',process=self.reference)
            self.flow._record('credential.process.json',expected)
    def wait(self,timeout=10):
        need(type(timeout) in (int,float) and 0<timeout<=30)
        if self.output is None:
            self.retain_reference()
            first=not self.input_released;self.input_released=True
            try:
                self.output=self.child.communicate(input=self.public_input if first else None,timeout=timeout)
            except subprocess.TimeoutExpired:raise FlowPending(self) from None
            self.settled=True
        if not self.reading:
            self.flow._record('credential.exit.json',_row(self.flow.journal,'exit',
                process=self.reference,returncode=self.child.returncode))
        stdout,stderr=self.output
        expected=PUBLIC_READ if self.reading else PUBLIC_CREATE
        need((self.child.returncode==0 and stdout==expected and stderr==b'') or
             (self.child.returncode!=0 and stdout==b'' and stderr==PUBLIC_STOP),'UNEXPECTED_PUBLIC_HELPER_OUTPUT')
        if self.projection is None:
            raw=os.read(self.read_fd,2049)
            if self.child.returncode!=0:
                need(raw==b'','REFUSED_HELPER_PRIVATE_PROTOCOL_PRESENT')
                raise FlowStop('ORIGINAL_HELPER_NONZERO_RECONCILE_ONLY')
            self.projection=PrivateProjection(raw,self.flow.journal.operation_sha)
        self.flow._verify_credential(self.credential_fd,nonempty=True)
        if self.reading:
            self.flow._record('credential.observation.json',_row(self.flow.journal,'observation',outcome='BOUND_PRIVATE_RECORD'))
        return self.projection


class CredentialFlow:
    def __init__(self,journal,worker,*,owner_grant_sha=None,including_owner_admission=False,owned_unit_sha=None):
        # Flags are not human authorization: the including host operator must
        # bind them to its verified actual owner receipt and current admission.
        need(type(including_owner_admission) is bool and including_owner_admission,'INCLUDING_OWNER_ADMISSION_REQUIRED')
        _digest(owner_grant_sha)
        need(sys.platform=='linux' and os.geteuid()==0,'LINUX_ROOT_ONLY')
        self.journal=journal;self.worker=Path(worker);self.owned_unit_sha=owned_unit_sha
        self.owner_grant_sha=owner_grant_sha;self.handles=[];self.fds=[];self.parent_fd=None;self.lock_fd=None;self.worker_fd=None
        self.global_private=None
        self.create_claimed=False;self.closed=False
        self.service=_load('private_admin_service_admission')
        self.parent=(Path('/etc/wavemesh/x-ui') if journal.mode=='edis-component' else
                     Path('/tmp')/('wm-edis-private-seed-'+journal.operation_sha))
        need(journal.mode in ('edis-component','synthetic-offline'))
        self.credential=self.parent/'admin.json'
        self._guard()

    def _guard(self):
        need(not self.closed)
        return self.service.inspect_stopped_panel(self.journal.machine_sha,mode=self.journal.mode,
                                                  expected_owned_unit_sha=self.owned_unit_sha)

    def _record(self,name,value):
        if self.journal.private.exists(name):
            need(self.journal.read(name)==value,'IMMUTABLE_ORIGINAL_RECEIPT_MISMATCH')
        else:self.journal.write(name,value)

    def _open_lock(self,*,create):
        import fcntl
        if self.parent_fd is None:
            need(self.parent.resolve()==self.parent and not self.parent.is_symlink())
            current=self.parent
            while current!=Path('/'):
                checked=current.lstat()
                need(stat.S_ISDIR(checked.st_mode) and checked.st_uid==0 and checked.st_gid==0 and checked.st_mode&0o022==0)
                if self.journal.mode=='synthetic-offline' and current.parent==Path('/tmp'):break
                current=current.parent
            value=self.parent.lstat()
            need(stat.S_ISDIR(value.st_mode) and value.st_uid==0 and value.st_gid==0 and stat.S_IMODE(value.st_mode)==0o700)
            fd=os.open(self.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);self.fds.append(fd)
            actual=os.fstat(fd);need((value.st_dev,value.st_ino)==(actual.st_dev,actual.st_ino));self.parent_fd=fd
        if self.lock_fd is None:
            flags=os.O_RDWR|os.O_NOFOLLOW|(os.O_CREAT if create else 0)
            fd=os.open('operator.lock',flags,0o600,dir_fd=self.parent_fd);self.fds.append(fd)
            value=os.fstat(fd);actual=os.stat('operator.lock',dir_fd=self.parent_fd,follow_symlinks=False)
            need(stat.S_ISREG(value.st_mode) and value.st_uid==0 and value.st_gid==0 and value.st_nlink==1
                 and stat.S_IMODE(value.st_mode)==0o600 and value.st_size==0
                 and (value.st_dev,value.st_ino)==(actual.st_dev,actual.st_ino))
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);self.lock_fd=fd
        # The real path is common to all operation IDs. Per-operation locks
        # alone would not exclude competing writes to the fixed credential DB.
        if self.global_private is None:
            state=self.parent/'state';creating=create and not os.path.lexists(state)
            self.global_private=self.journal.base.Private(state,create=creating)
            if creating:os.fsync(self.parent_fd)

    def _global_row(self):
        return dict(schema=1,kind='ORIGINAL_PRIVATE_CREDENTIAL_INTENT',operationSha256=self.journal.operation_sha,
                    sourceSha256=self.journal.source_sha,ownerGrantSha256=self.owner_grant_sha)

    def _claim_global(self):
        need(not self.global_private.exists('credential-owner.intent.json'),'GLOBAL_ORIGINAL_INTENT_EXISTS_NO_CREATE')
        self.global_private.write('credential-owner.intent.json',self._global_row())

    def _verify_global(self):
        row=self.global_private.read('credential-owner.intent.json')
        expected=self._global_row()
        need(type(row) is dict and set(row)==set(expected))
        need(type(row['schema']) is int and row['schema']==1)
        _digest(row['ownerGrantSha256'])
        # A new including READ grant may reconcile an old grant's original
        # operation; preserve its original grant rather than rewriting it.
        expected['ownerGrantSha256']=row['ownerGrantSha256']
        need(row==expected,'FOREIGN_GLOBAL_ORIGINAL_BINDING_REFUSED')

    def _verify_worker(self):
        need(self.worker.is_absolute() and self.worker.resolve()==self.worker and not self.worker.is_symlink())
        for parent in self.worker.parents:
            value=parent.lstat()
            need(stat.S_ISDIR(value.st_mode) and value.st_uid==0 and value.st_gid==0 and value.st_mode&0o022==0)
        if self.worker_fd is None:
            self.worker_fd=os.open(self.worker,os.O_RDONLY|os.O_NOFOLLOW);self.fds.append(self.worker_fd)
        with os.fdopen(os.dup(self.worker_fd),'rb') as stream:
            value=os.fstat(stream.fileno())
            need(stat.S_ISREG(value.st_mode) and value.st_uid==0 and value.st_gid==0 and value.st_nlink==1
                 and value.st_mode&0o022==0 and value.st_mode&0o100 and value.st_size<=16*1024*1024)
            need(hashlib.file_digest(stream,'sha256').hexdigest()==WORKER_SHA,'PINNED_HELPER_ONLY')
            actual=self.worker.lstat()
            need((value.st_dev,value.st_ino)==(actual.st_dev,actual.st_ino))
        os.lseek(self.worker_fd,0,os.SEEK_SET)

    def _verify_credential(self,fd,*,nonempty):
        value=os.fstat(fd);actual=os.stat('admin.json',dir_fd=self.parent_fd,follow_symlinks=False)
        need(stat.S_ISREG(value.st_mode) and value.st_uid==0 and value.st_gid==0 and value.st_nlink==1
             and stat.S_IMODE(value.st_mode)==0o600 and (0<value.st_size<=2048 if nonempty else value.st_size==0)
             and (value.st_dev,value.st_ino)==(actual.st_dev,actual.st_ino))

    def _spawn(self,credential_fd,*,reading):
        read_fd,write_fd=os.pipe();self.fds.extend((read_fd,write_fd));os.fchmod(write_fd,0o600)
        body=json.dumps(dict(mode=self.journal.mode,operationSha256=self.journal.operation_sha,
            machineSha256=self.journal.machine_sha,hostnameSha256=hashlib.sha256(os.uname().nodename.encode()).hexdigest(),
            credentialFd=credential_fd,protocolFd=write_fd)).encode()
        mode='--read-existing-private-protocol' if reading else '--create-private-credential'
        child=subprocess.Popen(['/proc/self/fd/'+str(self.worker_fd),mode],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            cwd=self.parent,pass_fds=(self.worker_fd,self.lock_fd,credential_fd,write_fd),close_fds=True,
            env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
        handle=OriginalWorker(self,child,read_fd,credential_fd,body,reading=reading)
        self.handles.append(handle)
        os.close(write_fd);self.fds.remove(write_fd)
        handle.retain_reference()
        return handle

    def create_original(self):
        need(not self.create_claimed,'NO_SECOND_CREATE_IN_FLOW')
        self._open_lock(create=True);self._guard();self._verify_worker()
        need(not os.path.lexists(self.credential),'EXISTING_PRIVATE_RECORD_NO_CREATE')
        self._claim_global()
        capability=claim_fresh_intent(self.journal,admitted=True);self.create_claimed=True
        def allocate_and_spawn():
            fd=os.open('admin.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=self.parent_fd)
            self.fds.append(fd);self._verify_credential(fd,nonempty=False);os.fsync(self.parent_fd)
            self._guard()
            return self._spawn(fd,reading=False)
        return launch_fresh_once(capability,allocate_and_spawn)

    def reconcile_original(self):
        self._open_lock(create=False);self._guard();self._verify_worker()
        self._verify_global()
        for handle in self.handles:
            if handle.child.poll() is None:raise FlowPending(handle)
        state=self.journal.observe_original('credential')
        need(state in ('ORIGINAL_POSITIVE_TERMINAL','ORIGINAL_NONZERO_TERMINAL'),
             'ORIGINAL_TERMINAL_EVIDENCE_REQUIRED_NO_CREATE')
        fd=os.open('admin.json',os.O_RDONLY|os.O_NOFOLLOW,dir_fd=self.parent_fd);self.fds.append(fd)
        self._verify_credential(fd,nonempty=True)
        # Reader result only observes a bound private record. In particular a
        # nonzero original does not gain INSERT or durability authority here.
        return self._spawn(fd,reading=True)

    def close(self):
        if self.closed:return
        for handle in self.handles:
            if not handle.settled or handle.child.poll() is None:raise FlowPending(handle)
        while self.fds:os.close(self.fds.pop())
        if self.global_private is not None:
            value=self.global_private;self.global_private=None;value.close()
        self.closed=True
