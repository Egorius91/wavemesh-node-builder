"""Original pinned InitDB supervisor. No CLI or default runtime authority.

An including owner admission, original credential operation, held common lock,
stopped panel and native source/package custody are mandatory. Initialization is
not a committed seed, successful login or permission to start the service.
"""
import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys

HERE=Path(__file__).resolve().parent
PANEL_SHA='40f0cdbb62ddd957c351ccb58730b90e5aaceee65e7d90ebc30139bc8573ddef'
BARRIER=r'''import os,sys,resource
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
os.umask(0o077)
if os.read(0,1)!=b'G':sys.exit(122)
panel_fd=int(sys.argv[1]);lock_fd=int(sys.argv[2])
os.set_inheritable(panel_fd,True);os.set_inheritable(lock_fd,True)
os.execve('/proc/self/fd/'+str(panel_fd),['x-ui','setting'],dict(os.environ))
'''


class InitializationStop(RuntimeError):pass


class InitializationPending(InitializationStop):
    def __init__(self,handle):
        self.handle=handle
        super().__init__('ORIGINAL_DBINIT_PENDING_OR_UNKNOWN_NO_REPLAY')


def need(condition,reason='PRIVATE_DATABASE_INITIALIZATION_REFUSED'):
    if not condition:raise InitializationStop(reason)


def load(name):
    spec=importlib.util.spec_from_file_location('dbinit_'+name,HERE/(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


def digest_fd(fd):
    # Compatible with the guest's Python baseline; no file_digest dependency.
    value=hashlib.sha256()
    with os.fdopen(os.dup(fd),'rb') as stream:
        stream.seek(0)
        for block in iter(lambda:stream.read(1024*1024),b''):value.update(block)
    os.lseek(fd,0,os.SEEK_SET)
    return value.hexdigest()


def environment(directory):
    return dict(PATH='/usr/bin:/bin',HOME='/root',LANG='C',LC_ALL='C',
        XUI_DB_TYPE='sqlite',XUI_DB_FOLDER=str(directory),XUI_DEBUG='false',
        XUI_DB_JOURNAL_MODE='WAL',XUI_DB_SYNCHRONOUS='FULL')


def row(journal,kind,**extra):
    return dict(schema=1,kind=kind.upper(),action='DATABASE_INITIALIZE',
        operationSha256=journal.operation_sha,sourceSha256=journal.source_sha,**extra)


class OriginalInitialization:
    def __init__(self,owner,child):
        self.owner=owner;self.child=child;self.reference=None
        self.input_released=False;self.settled=False;self.exit_recorded=False;self.output=None;self.wait_accepted=False
    def __repr__(self):return '<original initializer; output withheld>'
    def __reduce__(self):raise TypeError('ORIGINAL_INITIALIZER_IS_LIVE_ONLY')

    def retain_reference(self):
        if self.reference is None:
            try:reference=self.owner.journal.base.process_ref(self.child.pid)
            except Exception:raise InitializationPending(self) from None
            load('private_admin_journal').reference(reference)
            need(reference['pid']==self.child.pid,'ORIGINAL_INITIALIZER_REFERENCE_MISMATCH')
            self.reference=reference
        try:self.owner._record('dbinit.process.json',row(self.owner.journal,'process',process=self.reference))
        except Exception:raise InitializationPending(self) from None

    def wait(self,timeout=10):
        need(type(timeout) in (int,float) and 0<timeout<=30)
        self.owner._assert_owner()
        if self.output is None:
            self.retain_reference()
            first=not self.input_released
            if first:
                # The original child is still waiting at the public barrier.
                self.owner._guard();self.owner._verify_panel();self.owner._directory_binding(empty=True)
            self.input_released=True
            try:self.output=self.child.communicate(input=b'G' if first else None,timeout=timeout)
            except (subprocess.TimeoutExpired,OSError):raise InitializationPending(self) from None
            self.settled=True
        need(type(self.child.returncode) is int,'ORIGINAL_INITIALIZER_TERMINAL_REQUIRED')
        try:self.owner._record('dbinit.exit.json',row(self.owner.journal,'exit',
            process=self.reference,returncode=self.child.returncode))
        except Exception:raise InitializationPending(self) from None
        self.exit_recorded=True
        need(type(self.output) is tuple and len(self.output)==2,'ORIGINAL_INITIALIZER_OUTPUT_REFUSED')
        stdout,stderr=self.output
        need(type(stdout) is bytes and type(stderr) is bytes and len(stdout)<=65536 and len(stderr)<=65536,
             'ORIGINAL_INITIALIZER_OUTPUT_BOUND_REFUSED')
        need(self.child.returncode==0,'ORIGINAL_DBINIT_NONZERO_NO_REPLAY')
        self.owner._guard();self.owner._directory_binding(empty=False)
        self.wait_accepted=True
        return dict(status='ORIGINAL_DBINIT_ZERO_REQUIRES_DATABASE_READBACK',
            process=dict(self.reference),stdoutBytes=len(stdout),stderrBytes=len(stderr),
            databaseSchemaVerified=False,seedCommitted=False,serviceStarted=False)


class InitializationFlow:
    def __init__(self,credential_flow,panel,*,including_owner_admission=False):
        need(type(including_owner_admission) is bool and including_owner_admission,
             'INCLUDING_OWNER_ADMISSION_REQUIRED')
        need(sys.platform=='linux' and os.geteuid()==0,'LINUX_ROOT_ONLY')
        self.owner_pid=os.getpid();self.flow=credential_flow;self.journal=credential_flow.journal
        self.custody=load('private_admin_database_custody');self.panel=Path(panel)
        self.directory=Path(str(self.custody.database_parent(self.journal.mode,self.journal.operation_sha)))
        self.closed=False;self.claimed=False;self.spawn_attempted=False;self.original=None
        self.fds={};self.panel_fd=None;self.anchor_fd=None;self.directory_fd=None;self.directory_reference=None
        self._guard()

    def __repr__(self):return '<private database initializer; no seed authority>'
    def __reduce__(self):raise TypeError('INITIALIZATION_FLOW_IS_LIVE_ONLY')

    def _assert_owner(self):
        need(not self.closed and os.getpid()==self.owner_pid,'ORIGINAL_INITIALIZER_OWNER_REQUIRED')
        need(sys.platform=='linux' and os.geteuid()==0,'LINUX_ROOT_ONLY')

    def _guard(self):
        self._assert_owner()
        need(not self.flow.closed)
        self.flow._open_lock(create=False);self.flow._guard();self.flow._verify_global()
        expected=(Path('/etc/wavemesh/x-ui') if self.journal.mode=='edis-component' else
                  Path('/tmp')/('wm-edis-private-seed-'+self.journal.operation_sha))
        need(self.flow.parent==expected and self.flow.parent.resolve()==self.flow.parent)
        current=self.flow.parent
        while current!=Path('/'):
            value=current.lstat()
            need(stat.S_ISDIR(value.st_mode) and value.st_uid==value.st_gid==0 and not value.st_mode&0o022)
            if self.journal.mode=='synthetic-offline' and current.parent==Path('/tmp'):break
            current=current.parent
        parent=os.fstat(self.flow.parent_fd);self.custody.private_directory(parent)
        self.custody.same_identity(self.flow.parent.lstat(),self.custody.identity(parent))
        lock=os.fstat(self.flow.lock_fd);self.custody.private_file(lock,main=False);need(lock.st_size==0)
        self.custody.same_identity(os.stat('operator.lock',dir_fd=self.flow.parent_fd,follow_symlinks=False),self.custody.identity(lock))
        import fcntl
        fcntl.flock(self.flow.lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        for handle in self.flow.handles:
            need(handle.settled is True and handle.child.poll() is not None,'ORIGINAL_CREDENTIAL_CHILD_MUST_BE_SETTLED')
        need(self.journal.observe_original('credential')=='ORIGINAL_POSITIVE_TERMINAL',
             'ORIGINAL_POSITIVE_CREDENTIAL_OPERATION_REQUIRED')

    def _record(self,name,value):
        if self.journal.private.exists(name):need(self.journal.read(name)==value,'IMMUTABLE_INITIALIZER_RECEIPT_MISMATCH')
        else:self.journal.write(name,value)

    def _retain_fd(self,fd):
        self.fds[fd]=None
        self.fds[fd]=self.custody.identity(os.fstat(fd))
        return fd

    def _trusted_ancestors(self,path):
        need(path.is_absolute() and path.resolve()==path and not path.is_symlink())
        for parent in path.parents:
            value=parent.lstat()
            need(stat.S_ISDIR(value.st_mode) and value.st_uid==value.st_gid==0 and not value.st_mode&0o022)

    def _verify_panel(self):
        if self.journal.mode=='edis-component':need(self.panel==Path('/usr/local/x-ui/x-ui'),'FIXED_EDIS_PANEL_ONLY')
        self._trusted_ancestors(self.panel)
        if self.panel_fd is None:self.panel_fd=self._retain_fd(os.open(self.panel,os.O_RDONLY|os.O_NOFOLLOW))
        value=os.fstat(self.panel_fd)
        self.custody.same_identity(value,self.fds[self.panel_fd])
        need(stat.S_ISREG(value.st_mode) and value.st_uid==value.st_gid==0 and value.st_nlink==1
             and not value.st_mode&0o022 and value.st_mode&0o100 and 0<value.st_size<=128*1024*1024,
             'PINNED_PANEL_FILE_REQUIRED')
        self.custody.same_identity(self.panel.lstat(),self.fds[self.panel_fd])
        need(digest_fd(self.panel_fd)==PANEL_SHA,'PINNED_PANEL_BYTES_REQUIRED')
        launcher=Path('/usr/bin/python3').resolve();self._trusted_ancestors(launcher)
        value=launcher.lstat()
        need(stat.S_ISREG(value.st_mode) and value.st_uid==value.st_gid==0 and not value.st_mode&0o022 and value.st_mode&0o100,
             'TRUSTED_GUEST_PYTHON_REQUIRED')

    def _open_anchor(self):
        anchor=self.directory.parent
        if self.journal.mode=='edis-component':need(anchor==Path('/etc'))
        else:need(anchor==self.flow.parent)
        need(anchor.resolve()==anchor and not anchor.is_symlink())
        value=anchor.lstat()
        need(stat.S_ISDIR(value.st_mode) and value.st_uid==value.st_gid==0 and not value.st_mode&0o022)
        if self.anchor_fd is None:self.anchor_fd=self._retain_fd(os.open(anchor,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW))
        self.custody.same_identity(value,self.fds[self.anchor_fd])

    def _create_directory(self):
        os.mkdir(self.directory.name,mode=0o700,dir_fd=self.anchor_fd);os.fsync(self.anchor_fd)
        self.directory_fd=self._retain_fd(os.open(self.directory.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=self.anchor_fd))
        value=os.fstat(self.directory_fd);self.directory_reference=self.custody.private_directory(value)
        self._directory_binding(empty=True)
        self._record('dbinit.directory.json',row(self.journal,'directory',directory=self.directory_reference))

    def _directory_binding(self,*,empty):
        need(type(empty) is bool and self.directory_reference is not None)
        need(self.directory.resolve()==self.directory and not self.directory.is_symlink())
        anchor=os.fstat(self.anchor_fd)
        need(stat.S_ISDIR(anchor.st_mode) and anchor.st_uid==anchor.st_gid==0 and not anchor.st_mode&0o022)
        self.custody.same_identity(anchor,self.fds[self.anchor_fd])
        self.custody.same_identity(self.directory.parent.lstat(),self.fds[self.anchor_fd])
        value=os.fstat(self.directory_fd);self.custody.private_directory(value)
        self.custody.same_identity(value,self.directory_reference)
        current=os.stat(self.directory.name,dir_fd=self.anchor_fd,follow_symlinks=False)
        self.custody.private_directory(current);self.custody.same_identity(current,self.directory_reference)
        self.custody.same_identity(self.directory.lstat(),self.directory_reference)
        if empty:need(os.listdir(self.directory_fd)==[],'FRESH_EMPTY_DATABASE_DIRECTORY_REQUIRED')

    def create_original(self):
        self._guard();need(not self.claimed and self.original is None,'NO_SECOND_DATABASE_INITIALIZER')
        need(not self.journal._original_receipts('dbinit'),'ORIGINAL_DBINIT_INTENT_EXISTS_NO_REPLAY')
        need(not os.path.lexists(self.directory),'EXISTING_DATABASE_DIRECTORY_NO_INIT')
        self._verify_panel();self._open_anchor()
        self.journal.write('dbinit.intent.json',row(self.journal,'intent'))
        self.claimed=True  # Before allocation/spawn, including unknown exceptions.
        self._create_directory();self._guard();self._verify_panel()
        self.spawn_attempted=True
        child=subprocess.Popen(['/usr/bin/python3','-I','-B','-c',BARRIER,str(self.panel_fd),str(self.flow.lock_fd)],
            cwd=self.directory,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            pass_fds=(self.panel_fd,self.flow.lock_fd),close_fds=True,env=environment(self.directory))
        self.original=OriginalInitialization(self,child)  # Retain before reference/release.
        self.original.retain_reference()
        return self.original

    def database_custody(self):
        need(self.original is not None and self.original.settled and self.original.exit_recorded and self.original.wait_accepted
             and self.original.child.returncode==0,'ORIGINAL_ZERO_INITIALIZER_REQUIRED')
        self._guard();self._directory_binding(empty=False)
        value=os.stat('x-ui.db',dir_fd=self.directory_fd,follow_symlinks=False)
        main=self.custody.private_file(value,main=True)
        # Metadata only. CLI zero is not schema/user/seed acceptance.
        return self.custody.DatabaseCustody(self.flow,self.directory_reference,main,including_owner_admission=True)

    def close(self):
        if self.closed:return
        self._assert_owner()
        if self.spawn_attempted and self.original is None:raise InitializationPending(self)
        if self.original is not None:
            if (not self.original.settled or not self.original.exit_recorded
                    or self.original.child.poll() is None):raise InitializationPending(self.original)
        for fd,expected in list(self.fds.items()):
            need(expected is not None,'OWN_INITIALIZER_DESCRIPTOR_REFERENCE_UNKNOWN')
            self.custody.same_identity(os.fstat(fd),expected);os.close(fd);del self.fds[fd]
        self.closed=True
