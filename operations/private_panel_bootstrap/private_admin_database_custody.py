"""Read-only Linux custody for an already initialized private panel database.

No CLI, CREATE, InitDB, SQLite open, seed, service mutation or implicit authority.
The including owner must establish original initialization provenance and writer
isolation. Expected inode references and a saved receipt grant neither of those.
This holder deliberately refuses sidecar additions/deletions: the future SQL
owner must account for its own WAL/SHM lifecycle rather than silently adopt it.
"""
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from urllib.parse import quote

DATABASE='x-ui.db'
NAMES=frozenset((DATABASE,DATABASE+'-wal',DATABASE+'-shm',DATABASE+'-journal'))
MAX_BYTES=512*1024*1024


class DatabaseCustodyStop(RuntimeError):pass


def need(condition,reason='PRIVATE_DATABASE_CUSTODY_REFUSED'):
    if not condition:raise DatabaseCustodyStop(reason)


def inode_reference(value):
    need(type(value) is dict and set(value)=={'device','inode'})
    need(type(value['device']) is int and value['device']>=0
         and type(value['inode']) is int and value['inode']>0)
    return dict(value)


def identity(info):return inode_reference(dict(device=info.st_dev,inode=info.st_ino))


def same_identity(info,expected):
    need(identity(info)==inode_reference(expected),'ORIGINAL_DATABASE_INODE_REQUIRED')


def private_directory(info):
    need(type(info.st_uid) is int and type(info.st_gid) is int
         and stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0
         and stat.S_IMODE(info.st_mode)==0o700,'PRIVATE_DATABASE_DIRECTORY_REQUIRED')
    return identity(info)


def private_file(info,*,main):
    need(type(main) is bool)
    need(type(info.st_uid) is int and type(info.st_gid) is int and type(info.st_nlink) is int
         and stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and info.st_nlink==1
         and stat.S_IMODE(info.st_mode)==0o600,'PRIVATE_DATABASE_FILE_REQUIRED')
    need(type(info.st_size) is int and (100<=info.st_size<=MAX_BYTES if main else 0<=info.st_size<=MAX_BYTES),
         'PRIVATE_DATABASE_SIZE_REFUSED')
    return identity(info)


def layout(names):
    need(type(names) in (list,tuple) and all(type(name) is str for name in names))
    need(len(names)==len(set(names)) and DATABASE in names and set(names)<=NAMES,
         'FRESH_PRIVATE_DATABASE_LAYOUT_REQUIRED')
    return frozenset(names)


def database_parent(mode,operation):
    need(type(operation) is str and re.fullmatch('[a-f0-9]{64}',operation))
    if mode=='edis-component':return PurePosixPath('/etc/x-ui')
    need(mode=='synthetic-offline','FIXED_DATABASE_ENVIRONMENT_REQUIRED')
    return PurePosixPath('/tmp')/('wm-edis-private-seed-'+operation)/'database'


def existing_uri(path,*,writable=False):
    # This is only a URI encoder; selecting rw does not authorize an INSERT.
    need(type(writable) is bool,'EXPLICIT_DATABASE_MODE_REQUIRED')
    need(type(path) is str and path.startswith('/') and not path.startswith('//') and '\\' not in path and '\0' not in path)
    parsed=PurePosixPath(path)
    need(str(parsed)==path and '..' not in parsed.parts and parsed.name==DATABASE,
         'CANONICAL_DATABASE_PATH_REQUIRED')
    return 'file://'+quote(path,safe='/')+'?mode='+('rw' if writable else 'ro')


def database_list(rows,path):
    existing_uri(path)
    need(type(rows) is list and len(rows)==1 and type(rows[0]) in (tuple,list) and len(rows[0])==3)
    sequence,name,actual=rows[0]
    need(type(sequence) is int and sequence==0 and name=='main' and actual==path,
         'EXACT_MAIN_DATABASE_NO_ATTACHMENTS_REQUIRED')


class DatabaseCustody:
    def __init__(self,credential_flow,expected_directory,expected_database,*,including_owner_admission=False):
        # A caller's flag is never the human grant. The including operator must
        # bind it to its actual receipt before constructing this native holder.
        need(type(including_owner_admission) is bool and including_owner_admission,
             'INCLUDING_OWNER_ADMISSION_REQUIRED')
        need(sys.platform=='linux' and os.geteuid()==0,'LINUX_ROOT_ONLY')
        self.owner_pid=os.getpid();self.flow=credential_flow;self.closed=False
        self.expected_directory=inode_reference(expected_directory)
        self.expected_database=inode_reference(expected_database)
        self.parent=Path(str(database_parent(self.flow.journal.mode,self.flow.journal.operation_sha)))
        self.directory_fd=None;self.directory_opened_identity=None;self.files={};self.names=None
        try:
            self._guard();self._open_directory()
            self.names=layout(os.listdir(self.directory_fd))
            for name in sorted(self.names):self._bind_file(name)
            self.check()
        except Exception:
            # Only descriptors opened by this constructor; no files are removed.
            self.close()
            raise

    def __repr__(self):return '<private database inode custody; no write authority>'
    def __reduce__(self):raise TypeError('DATABASE_CUSTODY_IS_LIVE_ONLY')

    def _guard(self):
        need(not self.closed and os.getpid()==self.owner_pid,'ORIGINAL_DATABASE_OWNER_PROCESS_REQUIRED')
        need(sys.platform=='linux' and os.geteuid()==0,'LINUX_ROOT_ONLY')
        need(not self.flow.closed and self.flow.journal.mode in ('edis-component','synthetic-offline'))
        self.flow._open_lock(create=False)
        need(type(self.flow.lock_fd) is int and self.flow.lock_fd>=0)
        expected_parent=(Path('/etc/wavemesh/x-ui') if self.flow.journal.mode=='edis-component' else
            Path('/tmp')/('wm-edis-private-seed-'+self.flow.journal.operation_sha))
        need(self.flow.parent==expected_parent)
        parent=os.fstat(self.flow.parent_fd);private_directory(parent)
        same_identity(self.flow.parent.lstat(),identity(parent))
        lock=os.fstat(self.flow.lock_fd);private_file(lock,main=False);need(lock.st_size==0)
        same_identity(os.stat('operator.lock',dir_fd=self.flow.parent_fd,follow_symlinks=False),identity(lock))
        import fcntl
        fcntl.flock(self.flow.lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        self.flow._guard();self.flow._verify_global()
        for handle in self.flow.handles:
            need(handle.settled is True and handle.child.poll() is not None,'ORIGINAL_CREDENTIAL_CHILD_MUST_BE_SETTLED')

    def _check_ancestors(self):
        need(self.parent.resolve()==self.parent and not self.parent.is_symlink())
        current=self.parent
        while current!=Path('/'):
            info=current.lstat()
            need(stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0 and not info.st_mode&0o022)
            if self.flow.journal.mode=='synthetic-offline' and current.parent==Path('/tmp'):break
            current=current.parent

    def _open_directory(self):
        self._check_ancestors()
        info=self.parent.lstat();private_directory(info);same_identity(info,self.expected_directory)
        self.directory_fd=os.open(self.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        actual=os.fstat(self.directory_fd);self.directory_opened_identity=identity(actual)
        private_directory(actual);same_identity(actual,self.expected_directory)

    def _bind_file(self,name):
        before=os.stat(name,dir_fd=self.directory_fd,follow_symlinks=False)
        expected=private_file(before,main=name==DATABASE)
        if name==DATABASE:same_identity(before,self.expected_database)
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=self.directory_fd)
        # Retain immediately, even if a subsequent metadata read refuses.
        self.files[name]=(fd,None)
        actual=os.fstat(fd);self.files[name]=(fd,identity(actual))
        private_file(actual,main=name==DATABASE);same_identity(actual,expected)
        same_identity(os.stat(name,dir_fd=self.directory_fd,follow_symlinks=False),expected)

    def check(self):
        self._guard()
        self._check_ancestors()
        info=os.fstat(self.directory_fd);private_directory(info);same_identity(info,self.expected_directory)
        current=self.parent.lstat();private_directory(current);same_identity(current,self.expected_directory)
        need(layout(os.listdir(self.directory_fd))==self.names,'DATABASE_SIDECAR_LIFECYCLE_REQUIRES_RECONCILIATION')
        for name,(fd,expected) in self.files.items():
            info=os.fstat(fd);private_file(info,main=name==DATABASE);same_identity(info,expected)
            current=os.stat(name,dir_fd=self.directory_fd,follow_symlinks=False)
            private_file(current,main=name==DATABASE);same_identity(current,expected)
        return dict(status='ORIGINAL_PRIVATE_DATABASE_INODES_HELD_READ_ONLY',
            directory=dict(self.expected_directory),database=dict(self.expected_database),
            sidecars=sorted(self.names-{DATABASE}),writeAuthority=False,externalWriterExclusionProven=False)

    def uri(self,*,writable=False):
        self.check()
        return existing_uri(str(self.parent/DATABASE),writable=writable)

    def close(self):
        if self.closed:return
        need(os.getpid()==self.owner_pid,'ORIGINAL_DATABASE_OWNER_PROCESS_REQUIRED')
        for name,(fd,expected) in list(self.files.items()):
            need(expected is not None,'OPEN_DATABASE_DESCRIPTOR_REFERENCE_UNKNOWN')
            same_identity(os.fstat(fd),expected);os.close(fd);del self.files[name]
        if self.directory_fd is not None:
            need(self.directory_opened_identity is not None,'OPEN_DIRECTORY_DESCRIPTOR_REFERENCE_UNKNOWN')
            same_identity(os.fstat(self.directory_fd),self.directory_opened_identity)
            os.close(self.directory_fd);self.directory_fd=None
        self.closed=True
