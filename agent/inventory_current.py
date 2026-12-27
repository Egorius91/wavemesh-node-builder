"""Inventory current algorithm over an explicit deadline-bounded OS boundary.

No raw proc/fs implementation is silently enabled. Ordinary open/read/stat and
O_NONBLOCK on a regular/proc file do not provide a hard cancellation guarantee.
The resolver therefore refuses until a real owning syscall boundary is supplied.
Models replace only that resolver; all parsing/checks below are production code.
"""
from datetime import datetime,timezone
import errno,hashlib,json,os,stat,struct
from pathlib import PurePosixPath
from scoped_deadline import ScopedDeadline,DeadlineStop
from runtime_findings import unique_object

LIMIT=4<<20
# Linux syscall-boundary flags; Windows models use the same contract without IO.
NONBLOCK=getattr(os,'O_NONBLOCK',0x800)
CLOEXEC=getattr(os,'O_CLOEXEC',0x80000)
NOFOLLOW=getattr(os,'O_NOFOLLOW',0x20000)
_WOULD_BLOCK=object()


def _inventory_syscalls(session, context):
    from inventory_reader import PreparedInventoryReader
    reader=getattr(session,'_inventory_reader',None)
    if type(reader) is not PreparedInventoryReader:
        raise DeadlineStop('DEADLINE_COLD_SYSCALL_BOUNDARY_REQUIRED')
    return reader.bind(context)


class CurrentContext:
    def __init__(self,work,requested):
        self.work,self.deadline=work,requested
        self.stage=work.pending
        self.state='CREATED';self.phase='BEGIN';self.operations=();self.resources=()
        self.backend=None;self.failure_type=None;self.failure_code=None

    def check(self):
        self.work.require_current_deadline(self.deadline)
        if self.work.pending is not self.stage or self.work._current_inflight is not self:
            raise DeadlineStop('INVENTORY_CURRENT_CALL_CONTEXT_LOST')
        self.deadline.check()

    def remaining(self):
        self.check()
        seconds=self.deadline._end-self.deadline.check()
        if seconds<=0:raise DeadlineStop('INVENTORY_CURRENT_EXPIRED')
        return seconds

    def invoke(self,name,*args,allow_block=False,**options):
        self.check()
        operation={'name':name,'args':args,'state':'UNKNOWN','backend':self.backend}
        self.operations=(*self.operations,operation)
        try:
            value=getattr(self.backend,name)(*args,timeout=self.remaining(),**options)
        except BlockingIOError as error:
            if (not allow_block or name!='read' or args[0]!=self.work.session.fd
                    or error.errno not in {errno.EAGAIN,errno.EWOULDBLOCK}):raise
            operation['state']='WOULD_BLOCK';self.check()
            return _WOULD_BLOCK
        if name=='open':
            # Keep even a late returned FD before the post-call deadline check.
            resource={'fd':value,'state':'OPEN','opening':operation}
            self.resources=(*self.resources,resource)
            if type(value) is not int or value<0 or value in {getattr(self.work.session,n,None) for n in ('fd','core_fd','old_core_fd','panel_fd')}:
                raise ValueError('COLD_CURRENT_FD_ALIAS')
        operation['state']='RETURNED'
        self.check()
        return value

    def close(self,fd):
        matches=[r for r in self.resources if r['fd']==fd and r['state']=='OPEN']
        if len(matches)!=1:raise ValueError('COLD_CURRENT_RESOURCE_IDENTITY')
        resource=matches[0]
        # A failed/late close is never repeated by its old integer FD.
        resource['state']='CLOSE_UNKNOWN'
        value=self.invoke('close',fd)
        if value is not None:raise ValueError('COLD_CURRENT_CLOSE_RESULT')
        resource['state']='CLOSED'

    def unknown(self,error):
        self.state='UNKNOWN';self.failure_type=type(error).__name__
        if isinstance(error,(ValueError,DeadlineStop)):
            value=str(error)
            if value.startswith(('COLD_','INVENTORY_','DEADLINE_')) and len(value)<=100:
                self.failure_code=value
        self.work.unknown()
        from inventory_reader import BoundInventorySyscalls
        if type(self.backend) is BoundInventorySyscalls:
            self.backend.reader.note_context_unknown(self)
        # Keep context, pending call, backend and all unresolved FD records.


class CurrentReader:
    """The original birth/process/path/file/drain/current checks, with explicit IO."""
    def __init__(self,session,context):self.s,self.c=session,context
    def need(self,condition,code):
        self.c.check()
        if not condition:raise ValueError(code)
    def fields(self,info):
        return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_size,info.st_mtime_ns,info.st_ctime_ns,info.st_nlink)
    def small(self,path,limit):
        fd=self.c.invoke('open',str(path),os.O_RDONLY|NONBLOCK|CLOEXEC)
        chunks=[];total=0
        while True:
            self.c.check()
            raw=self.c.invoke('read',fd,min(131072,limit+1-total))
            self.need(type(raw) is bytes,'COLD_PROC_BYTES')
            if not raw:break
            chunks.append(raw);total+=len(raw)
            self.need(total<=limit,'COLD_PROC_LIMIT')
        self.c.close(fd)
        return b''.join(chunks)
    def hash_fd(self,fd,max_size=128<<20):
        position=self.c.invoke('lseek',fd,0,os.SEEK_SET)
        self.need(type(position) is int and position==0,'COLD_BINARY_SEEK')
        total=0;result=hashlib.sha256()
        while True:
            self.c.check()
            raw=self.c.invoke('read',fd,131072)
            self.need(type(raw) is bytes,'COLD_BINARY_BYTES')
            if not raw:break
            total+=len(raw);self.need(total<=max_size,'COLD_FILE_LIMIT')
            result.update(raw);self.c.check()
        return result.hexdigest()
    def birth(self,pid):
        raw=self.small(f'/proc/{pid}/stat',8192).decode()
        fields=raw[raw.rfind(')')+2:].split()
        self.need(len(fields)>=20 and fields[0] not in {'Z','X'},'COLD_PROCESS_DEAD')
        boot=self.small('/proc/sys/kernel/random/boot_id',80).decode().strip()
        return {'boot_id':boot,'pid':pid,'start_ticks':fields[19]},int(fields[1])
    def process(self,pid,expected_birth,expected_sha,argv=None,parent=None):
        actual,ppid=self.birth(pid)
        self.need(actual==expected_birth and (parent is None or ppid==parent),'COLD_PROCESS_BIRTH')
        uid=next((line.split()[1:] for line in self.small(f'/proc/{pid}/status',65536).decode().splitlines() if line.startswith('Uid:')),[])
        self.need(uid==['0']*4,'COLD_PROCESS_OWNER')
        fd=self.c.invoke('open',f'/proc/{pid}/exe',os.O_RDONLY|CLOEXEC)
        info=self.c.invoke('fstat',fd)
        self.need(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022
            and self.hash_fd(fd)==expected_sha,'COLD_BINARY_PIN')
        self.c.close(fd)
        if argv is not None:
            raw=self.small(f'/proc/{pid}/cmdline',16384)
            self.need(raw.endswith(b'\0') and raw[:-1].split(b'\0')==[v.encode() for v in argv],'COLD_PROCESS_ARGV')
        self.need(self.birth(pid)[0]==actual,'COLD_PROCESS_CHANGED')
        return actual
    def time(self):
        from stock_cold_start import validate_window
        self.need(not getattr(self.s,'_retired_for_runtime',False),'COLD_CUSTODY_RETAINED')
        now=datetime.fromtimestamp(self.c.deadline._root._wall(),timezone.utc)
        validate_window(self.s.window,self.s.scope,now=now)
        self.c.check()
        self.need(self.birth(os.getpid())[0]==self.s.window['owner_birth'],'COLD_WINDOW_OWNER')
        now=datetime.fromtimestamp(self.c.deadline._root._wall(),timezone.utc)
        validate_window(self.s.window,self.s.scope,now=now);self.c.check()
    def path(self):
        path=PurePosixPath(str(self.s.config))
        self.need(path.is_absolute(),'COLD_STOCK_CONFIG_PATH')
        for item in (path,*path.parents):
            self.c.check();info=self.c.invoke('lstat',str(item))
            self.need(not stat.S_ISLNK(info.st_mode),'COLD_PATH_SYMLINK')
        directory=self.c.invoke('stat',str(self.s.directory))
        self.need(directory.st_uid==0 and not directory.st_mode&0o022 and stat.S_ISDIR(directory.st_mode),'COLD_DIRECTORY_OWNER')
        key=(directory.st_dev,directory.st_ino)
        self.need(self.s._directory_key is None or self.s._directory_key==key,'COLD_DIRECTORY_CHANGED')
        self.s._directory_key=key
    def file(self):
        self.path()
        fd=self.c.invoke('open',str(self.s.config),os.O_RDONLY|NOFOLLOW|NONBLOCK|CLOEXEC)
        first=self.c.invoke('fstat',fd)
        self.need(stat.S_ISREG(first.st_mode) and first.st_uid==0 and stat.S_IMODE(first.st_mode)==0o600
            and first.st_nlink==1 and first.st_size<=LIMIT,'COLD_CONFIG_CUSTODY')
        chunks=[];total=0
        while True:
            self.c.check()
            raw=self.c.invoke('read',fd,min(131072,LIMIT+1-total))
            self.need(type(raw) is bytes,'COLD_CONFIG_BYTES')
            if not raw:break
            chunks.append(raw);total+=len(raw);self.need(total<=LIMIT,'COLD_CONFIG_LIMIT')
        raw=b''.join(chunks)
        last=self.c.invoke('fstat',fd);path=self.c.invoke('stat',str(self.s.config))
        self.need(self.fields(first)==self.fields(last)==self.fields(path) and len(raw)==first.st_size,'COLD_CONFIG_CHANGED')
        self.c.close(fd)
        self.c.check()
        value=json.loads(raw,object_pairs_hook=unique_object,parse_constant=lambda _v:(_ for _ in ()).throw(ValueError('COLD_CONFIG_JSON')))
        self.need(isinstance(value,dict),'COLD_CONFIG_JSON')
        return value,hashlib.sha256(raw).hexdigest(),self.fields(first)
    def poll(self,fds):
        ready=self.c.invoke('poll',tuple(fds),wait=0)
        self.need(isinstance(ready,(tuple,list)) and len(ready)==len(set(ready)) and set(ready)<=set(fds),'COLD_POLL_RESULT')
        return ready
    def panel(self):
        row=self.s.window['panel_birth']
        self.process(row['pid'],row,self.s.window['panel_binary_sha256'])
        self.need(not self.poll((self.s.panel_fd,)),'COLD_PANEL_EXITED')
    def drain_raw(self):
        batches=0
        while True:
            self.c.check()
            raw=self.c.invoke('read',self.s.fd,65536,allow_block=True)
            if raw is _WOULD_BLOCK:return batches
            self.need(type(raw) is bytes,'COLD_WATCH_BYTES')
            self.need(bool(raw),'COLD_WATCH_CLOSED')
            batches+=1;offset=0
            while offset<len(raw):
                self.c.check();self.need(len(raw)-offset>=16,'COLD_WATCH_FRAME')
                wd,mask,cookie,length=struct.unpack_from('iIII',raw,offset);offset+=16
                self.need(wd==self.s.wd or mask&0x4000,'COLD_WATCH_DESCRIPTOR')
                self.need(length<=len(raw)-offset,'COLD_WATCH_FRAME')
                name=raw[offset:offset+length].rstrip(b'\0').decode();offset+=length
                self.s.ledger.accept(mask,cookie,name);self.c.check()
    def drain(self):
        self.time();self.path();self.panel();return self.drain_raw()
    def children(self):
        panel=self.s.window['panel_birth']['pid'];task=f'/proc/{panel}/task'
        def tids():
            names=self.c.invoke('listdir',task)
            self.need(type(names) is list and all(type(n) is str for n in names) and len(names)<=8192,'COLD_TASK_LIMIT')
            result=sorted(int(n) for n in names if n.isdigit())
            self.need(bool(result) and len(result)<=4096,'COLD_TASK_LIMIT');return result
        def children():
            before=tids();result=set()
            for tid in before:
                self.c.check()
                raw=self.small(f'/proc/{panel}/task/{tid}/children',65536).decode()
                for value in raw.split():self.c.check();result.add(int(value))
            self.need(before==tids(),'COLD_TASK_RACE');return result
        before=children();found=[]
        for pid in sorted(before):
            self.c.check();argv=self.small(f'/proc/{pid}/cmdline',16384)
            expected=[self.s.window['core_path'].encode(),b'-c',str(self.s.config).encode()]
            if argv.rstrip(b'\0').split(b'\0')==expected:
                self.need(self.birth(pid)[1]==panel,'COLD_CHILD_PARENT');found.append(pid)
        self.need(before==children(),'COLD_CHILD_RACE');return found
    def read(self):
        s=self.s;c=self.c
        self.need(not s.closed and s.phase in {'LOADED_OBSERVED','NATIVE_VERIFIED','HELD_VERIFIED'} and s.expected is not None,'COLD_NOT_VERIFIED')
        c.phase='INITIAL_DRAIN';self.drain()
        c.phase='CORE';self.need(not self.poll((s.core_fd,)),'COLD_CORE_EXITED')
        self.process(s.core_birth['pid'],s.core_birth,s.window['core_binary_sha256'],
            [s.window['core_path'],'-c',str(s.config)],s.window['panel_birth']['pid'])
        c.phase='CHILDREN';self.need(self.children()==[s.core_birth['pid']],'COLD_CURRENT_DRIFT')
        c.phase='FILE';self.need(self.file()==s.expected,'COLD_CURRENT_DRIFT')
        c.phase='FINAL_VERIFY';self.time();self.path();self.panel()
        self.process(s.core_birth['pid'],s.core_birth,s.window['core_binary_sha256'],
            [s.window['core_path'],'-c',str(s.config)],s.window['panel_birth']['pid'])
        self.need(self.children()==[s.core_birth['pid']] and self.file()==s.expected,'COLD_CURRENT_DRIFT')
        # One combined final readiness observation covers watch AND both pidfds.
        # It catches events arriving after the initial drain, including overflow.
        c.phase='FINAL_DRAIN';self.drain_raw()
        while True:
            c.check();ready=self.poll((s.fd,s.core_fd,s.panel_fd))
            self.need(s.core_fd not in ready and s.panel_fd not in ready,'COLD_PROCESS_EXITED_LATE')
            if s.fd not in ready:break
            self.need(self.drain_raw()>0,'COLD_WATCH_READY_EMPTY')
        self.need(all(r['state']=='CLOSED' for r in c.resources),'COLD_CURRENT_RESOURCES_PENDING')
        c.check();return s.expected[0]


def scoped_current(session, requested):
    from inventory_probe_owner import InventoryProbeWork
    work=getattr(session,'_inventory_active_probe',None)
    context=None
    try:
        if not isinstance(requested,ScopedDeadline) or type(work) is not InventoryProbeWork or work.session is not session:
            raise DeadlineStop('INVENTORY_CURRENT_OWNER_REQUIRED')
        work.require_current_deadline(requested)
        if work._current_inflight is not None:raise DeadlineStop('INVENTORY_CURRENT_ALREADY_INFLIGHT')
        context=CurrentContext(work,requested)
        work._current_reads=(*work._current_reads,context);work._current_inflight=context
        context.check();context.backend=_inventory_syscalls(session,context)
        context.check();context.state='RUNNING'
        value=CurrentReader(session,context).read()
        context.check();context.state='COMPLETED';work._current_inflight=None
        return value
    except BaseException as error:
        if context is not None:context.unknown(error)
        else:
            if type(work) is InventoryProbeWork:work.unknown()
            if isinstance(requested,ScopedDeadline):requested.mark_unknown()
        raise DeadlineStop('DEADLINE_COLD_CURRENT_UNKNOWN_NO_REPLAY') from None
