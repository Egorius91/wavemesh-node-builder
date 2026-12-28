"""Prepared one-owner syscall executor. Timeout is quarantine, never cancellation.

A single non-daemon thread is prepared before a command. It owns every dispatched
request through terminal publication, and never starts another request while an
unknown one exists. Late bytes/FDs stay in that exact request. No wire or restart.
"""
import errno,math,os,re,select,sys,threading,time
from datetime import datetime,timezone
from inventory_probe_owner import source_snapshot,timing_pin
from scoped_deadline import ScopedDeadline,DeadlineStop

_RETAINED_READERS=[]


class ReaderUnknown(DeadlineStop):
    def __init__(self,code,request):
        super().__init__(code);self.request=request


class LinuxInventoryKernel:
    """Only raw syscalls. The worker supplies the last pre-dispatch guard."""
    def call(self,operation,args,options,*,guard):
        operations={'open':os.open,'read':os.read,'lseek':os.lseek,'fstat':os.fstat,
            'stat':os.stat,'lstat':os.lstat,'listdir':os.listdir,'dup':os.dup,'close':os.close,
            'write':os.write,'fsync':os.fsync,'replace':os.replace}
        if operation=='poll':
            fds=list(args[0]);wait=options['wait']
            guard();return tuple(select.select(fds,[],[],wait)[0])
        function=operations.get(operation)
        if function is None:raise ValueError('INVENTORY_READER_OPERATION')
        guard();return function(*args)


def _linux_inventory_kernel():
    if not sys.platform.startswith('linux'):
        raise DeadlineStop('INVENTORY_READER_LINUX_KERNEL_REQUIRED')
    return LinuxInventoryKernel()


class Request:
    def __init__(self,reader,number,operation,args,options,context,wait_end,real_wait_end,kind):
        self.reader=reader;self.number=number;self.operation=operation
        self.logical_args=args;self.args=args;self.options=dict(options)
        self.context=context;self.kind=kind
        self.deadline=context.deadline if context is not None else reader.parent if kind=='PREPARE' else None
        self.deadline_pin=timing_pin(self.deadline) if self.deadline is not None else None
        self.wait_end=wait_end;self.real_wait_end=real_wait_end
        self.wait_pin=(wait_end,real_wait_end);self.state='CREATED';self.dispatched=False
        self.terminal=False;self.terminal_generation=None;self.abandoned=False;self.consumed=False
        self.result=None;self.error=None;self.resource=None
        self.error_type=None;self.error_errno=None;self.payload_released=False

    def time_check(self):
        clock=self.deadline._root._mono if self.deadline is not None else time.monotonic
        if ((self.wait_end,self.real_wait_end)!=self.wait_pin
                or time.monotonic()>=self.real_wait_end or clock()>=self.wait_end):
            raise DeadlineStop('INVENTORY_READER_DISPATCH_EXPIRED')

    def guard(self):
        r=self.reader
        if self.abandoned or r.state=='QUARANTINED':
            raise DeadlineStop('INVENTORY_READER_DISPATCH_EXPIRED')
        self.time_check()
        if self.deadline is not None:
            d=self.deadline;root=d._root
            if timing_pin(d)!=self.deadline_pin or timing_pin(r.parent)!=r.parent_pin:
                raise DeadlineStop('INVENTORY_READER_ORIGINAL_TIME_LOST')
            if root.unknown:raise DeadlineStop('INVENTORY_READER_OWNER_UNKNOWN')
            now,wall=root._mono(),root._wall()
            if (not math.isfinite(now) or not math.isfinite(wall) or now>=d._end
                    or abs((wall-root._origin_wall)-(now-root._origin_mono))>root.authority.drift_limit_seconds):
                raise DeadlineStop('INVENTORY_READER_DEADLINE')
            if source_snapshot(r.session)!=r.source:
                raise DeadlineStop('INVENTORY_READER_SOURCE_LOST')
        if self.kind=='OWNER':
            self.context.guard()
        elif self.context is not None:
            c=self.context;work=c.work
            work.check_claim_values()  # pure pins; never run caller/root clock updates on the worker
            if (work.session is not r.session or work.parent is not r.parent or work.state!='RUNNING'
                    or work.pending is not c.stage or work._current_inflight is not c
                    or c.state!='RUNNING' or c.deadline is not self.deadline):
                raise DeadlineStop('INVENTORY_READER_CONTEXT_LOST')
            if self.deadline is work.deadline:
                if work.pending[0]=='OBSERVATION':raise DeadlineStop('INVENTORY_READER_FRESH_REQUIRED')
            elif (self.deadline is not work._fresh_deadline or work.pending[0]!='OBSERVATION'
                    or work._fresh_retired or timing_pin(self.deadline)!=work._fresh_pin):
                raise DeadlineStop('INVENTORY_READER_FRESH_LOST')
        # All potentially costly pin/digest checks precede this last clock test.
        # LinuxInventoryKernel calls guard adjacent to the selected raw syscall.
        self.time_check()


class PreparedInventoryReader:
    def __init__(self,session,parent,kernel):
        self.session,self.parent,self.kernel=session,parent,kernel
        self.source=source_snapshot(session);self.parent_pin=timing_pin(parent)
        self.owner_pid=os.getpid();self.owner_thread=threading.get_ident()
        self.state='PREPARING';self.requests=[];self.resources=[];self.suspended_request=None
        self._cv=threading.Condition();self._ready=threading.Event();self._stopped=threading.Event()
        self._active=None;self._pending=None;self._stop_requested=False;self._generation=0
        self._borrowed={};self._open={};self._next=0
        self.thread=threading.Thread(target=self._worker,name='wm-inventory-reader',daemon=False)

    def owner(self):
        if os.getpid()!=self.owner_pid or threading.get_ident()!=self.owner_thread:
            raise DeadlineStop('INVENTORY_READER_FOREIGN_OWNER')

    def quarantine(self,request):
        self.state='QUARANTINED'
        if self.suspended_request is None:self.suspended_request=request
        if request is not None:request.abandoned=True

    def _expected_empty(self,request):
        return (request.kind=='OWNER' and request.operation in {'open','lstat'}
                and isinstance(request.error,FileNotFoundError) and request.error.errno==errno.ENOENT
                or request.operation=='read' and request.logical_args[0]==self.session.fd
            and isinstance(request.error,BlockingIOError)
            and request.error.errno in {errno.EAGAIN,errno.EWOULDBLOCK})

    def _register_result(self,request):
        op,value=request.operation,request.result
        if op in {'open','dup'}:
            record={'fd':value,'kind':'observer-dup' if op=='dup' else 'temporary','state':'OPEN',
                'opening':request,'closing':None}
            self.resources.append(record);request.resource=record
            original_number=value in {getattr(self.session,n,None) for n in ('fd','core_fd','old_core_fd','panel_fd')}
            old_original=[r for r in self.resources[:-1] if r['fd']==value and r['kind']=='observer-original']
            released_original=bool(old_original) and all(r['state']=='CLOSED' for r in old_original)
            if (type(value) is not int or value<0 or value in self._open
                    or original_number and not released_original):
                record['state']='ALIAS_UNKNOWN';raise ValueError('INVENTORY_READER_FD_ALIAS')
            self._open[value]=record
            if op=='dup':self._borrowed[request.logical_args[0]]=value
        elif op=='close':
            if value is not None:raise ValueError('INVENTORY_READER_CLOSE_RESULT')
            request.resource['state']='CLOSED';self._open.pop(request.args[0])
        elif op=='read':
            if type(value) is not bytes or len(value)>request.args[1]:raise ValueError('INVENTORY_READER_READ_RESULT')
        elif op=='lseek':
            if type(value) is not int or value!=request.args[1]:raise ValueError('INVENTORY_READER_SEEK_RESULT')
        elif op=='poll':
            if not isinstance(value,(tuple,list)) or len(value)!=len(set(value)) or not set(value)<=set(request.args[0]):
                raise ValueError('INVENTORY_READER_POLL_RESULT')
        elif op=='listdir':
            if type(value) is not list or len(value)>8192 or any(type(v) is not str for v in value):
                raise ValueError('INVENTORY_READER_DIRECTORY_RESULT')
        elif op=='write':
            if type(value) is not int or not 0<value<=len(request.args[1]):
                raise ValueError('INVENTORY_READER_WRITE_RESULT')
        elif op in {'fsync','replace'} and value is not None:
            raise ValueError('INVENTORY_READER_FILE_RESULT')

    def _worker(self):
        self._ready.set()
        while True:
            with self._cv:
                while self._pending is None and not self._stop_requested:self._cv.wait()
                if self._stop_requested:
                    self._stopped.set();self._cv.notify_all();return
                request=self._pending;self._pending=None;self._active=request;request.state='RUNNING'
            try:
                request.guard();request.dispatched=True
                request.result=self.kernel.call(request.operation,request.args,request.options,guard=request.guard)
                # Registration precedes all late-result checks. A late returned
                # FD or consumed queue bytes cannot disappear with a wait timeout.
                with self._cv:self._register_result(request)
            except BaseException as error:
                request.error=error
            try:request.guard()
            except BaseException as error:
                if request.error is None:request.error=error
            with self._cv:
                if request.error is not None and not self._expected_empty(request) or request.abandoned:
                    self.quarantine(request)
                self._active=None;self._generation+=1
                request.terminal=True;request.terminal_generation=self._generation;request.state='TERMINAL'
                # No syscall or resource cleanup for this request can occur
                # after publication. The worker only waits for another request.
                self._cv.notify_all()

    def _map_request(self,request):
        op,args=request.operation,request.logical_args
        if request.kind=='OWNER':
            request.context.map_request(request)
            return
        if request.kind=='PREPARE' and op=='fstat' and args[0] in {
                self.session.fd,self.session.core_fd,self.session.old_core_fd,self.session.panel_fd,*self._borrowed.values()}:
            return
        if op in {'read','fstat','lseek','close'}:
            fd=args[0]
            if op=='read' and fd==self.session.fd and request.kind=='CURRENT':
                physical=self._borrowed[fd]
            else:
                record=self._open.get(fd)
                if record is None or record['state']!='OPEN' or record['kind']=='observer-dup' and request.kind!='LIFECYCLE':
                    raise ValueError('INVENTORY_READER_FOREIGN_FD')
                physical=fd;request.resource=record
            request.args=(physical,*args[1:])
            if op=='close':request.resource['state']='CLOSE_UNKNOWN';request.resource['closing']=request
        elif op=='poll':
            fds=args[0]
            if not isinstance(fds,tuple) or any(fd not in self._borrowed for fd in fds) or request.options!={'wait':0}:
                raise ValueError('INVENTORY_READER_POLL_SCOPE')
            request.args=(tuple(self._borrowed[fd] for fd in fds),)
        elif op=='dup':
            if request.kind!='PREPARE' or args[0] not in {self.session.fd,self.session.core_fd,self.session.panel_fd}:
                raise ValueError('INVENTORY_READER_DUP_SCOPE')
        elif op=='open':
            path,flags=args
            if (type(path) is not str or '\0' in path or type(flags) is not int
                    or flags&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND)
                    or not (path==str(self.session.config) or path=='/proc/sys/kernel/random/boot_id'
                        or re.fullmatch(r'/proc/[1-9][0-9]*/(?:stat|status|cmdline|exe)',path)
                        or re.fullmatch(r'/proc/'+str(self.session.window['panel_birth']['pid'])+r'/task/[1-9][0-9]*/children',path))):
                raise ValueError('INVENTORY_READER_OPEN_SCOPE')
        elif op in {'stat','lstat'}:
            if args[0] not in {str(self.session.config),*(str(p) for p in self.session.config.parents)}:
                raise ValueError('INVENTORY_READER_STAT_SCOPE')
        elif op=='listdir':
            if args!=(f"/proc/{self.session.window['panel_birth']['pid']}/task",):
                raise ValueError('INVENTORY_READER_TASK_SCOPE')
        else:raise ValueError('INVENTORY_READER_OPERATION')

    def _submit(self,operation,args,options,*,context,timeout,kind,absolute_end=None):
        self.owner()
        real_start=time.monotonic()
        deadline=context.deadline if context is not None else self.parent if kind=='PREPARE' else None
        source_start=deadline._root._mono() if deadline is not None else real_start
        if type(timeout) not in (int,float) or not math.isfinite(timeout) or timeout<=0:
            raise DeadlineStop('INVENTORY_READER_TIMEOUT')
        if context is not None:context.check()
        elif kind=='PREPARE':self.parent.check()
        wait_end=min(source_start+timeout,deadline._end) if deadline is not None else source_start+timeout
        real_wait_end=real_start+max(0,wait_end-source_start)
        if absolute_end is not None:
            real_wait_end=min(real_wait_end,absolute_end)
            wait_end=min(wait_end,source_start+max(0,absolute_end-real_start))
        with self._cv:
            if self.state=='QUARANTINED':raise ReaderUnknown('INVENTORY_READER_QUARANTINED',self.suspended_request)
            if self._active is not None or self._pending is not None or self._stop_requested or self._stopped.is_set():
                raise ReaderUnknown('INVENTORY_READER_NOT_IDLE',self._active or self._pending)
            self._next+=1
            request=Request(self,self._next,operation,args,options,context,wait_end,real_wait_end,kind)
            self.requests.append(request)
            try:
                if (kind=='CURRENT' and self.state!='READY' or kind=='PREPARE' and self.state!='PREPARING'
                        or kind=='LIFECYCLE' and self.state!='STOPPING'
                        or kind=='OWNER' and self.state not in {'READY','OWNER_CLOSING'}):
                    raise DeadlineStop('INVENTORY_READER_PHASE')
                self._map_request(request);request.guard()
            except BaseException as error:
                request.error=error;request.terminal=True;request.state='REFUSED';self.quarantine(request)
                raise ReaderUnknown('INVENTORY_READER_PRE_ACTION_REFUSAL',request) from None
            request.state='QUEUED';self._pending=request;self._cv.notify_all()
            try:
                while not request.terminal:
                    if context is not None:context.check()
                    elif kind=='PREPARE':self.parent.check()
                    clock=deadline._root._mono if deadline is not None else time.monotonic
                    remaining=min(real_wait_end-time.monotonic(),wait_end-clock())
                    if remaining<=0:raise DeadlineStop('INVENTORY_READER_WAIT_EXPIRED')
                    self._cv.wait(remaining)
                if (self._active is not None or self._pending is not None
                        or request.terminal_generation!=self._generation or request.consumed):
                    raise DeadlineStop('INVENTORY_READER_TERMINAL_NOT_IDLE')
                if self.state=='QUARANTINED':raise ReaderUnknown('INVENTORY_READER_QUARANTINED',request)
                request.guard()
                if context is not None:context.check()
                elif kind=='PREPARE':self.parent.check()
                request.consumed=True
            except BaseException as error:
                self.quarantine(request)
                raise ReaderUnknown('INVENTORY_READER_UNKNOWN_NO_REPLAY',request) from None
            if request.error is not None:
                # Only a confirmed watch EAGAIN reaches delivery. Drop its
                # worker traceback/cycles; construct the small public exception.
                code=request.error.errno
                request.error_type=type(request.error).__name__;request.error_errno=code
                missing=isinstance(request.error,FileNotFoundError)
                request.error=None;request.payload_released=True
                if missing:raise FileNotFoundError(code,'inventory state absent') from None
                raise BlockingIOError(code,'inventory watch would block') from None
            if operation=='poll':
                inverse={physical:logical for logical,physical in self._borrowed.items()}
                value=tuple(inverse[fd] for fd in request.result)
            else:value=request.result
            # Successful handoff transfers the value to CurrentContext; the
            # reader must not retain 128 MiB of binary/config bytes per call.
            request.result=None;request.error=None;request.payload_released=True
            if operation=='write':request.args=(request.args[0],b'');request.logical_args=request.args
            return value

    def start(self,startup_timeout):
        self.owner()
        end=time.monotonic()+startup_timeout
        self.startup_end=end
        try:
            self.thread.start()  # prepared outside a command; never done by bind/current
            if not self._ready.wait(max(0,end-time.monotonic())):raise DeadlineStop('INVENTORY_READER_START_UNKNOWN')
            self.parent.check()
            for fd in (self.session.fd,self.session.core_fd,self.session.panel_fd):
                self._submit('dup',(fd,),{},context=None,timeout=end-time.monotonic(),kind='PREPARE',absolute_end=end)
            self.observer_identities={}
            for fd in (self.session.fd,self.session.core_fd,self.session.old_core_fd,self.session.panel_fd,*self._borrowed.values()):
                if fd is None:raise DeadlineStop('INVENTORY_READER_ORIGINAL_FD_REQUIRED')
                info=self._submit('fstat',(fd,),{},context=None,timeout=end-time.monotonic(),kind='PREPARE',absolute_end=end)
                self.observer_identities[fd]=(info.st_dev,info.st_ino,info.st_mode,info.st_uid)
            if any(self.observer_identities[fd]!=self.observer_identities[dup] for fd,dup in self._borrowed.items()):
                raise DeadlineStop('INVENTORY_READER_DUP_IDENTITY')
            self.parent.check()
            if source_snapshot(self.session)!=self.source or timing_pin(self.parent)!=self.parent_pin:
                raise DeadlineStop('INVENTORY_READER_PREPARATION_DRIFT')
            self.state='READY'
        except BaseException:
            with self._cv:self.quarantine(self._active or self._pending)
            raise

    def bind(self,context):
        self.owner();context.check()
        if (context.work.session is not self.session or context.work.parent is not self.parent
                or source_snapshot(self.session)!=self.source or timing_pin(self.parent)!=self.parent_pin):
            raise DeadlineStop('INVENTORY_READER_BINDING')
        with self._cv:
            if self.state!='READY' or self._active is not None or self._pending is not None or not self.thread.is_alive():
                raise ReaderUnknown('INVENTORY_READER_NOT_AVAILABLE',self.suspended_request)
        return BoundInventorySyscalls(self,context)

    def snapshot(self):
        """Private exact object references, not a JSON/logging payload."""
        self.owner()
        with self._cv:
            return dict(state=self.state,active_request=self._active,pending_request=self._pending,
                suspended_request=self.suspended_request,requests=tuple(self.requests),resources=tuple(self.resources),
                worker_alive=self.thread.is_alive(),worker_stopped=self._stopped.is_set(),idle_generation=self._generation)

    def note_context_unknown(self,context):
        self.owner()
        with self._cv:
            matched=[r for r in self.requests if r.context is context]
            self.quarantine(matched[-1] if matched else None)

    def native_access(self):
        self.owner()
        with self._cv:
            if (self.state!='STOPPED' or self.thread.is_alive() or not self._stopped.is_set()
                    or self._active is not None or self._pending is not None
                    or any(r['state']!='CLOSED' for r in self.resources)):
                raise DeadlineStop('INVENTORY_NATIVE_OBSERVER_READER_OWNS')

    def stop(self,timeout=5):
        """Separate worker lifecycle. Quarantine never frees unknown resources."""
        self.owner()
        if type(timeout) not in (int,float) or not math.isfinite(timeout) or timeout<=0:raise ValueError('INVENTORY_READER_TIMEOUT')
        end=time.monotonic()+timeout
        self.stop_end=end
        with self._cv:
            if self._active is not None or self._pending is not None:
                raise ReaderUnknown('INVENTORY_READER_STOP_RESOURCES_PENDING',self.suspended_request or self._active or self._pending)
            quarantined=self.state=='QUARANTINED'
            if not quarantined:
                if any(r['state']!='CLOSED' and r['kind']!='observer-dup' for r in self.resources):
                    raise DeadlineStop('INVENTORY_READER_TEMP_RESOURCES_PENDING')
                self.state='STOPPING'
        if not quarantined:
            for fd,resource in tuple(self._open.items()):
                if resource['kind']=='observer-dup':
                    self._submit('close',(fd,),{},context=None,timeout=end-time.monotonic(),kind='LIFECYCLE',absolute_end=end)
        with self._cv:
            if self._active is not None or self._pending is not None:raise DeadlineStop('INVENTORY_READER_STOP_NOT_IDLE')
            self._stop_requested=True;self._cv.notify_all()
        self.thread.join(max(0,end-time.monotonic()))
        if self.thread.is_alive() or not self._stopped.is_set():raise DeadlineStop('INVENTORY_READER_STOP_UNKNOWN')
        if not quarantined:
            self.state='STOPPED'
            _RETAINED_READERS[:]=[reader for reader in _RETAINED_READERS if reader is not self]
        return dict(worker_stopped=True,quarantined=quarantined,
            retained_resources=sum(r['state']!='CLOSED' for r in self.resources))

    def _join_owner(self,context):
        # All observer originals/duplicates and journal FDs have already reached
        # confirmed terminal close. No new operation may be submitted afterwards.
        self.owner();context.check()
        with self._cv:
            if (self.state!='OWNER_CLOSING' or self._active is not None or self._pending is not None
                    or any(r['state']!='CLOSED' for r in self.resources)
                    or any(not q.terminal or not q.consumed or q.error is not None for q in self.requests)):
                raise DeadlineStop('INVENTORY_OWNER_RESOURCES_PENDING')
            self._stop_requested=True;self._cv.notify_all()
        remaining=context.remaining()
        self.thread.join(remaining)
        context.check()
        if self.thread.is_alive() or not self._stopped.is_set():
            self.quarantine(None);raise DeadlineStop('INVENTORY_OWNER_JOIN_UNKNOWN')
        self.state='OWNER_STOPPED'
        # Retention is removed only after the caller validates the terminal token.


class BoundInventorySyscalls:
    def __init__(self,reader,context):self.reader,self.context=reader,context
    def _call(self,name,args,timeout,options=None):
        return self.reader._submit(name,args,options or {},context=self.context,timeout=timeout,kind='CURRENT')
    def open(self,path,flags,*,timeout):return self._call('open',(path,flags),timeout)
    def read(self,fd,size,*,timeout):return self._call('read',(fd,size),timeout)
    def lseek(self,fd,offset,whence,*,timeout):return self._call('lseek',(fd,offset,whence),timeout)
    def fstat(self,fd,*,timeout):return self._call('fstat',(fd,),timeout)
    def stat(self,path,*,timeout):return self._call('stat',(path,),timeout)
    def lstat(self,path,*,timeout):return self._call('lstat',(path,),timeout)
    def listdir(self,path,*,timeout):return self._call('listdir',(path,),timeout)
    def poll(self,fds,*,wait,timeout):return self._call('poll',(fds,),timeout,{'wait':wait})
    def close(self,fd,*,timeout):return self._call('close',(fd,),timeout)


def prepare_inventory_reader(session,parent_budget,*,startup_timeout=5):
    from stock_cold_start import StockColdSession,validate_window
    if (type(session) is not StockColdSession or not isinstance(parent_budget,ScopedDeadline)
            or parent_budget.command_id is not None or parent_budget._root is not parent_budget
            or getattr(session,'_inventory_reader',None) is not None
            or getattr(session,'_inventory_active_probe',None) is not None):
        raise DeadlineStop('INVENTORY_READER_PREPARATION_OWNER_REQUIRED')
    parent_budget.assert_scope(session.scope);parent_budget.check();source_snapshot(session)
    validate_window(session.window,session.scope,now=datetime.fromtimestamp(parent_budget._wall(),timezone.utc))
    if type(startup_timeout) not in (int,float) or not math.isfinite(startup_timeout) or startup_timeout<=0:
        raise ValueError('INVENTORY_READER_START_TIMEOUT')
    reader=PreparedInventoryReader(session,parent_budget,_linux_inventory_kernel())
    session._inventory_reader=reader;_RETAINED_READERS.append(reader)
    reader.start(startup_timeout)
    return reader
