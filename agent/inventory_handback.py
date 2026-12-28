"""Private live owner completion. Files never grant external writer authority.

Every file/descriptor syscall uses the already prepared reader. A caller timeout
retains that exact request. Durable LOCAL_CLOSED_EXTERNAL_PENDING is deliberately
non-admitting: only the original live owner can consume the post-join token.
"""
from copy import deepcopy
from datetime import datetime,timezone
import hashlib,json,math,os,secrets,stat,time
from pathlib import Path
from inventory_probe_owner import source_snapshot,timing_pin
from scoped_deadline import DeadlineStop,digest
from runtime_findings import encoded,unique_object

LIMIT=2<<20


class OwnerIO:
    def __init__(self,executor,session,*,preparing=False,deadline=None):
        from inventory_reader import PreparedInventoryReader
        self.executor,self.session=executor,session
        self.reader=getattr(session,'_inventory_reader',None)
        self.parent=executor.scoped_deadline;self.parent_pin=timing_pin(self.parent)
        self.deadline=self.parent if deadline is None else deadline;self.pin=timing_pin(self.deadline)
        self.command_claim=getattr(executor,'_command_lease',None) if self.deadline is not self.parent else None
        if (type(self.reader) is not PreparedInventoryReader or self.reader.parent is not self.parent
                or source_snapshot(session)!=self.reader.source):
            raise DeadlineStop('INVENTORY_OWNER_READER_REQUIRED')
        self.source=self.reader.source;self.preparing=preparing
        self.locations=(executor.root,session.root,session.journal)
        self.prepared=getattr(executor,'_inventory_prepared_owner',None)
        if session.journal!=session.root/'cold-start.json' or executor.root==session.root:
            raise DeadlineStop('INVENTORY_OWNER_JOURNAL_LOCATIONS')
        self.paths={str(executor.root/name) for name in ('execution.json','readiness.json','inventory-handback.json')}
        self.paths.update(str(session.root/name) for name in ('cold-start.json','held-journal.json','held-receipt.json','receipt.json'))
        self.roots={str(executor.root),str(session.root)}
        self.temporaries=set();self.fds=set();self.observers=set()
        self.claim=None;self.phase='PREPARING' if preparing else 'FINALIZING'
        self.pre_join_pair=None;self.receipt=None;self.terminal=None
        self.real_end=time.monotonic()+max(0,self.deadline._end-self.deadline._root._mono())
        self.check()

    def guard(self):
        if (timing_pin(self.deadline)!=self.pin or self.parent is not self.executor.scoped_deadline
                or timing_pin(self.parent)!=self.parent_pin or self.deadline._root is not self.parent
                or self.reader.parent is not self.parent or self.reader.session is not self.session
                or source_snapshot(self.session)!=self.source or self.deadline._root.unknown
                or (self.executor.root,self.session.root,self.session.journal)!=self.locations
                or self.phase not in {'PREPARING','FINALIZING'}):
            raise DeadlineStop('INVENTORY_OWNER_BINDING_LOST')
        if not self.preparing and (self.executor._inventory_prepared_owner is not self.prepared
                or type(self.prepared) is not OwnerIO or self.prepared.session is not self.session
                or self.session._inventory_initial_claim is not self.prepared):
            raise DeadlineStop('INVENTORY_OWNER_PREPARATION_LOST')
        if self.deadline is not self.parent and (self.command_claim is None
                or self.executor._command_lease is not self.command_claim or not self.executor._command_active
                or self.command_claim[0] is not self.deadline):
            raise DeadlineStop('INVENTORY_OWNER_COMMAND_LOST')
        if self.claim is not None:
            completion,post=self.claim
            old=completion.work
            old.check_claim_values();post.check_claim_values()
            if (completion is not self.executor._inventory_result_completion or completion.post_work is not post
                    or post.predecessor is not completion or post.executor is not self.executor
                    or post.session is not self.session or post.state!='POST_RESULT_COMPLETED'
                    or old.state!='RESULT_ACCEPTED' or not completion.consumed
                    or self.session._inventory_active_probe is not None
                    or self.session._inventory_probe_history!=(*self.prepared.prelease_works,old,post)
                    or any(w.pending is not None or w.steps!=w.STAGES for w in (old,post))
                    or any(not w._current_reads or any(c.state!='COMPLETED' for c in w._current_reads) for w in (old,post))):
                raise DeadlineStop('INVENTORY_OWNER_TWO_PROBES_REQUIRED')
            _preready_history_values(self.prepared,self.executor,prefix_only=True)
        now=self.deadline._root._mono();wall=self.deadline._root._wall()
        if (not math.isfinite(now) or not math.isfinite(wall) or now>=self.deadline._end
                or time.monotonic()>=self.real_end
                or abs((wall-self.deadline._origin_wall)-(now-self.deadline._origin_mono))>self.deadline.authority.drift_limit_seconds):
            raise DeadlineStop('INVENTORY_OWNER_DEADLINE')

    def check(self):
        self.reader.owner();self.deadline.assert_scope(self.session.scope);self.deadline.check();self.guard()

    def remaining(self):
        self.check()
        remaining=min(self.real_end-time.monotonic(),self.deadline._end-self.deadline._root._mono())
        if remaining<=0:raise DeadlineStop('INVENTORY_OWNER_DEADLINE')
        return remaining

    def map_request(self,q):
        self.guard();op,args=q.operation,q.args
        if op=='open':
            path,flags,*mode=args
            if path in self.temporaries:
                if flags!=(os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC) or mode!=[0o600]:
                    raise DeadlineStop('INVENTORY_OWNER_TEMP_FLAGS')
            elif path in self.roots:
                if flags!=(os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC) or mode:
                    raise DeadlineStop('INVENTORY_OWNER_DIRECTORY_FLAGS')
            elif path in self.paths:
                if flags!=(os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC) or mode:
                    raise DeadlineStop('INVENTORY_OWNER_READ_FLAGS')
            else:raise DeadlineStop('INVENTORY_OWNER_PATH')
        elif op=='lstat':
            if args[0] not in self.paths|self.roots|{str(p) for root in self.roots for p in Path(root).parents}:
                raise DeadlineStop('INVENTORY_OWNER_PATH')
        elif op in {'fstat','read','write','fsync','close'}:
            fd=args[0]
            if fd in self.fds:
                pass  # A confirmed close permits a NEW journal FD generation.
            elif fd in self.observers:
                if op not in {'fstat','close'}:raise DeadlineStop('INVENTORY_OWNER_OBSERVER_OPERATION')
            else:raise DeadlineStop('INVENTORY_OWNER_FOREIGN_FD')
            record=self.reader._open.get(fd)
            if op!='fstat' or fd in self.fds:
                if record is None or record['state']!='OPEN':raise DeadlineStop('INVENTORY_OWNER_FD_STATE')
                q.resource=record
            if op=='close':
                q.resource['state']='CLOSE_UNKNOWN';q.resource['closing']=q
        elif op=='replace':
            if args[0] not in self.temporaries or args[1] not in self.paths:
                raise DeadlineStop('INVENTORY_OWNER_REPLACE_SCOPE')
        else:raise DeadlineStop('INVENTORY_OWNER_OPERATION')

    def call(self,op,*args):
        self.check()
        value=self.reader._submit(op,args,{},context=self,timeout=self.remaining(),kind='OWNER',absolute_end=self.real_end)
        if op=='open':self.fds.add(value)
        if op=='close':self.fds.discard(args[0])
        self.check();return value

    @staticmethod
    def identity(info):
        return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns)

    def safe_parents(self,path):
        for parent in Path(path).parents:
            info=self.call('lstat',str(parent))
            if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o022:
                raise DeadlineStop('INVENTORY_OWNER_DIRECTORY_UNSAFE')

    def read(self,path,*,missing=False):
        path=str(path);self.safe_parents(path)
        try:before=self.call('lstat',path)
        except FileNotFoundError:
            if missing:return None
            raise
        if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.geteuid() or before.st_mode&0o077
                or before.st_nlink!=1 or before.st_size>LIMIT):raise DeadlineStop('INVENTORY_OWNER_FILE_UNSAFE')
        fd=self.call('open',path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        initial=self.call('fstat',fd);parts=[];total=0
        while True:
            raw=self.call('read',fd,min(65536,LIMIT+1-total))
            if not raw:break
            parts.append(raw);total+=len(raw)
            if total>LIMIT:raise DeadlineStop('INVENTORY_OWNER_FILE_LIMIT')
        final=self.call('fstat',fd);after=self.call('lstat',path)
        self.call('close',fd)
        if not self.identity(before)==self.identity(initial)==self.identity(final)==self.identity(after) or total!=initial.st_size:
            raise DeadlineStop('INVENTORY_OWNER_FILE_DRIFT')
        value=json.loads(b''.join(parts),object_pairs_hook=unique_object,parse_constant=lambda _v:(_ for _ in ()).throw(ValueError()))
        if type(value) is not dict:raise DeadlineStop('INVENTORY_OWNER_FILE_SHAPE')
        self.check();return value,self.identity(after)

    def write(self,path,value,expected):
        path=str(path);self.check()
        if self.read(path,missing=True)!=expected:raise DeadlineStop('INVENTORY_OWNER_WRITE_DRIFT')
        raw=encoded(value)
        if len(raw)>LIMIT:raise DeadlineStop('INVENTORY_OWNER_FILE_LIMIT')
        temporary=str(Path(path).parent/('.pending-'+secrets.token_hex(16)))
        self.temporaries.add(temporary)
        fd=self.call('open',temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        offset=0
        while offset<len(raw):offset+=self.call('write',fd,raw[offset:])
        self.call('fsync',fd);self.call('close',fd)
        if self.read(path,missing=True)!=expected:raise DeadlineStop('INVENTORY_OWNER_WRITE_DRIFT')
        self.call('replace',temporary,path)
        directory=self.call('open',str(Path(path).parent),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        self.call('fsync',directory);self.call('close',directory)
        result=self.read(path)
        if result[0]!=value:raise DeadlineStop('INVENTORY_OWNER_WRITE_READBACK')
        self.check();return result

    def cold_held(self):
        from stock_cold_start import SCHEMA,window_pin
        cold=self.read(self.session.journal);journal=self.read(self.session.root/'held-journal.json');receipt=self.read(self.session.root/'held-receipt.json')
        r,j=receipt[0],journal[0]
        if (cold!=journal and cold[0]!=j or j.get('schema')!=SCHEMA or j.get('phase')!='HELD_VERIFIED'
                or r.get('schema')!=SCHEMA or r.get('phase')!='HELD_VERIFIED' or r.get('purpose')!='inventory'
                or r.get('journal_sha256')!=digest(j) or j.get('facts_sha256')!=digest({k:v for k,v in r.items() if k!='journal_sha256'})
                or r.get('scope_sha256')!=digest(self.session.scope) or r.get('window_sha256')!=window_pin(self.session.window)
                or r.get('window_manifest_sha256')!=digest(self.session.window)
                or r.get('core_birth_sha256')!=digest(self.session.core_birth)
                or r.get('panel_birth_sha256')!=digest(self.session.window['panel_birth'])
                or r.get('effective_sha256')!=digest(self.session.expected[0])
                or r.get('config_raw_sha256')!=self.session.expected[1] or r.get('identity_sha256') is not None
                or r.get('external_window_released') is not False):
            raise DeadlineStop('INVENTORY_OWNER_HELD_PAIR')
        from held_inventory import HeldInventory
        holder=getattr(self.session,'_held_inventory',None)
        if type(holder) is not HeldInventory:raise DeadlineStop('INVENTORY_ORIGINAL_HOLDER_REQUIRED')
        holder.match(self,r)
        return cold,journal,receipt

    def close_observers(self):
        self.check();r=self.reader
        if self.phase!='FINALIZING' or self.claim is None:raise DeadlineStop('INVENTORY_OWNER_CLOSE_CONTEXT')
        if any(q.error is not None or not q.terminal or not q.consumed for q in r.requests):
            raise DeadlineStop('INVENTORY_OWNER_CALL_PENDING')
        originals=tuple(getattr(self.session,n,None) for n in ('fd','core_fd','old_core_fd','panel_fd'))
        duplicates=tuple(r._borrowed.values())
        if None in originals or len(set((*originals,*duplicates)))!=7:
            raise DeadlineStop('INVENTORY_OWNER_DESCRIPTOR_SET')
        self.observers=set((*originals,*duplicates))
        for fd in (*originals,*duplicates):
            info=self.call('fstat',fd)
            if (info.st_dev,info.st_ino,info.st_mode,info.st_uid)!=r.observer_identities[fd]:
                raise DeadlineStop('INVENTORY_OWNER_DESCRIPTOR_DRIFT')
        for fd in originals:
            if fd in r._open:raise DeadlineStop('INVENTORY_OWNER_ORIGINAL_ALREADY_TRACKED')
            record={'fd':fd,'kind':'observer-original','state':'OPEN','opening':None,'closing':None}
            r.resources.append(record);r._open[fd]=record
        r.state='OWNER_CLOSING'
        self.session._inventory_close_owner=self
        for fd in (*originals,*duplicates):self.call('close',fd)
        if any(item['state']!='CLOSED' for item in r.resources):raise DeadlineStop('INVENTORY_OWNER_CLOSE_UNKNOWN')


class LocalInventoryTerminal:
    """Single consumption by the original owner after actual join, never wire."""
    def __init__(self,io,receipt,pair):
        io.reader.owner();io.check()
        if (io.reader.state!='OWNER_STOPPED' or io.reader.thread.is_alive() or not io.reader._stopped.is_set()
                or io.reader._active is not None or io.reader._pending is not None
                or any(r['state']!='CLOSED' for r in io.reader.resources)):
            raise DeadlineStop('INVENTORY_OWNER_TERMINAL_NOT_JOINED')
        self.io=io;self.receipt=deepcopy(receipt);self.pair=deepcopy(pair)
        self.consumed=False;self.parent=io.deadline;self.pin=timing_pin(io.deadline)
        self.generation=io.reader._generation
        self.receipt_pin=digest(self.receipt)
        self.resource_pin=tuple((r,id(r),r['fd'],r['kind'],r['state'],r['closing']) for r in io.reader.resources)

    def verify_closed(self):
        # Also usable after consume clears the session descriptors. At that
        # point io.check() correctly rejects a new live observer operation.
        io=self.io
        if (self is not io.terminal or self is not io.executor._inventory_terminal
                or digest(self.receipt)!=self.receipt_pin or timing_pin(self.parent)!=self.pin
                or io.reader.thread.is_alive() or io.reader.state!='OWNER_STOPPED'
                or not io.reader._stopped.is_set() or io.reader._active is not None or io.reader._pending is not None
                or io.reader._generation!=self.generation
                or tuple((r,id(r),r['fd'],r['kind'],r['state'],r['closing']) for r in io.reader.resources)!=self.resource_pin
                or any(r['state']!='CLOSED' for r in io.reader.resources)
                or any(not q.terminal or not q.consumed or q.error is not None for q in io.reader.requests)
                or io.pre_join_pair!=self.pair or io.receipt!=self.receipt):
            raise DeadlineStop('INVENTORY_OWNER_TERMINAL_BINDING')

    def consume(self,executor):
        io=self.io;io.check()
        if self.consumed or executor is not io.executor:raise DeadlineStop('INVENTORY_OWNER_TERMINAL_BINDING')
        self.verify_closed()
        self.consumed=True
        s=io.session
        s.closed=True;s.phase='CLOSED_VERIFIED'
        for name in ('fd','core_fd','old_core_fd','panel_fd'):setattr(s,name,None)
        # Pure reference cleanup only after every positive check. No external
        # handback and no old retained observer is released here.
        from inventory_reader import _RETAINED_READERS
        _RETAINED_READERS[:]=[r for r in _RETAINED_READERS if r is not io.reader]
        return {'state':'LOCAL_INVENTORY_CLOSED','external_window_released':False}


def prepare_owner(executor,session):
    # Called by the admitted native window owner before cycle, never from wire.
    # The stock constructor forbids an existing cold journal; a live held source
    # cannot be reconstructed from these mutable files in a restarted process.
    if (getattr(executor,'_inventory_prepared_owner',None) is not None
            or getattr(session,'_inventory_initial_claim',None) is not None
            or getattr(session,'_inventory_probe_history',()) or session.phase!='HELD_VERIFIED'
            or session.window['owner_birth']['pid']!=os.getpid()):
        raise DeadlineStop('INVENTORY_OWNER_NEW_WINDOW_REQUIRED')
    io=OwnerIO(executor,session,preparing=True)
    executor._inventory_prepared_owner=io;session._inventory_initial_claim=io
    try:
        held=io.cold_held()
        for path in (executor.root/'execution.json',executor.root/'readiness.json',executor.root/'inventory-handback.json',session.root/'receipt.json'):
            if io.read(path,missing=True) is not None:raise DeadlineStop('INVENTORY_OWNER_EXISTING_HISTORY')
        claim={'schema':'wm-inventory-handback/1','phase':'INITIALIZING','scope_sha256':digest(executor.scope),
            'window_manifest_sha256':digest(session.window),'source_sha256':digest(io.source[:-1]),
            'held_receipt_sha256':digest(held[2][0]),'external_window_released':False}
        marker=io.write(executor.root/'inventory-handback.json',claim,None)
        ready={'schema_version':1,'scope_sha256':digest(executor.scope),'phase':'READY','commands':[]}
        execution=io.write(executor.root/'execution.json',ready,None)
        io.initial_marker=io.write(executor.root/'inventory-handback.json',{**claim,'phase':'INITIALIZED'},marker)
        io.initial_execution=execution;io.held=held
        io.prelease_works=();io.prelease_pins=();io.preready_readiness=None
        from one_access_initial import InitialDispatch
        io.initial_dispatch=InitialDispatch(executor,io)
        executor._execution_predecessor=execution
        io.check();return {'state':'INVENTORY_OWNER_PREPARED'}
    except BaseException:
        io.reader.quarantine(io.reader.suspended_request);io.deadline.mark_unknown();raise


def preready_pin(work):
    claim=getattr(work,'readiness_claim',None)
    if type(claim) is not tuple or len(claim)!=5:raise DeadlineStop('INVENTORY_PREREADY_ACK_REQUIRED')
    return (work,work.phase,work.state,work.deadline,work.deadline_pin,work.parent_claim,work.source,
        work.executor,work.executor_claim,work.steps,work.pending,work.probe_receipt,digest(work.probe_receipt),
        claim,claim[4],work._fresh_deadline,work._fresh_pin,work._fresh_retired,
        tuple((c,c.state,c.stage,c.deadline,tuple((r['fd'],r['state']) for r in c.resources)) for c in work._current_reads))


def _preready_history_values(prepared,executor,*,prefix_only=False):
    from inventory_probe_owner import InventoryProbeWork
    prepared.guard();session=prepared.session;parent=prepared.parent
    if (executor._inventory_prepared_owner is not prepared or prepared.executor is not executor
            or prepared.reader is not getattr(session,'_inventory_reader',None)
            or session._inventory_initial_claim is not prepared
            or type(prepared.prelease_works) is not tuple or type(prepared.prelease_pins) is not tuple
            or len(prepared.prelease_works)!=len(prepared.prelease_pins)
            or len(prepared.prelease_works)>14):
        raise DeadlineStop('INVENTORY_PREREADY_OWNER_LOST')
    works=prepared.prelease_works;history=session._inventory_probe_history
    if (history[:len(works)]!=works or not prefix_only and history!=works
            or len({id(w) for w in works})!=len(works)):
        raise DeadlineStop('INVENTORY_PREREADY_HISTORY_LOST')
    nonces=[]
    for work,pin in zip(works,prepared.prelease_pins):
        work.check_claim_values()
        claim=getattr(work,'readiness_claim',None)
        if (type(work) is not InventoryProbeWork or preready_pin(work)!=pin
                or work.phase!='prelease' or work.state!='PREREADY_COMPLETED'
                or work.session is not session or work.executor is not executor or work.deadline is not parent
                or work.source!=prepared.source or work.pending is not None or work.steps!=work.STAGES
                or claim[0] is not parent or claim[1] is not session or claim[2] is not work.probe_receipt
                or claim[3].get('phase')!='ACCEPTED' or claim[3].get('scope_sha256')!=digest(executor.scope)
                or digest(claim[3])!=claim[4] or work._fresh_deadline is None
                or timing_pin(work._fresh_deadline)!=work._fresh_pin or not work._fresh_retired
                or work._fresh_deadline._root is not parent or work._fresh_deadline.command_id is not None
                or any(c.state!='COMPLETED' or any(r['state']!='CLOSED' for r in c.resources) for c in work._current_reads)):
            raise DeadlineStop('INVENTORY_PREREADY_PROOF_LOST')
        record=claim[3];new=record.get('nonces')
        if (type(new) is not list or len(new)!=len(nonces)+1 or new[:-1]!=nonces
                or type(new[-1]) is not str or len(new[-1])!=32 or new[-1] in nonces):
            raise DeadlineStop('INVENTORY_PREREADY_NONCE_HISTORY')
        nonces=list(new)
    prepared.guard();return works


def preready_history(prepared,executor,*,prefix_only=False,freshness=False):
    # Caller-only authority/clock updates; the worker uses the pure value checks
    # above and Request.guard's original clocks, never impersonates its owner.
    prepared.check()
    works=_preready_history_values(prepared,executor,prefix_only=prefix_only)
    if freshness and (not works or prepared.parent.check()>=works[-1]._fresh_deadline._end):
        raise DeadlineStop('INVENTORY_PREREADY_NOT_FRESH')
    prepared.check();return works


def assert_preready(executor,io,execution):
    prepared=executor._inventory_prepared_owner
    works=preready_history(prepared,executor,freshness=True)
    commands=[];phases={'READY','LEASE_UNKNOWN'}
    if executor._command_active:
        child=executor._require_command_deadline(io.deadline)
        commands=[{'command_id':child.command_id,'attempt':1,'payload_sha256':child._runtime_payload_sha256}]
        phases={'START_UNKNOWN'}
    if (execution[0].get('phase') not in phases or execution[0].get('commands')!=commands
            or io.read(executor.root/'execution.json')!=execution
            or io.read(executor.root/'inventory-handback.json')!=prepared.initial_marker
            or io.read(executor.root/'readiness.json')!=prepared.preready_readiness
            or prepared.preready_readiness[0]!=works[-1].readiness_claim[3]):
        raise DeadlineStop('INVENTORY_PREREADY_JOURNAL_LOST')
    preready_history(prepared,executor,freshness=True)


def refresh_initial(executor):
    from inventory_probe_owner import InventoryProbeWork
    prepared=getattr(executor,'_inventory_prepared_owner',None)
    if type(prepared) is not OwnerIO:raise DeadlineStop('INVENTORY_PREREADY_PREPARATION_REQUIRED')
    io=OwnerIO(executor,prepared.session);executor._inventory_preready_io=io
    try:
        works=preready_history(prepared,executor)
        if (executor._command_active or executor._command_lease is not None or io.parent._used
                or getattr(executor,'_inventory_result_completion',None) is not None
                or getattr(executor,'_inventory_probe_work',None) is not None
                or len(works)>=14 or prepared.session._inventory_active_probe is not None):
            raise DeadlineStop('INVENTORY_PREREADY_TRANSITION_REQUIRED')
        execution=io.read(executor.root/'execution.json')
        if (execution!=executor._execution_predecessor or execution[0].get('phase')!='READY'
                or execution[0].get('commands')!=[]
                or io.read(executor.root/'inventory-handback.json')!=prepared.initial_marker
                or io.read(executor.root/'readiness.json',missing=True)!=prepared.preready_readiness):
            raise DeadlineStop('INVENTORY_PREREADY_JOURNAL_LOST')
        pending={**deepcopy(execution[0]),'phase':'PREREADY_UNKNOWN'}
        executor._inventory_preready_claim=(prepared,execution,pending,works)
        recorded=io.write(executor.root/'execution.json',pending,execution)
        marker=io.write(executor.root/'inventory-handback.json',
            {**prepared.initial_marker[0],'phase':'PREREADY_UNKNOWN'},prepared.initial_marker)
        work=InventoryProbeWork.begin(prepared.session,io.parent,prelease_owner=prepared)
        executor._adopt_inventory_probe_work(work)
        work.run();work.check_claim_values();io.check()
        if work.state!='PREREADY_COMPLETED' or prepared.session._inventory_probe_history!=(*works,work):
            raise DeadlineStop('INVENTORY_PREREADY_NOT_COMPLETED')
        # Validate the new complete prefix before making either durable record
        # admitting. On any failure both new work and original links stay held.
        extended=(*works,work);pins=(*prepared.prelease_pins,preready_pin(work))
        old_works,old_pins=prepared.prelease_works,prepared.prelease_pins
        prepared.prelease_works,prepared.prelease_pins=extended,pins
        executor._inventory_preready_claim=(*executor._inventory_preready_claim,work,recorded,marker)
        preready_history(prepared,executor,freshness=True)
        readiness=io.read(executor.root/'readiness.json')
        if readiness[0]!=work.readiness_claim[3]:raise DeadlineStop('INVENTORY_PREREADY_ACK_DRIFT')
        accepted={**marker[0],'phase':'PREREADY_ACCEPTED','preready_count':len(extended),
            'preready_sha256':[w.readiness_claim[4] for w in extended]}
        new_marker=io.write(executor.root/'inventory-handback.json',accepted,marker)
        new_execution=io.write(executor.root/'execution.json',execution[0],recorded)
        if (io.read(executor.root/'inventory-handback.json')!=new_marker
                or io.read(executor.root/'execution.json')!=new_execution
                or io.read(executor.root/'readiness.json')!=readiness):
            raise DeadlineStop('INVENTORY_PREREADY_FINAL_DRIFT')
        preready_history(prepared,executor,freshness=True)
        prepared.initial_marker=new_marker;prepared.preready_readiness=readiness
        executor._execution_predecessor=new_execution
        executor._inventory_probe_work=None;executor._inventory_work_claim=None
        executor._inventory_owner_session=None
        return {'state':'INITIAL_READINESS_ACCEPTED'}
    except BaseException:
        executor._unknown_inventory_probe();io.deadline.mark_unknown()
        raise


def finish_owner(executor,completion,post,execution):
    from stock_cold_start import SCHEMA,window_pin
    prepared=getattr(executor,'_inventory_prepared_owner',None)
    if (type(prepared) is not OwnerIO or prepared.session is not post.session
            or prepared.reader is not getattr(post.session,'_inventory_reader',None)):
        raise DeadlineStop('INVENTORY_OWNER_PREPARATION_LOST')
    io=OwnerIO(executor,post.session);io.claim=(completion,post)
    executor._inventory_local_handback=io
    try:
        io.check();held=io.cold_held()
        if held!=prepared.held:raise DeadlineStop('INVENTORY_OWNER_HELD_HISTORY_DRIFT')
        readiness=io.read(executor.root/'readiness.json')
        for work in (completion.work,post):
            claim=getattr(work,'readiness_claim',None)
            if (type(claim) is not tuple or len(claim)!=5 or claim[0] is not work.deadline
                    or claim[1] is not work.session or claim[2] is not work.probe_receipt
                    or claim[3].get('phase')!='ACCEPTED' or claim[3].get('scope_sha256')!=digest(executor.scope)
                    or claim[4]!=digest(claim[3])):
                raise DeadlineStop('INVENTORY_OWNER_READINESS_BINDING')
        first,second=completion.work.readiness_claim[3],post.readiness_claim[3]
        if (readiness[0]!=second or second['nonces']!=[*first['nonces'],second['nonces'][-1]]
                or second['nonces'][-1] in first['nonces'] or second['body_sha256']==first['body_sha256']):
            raise DeadlineStop('INVENTORY_OWNER_SECOND_READINESS_REQUIRED')
        current=io.read(executor.root/'execution.json')
        if current!=execution:raise DeadlineStop('INVENTORY_OWNER_EXECUTION_DRIFT')
        marker=io.read(executor.root/'inventory-handback.json')
        if marker!=prepared.initial_marker:raise DeadlineStop('INVENTORY_OWNER_MARKER_DRIFT')
        binding={'command_id':completion.work.deadline.command_id,'attempt':1,
            'payload_sha256':completion.work.deadline._runtime_payload_sha256,
            'lease_wire_sha256':completion.work.deadline.lease_wire_sha256,
            'parent_window_sha256':post.parent.window_sha256,'parent_end':post.parent._end,
            'readiness_sha256':[digest(first),digest(second)]}
        closing={**marker[0],'phase':'CLOSING','binding':binding,'execution_sha256':digest(current[0])}
        marker=io.write(executor.root/'inventory-handback.json',closing,marker)
        io.close_observers()
        s=post.session
        receipt={'schema':SCHEMA,'purpose':'inventory','scope_sha256':digest(s.scope),
            'tenant_id':s.scope['tenant_id'],'node_id':s.scope['node_id'],'access_id':s.scope['access_id'],
            'node_version':s.scope['node_version'],'config_sha256':s.scope['config_sha256'],
            'identity_sha256':None,'window_sha256':window_pin(s.window),'window_manifest_sha256':digest(s.window),
            'source_sha256':s.window['source_sha256'],'config_raw_sha256':s.expected[1],
            'effective_sha256':digest(s.expected[0]),'panel_birth_sha256':digest(s.window['panel_birth']),
            'core_birth_sha256':digest(s.core_birth),'observation_sha256':digest(s.ledger.events),
            'native_route_verified':s.native_route_verified,'native_balancer_verified':s.native_balancer_verified,
            'physical_access_verified':False,'allow_add_b':False,'external_window_released':False,
            'issued_at':datetime.fromtimestamp(io.deadline._wall(),timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z'),
            'phase':'CLOSED_VERIFIED'}
        journal={'schema':SCHEMA,'scope_sha256':digest(s.scope),'window_sha256':window_pin(s.window),
            'window_manifest_sha256':digest(s.window),'phase':'CLOSED_VERIFIED','facts_sha256':digest(receipt)}
        written_journal=io.write(s.journal,journal,held[0])
        receipt={**receipt,'journal_sha256':digest(journal)}
        written_receipt=io.write(s.root/'receipt.json',receipt,None)
        pair=(io.read(s.journal),io.read(s.root/'receipt.json'))
        if pair!=(written_journal,written_receipt):raise DeadlineStop('INVENTORY_OWNER_COLD_PAIR_DRIFT')
        # Same linked cold contract as read_closed_receipt, through bounded IO.
        if (pair[1][0]['journal_sha256']!=digest(pair[0][0])
                or pair[0][0]['facts_sha256']!=digest({k:v for k,v in pair[1][0].items() if k!='journal_sha256'})):
            raise DeadlineStop('INVENTORY_OWNER_COLD_PAIR_INVALID')
        resource_proof=[{'fd':r['fd'],'kind':r['kind'],'state':r['state'],
            'close_request':r['closing'].number if r['closing'] is not None else None}
            for r in io.reader.resources if r['kind'] in {'observer-original','observer-dup'}]
        closed={**closing,'phase':'LOCAL_RESOURCES_CLOSED','cold_journal_sha256':digest(journal),
            'cold_receipt_sha256':digest(receipt),'resource_proof':resource_proof,
            'worker_terminal_generation':io.reader._generation,'worker_state':'JOIN_REQUIRED'}
        terminal_record=io.write(executor.root/'inventory-handback.json',closed,marker)
        final_execution={**deepcopy(current[0]),'phase':'LOCAL_CLOSED_EXTERNAL_PENDING'}
        io.write(executor.root/'execution.json',final_execution,current)
        # Last readback is the ordinary source of facts, not an invented callback.
        final_pair=(io.read(s.journal),io.read(s.root/'receipt.json'))
        if final_pair!=pair or io.read(executor.root/'inventory-handback.json')!=terminal_record:
            raise DeadlineStop('INVENTORY_OWNER_FINAL_PAIR_DRIFT')
        if io.read(executor.root/'readiness.json')!=readiness:
            raise DeadlineStop('INVENTORY_OWNER_READINESS_DRIFT')
        if io.read(executor.root/'execution.json')[0]!=final_execution:
            raise DeadlineStop('INVENTORY_OWNER_EXECUTION_DRIFT')
        io.pre_join_pair=final_pair;io.receipt=terminal_record[0]
        io.check();io.reader._join_owner(io)
        token=LocalInventoryTerminal(io,io.receipt,final_pair)
        io.terminal=token
        return token
    except BaseException:
        io.reader.quarantine(io.reader.suspended_request);io.deadline.mark_unknown();raise
