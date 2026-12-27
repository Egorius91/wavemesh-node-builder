"""One inventory probe's in-memory ownership, separate from native observer FDs.

This drives existing real current/observe/heartbeat/readiness methods. It never
implements native current, clock authority, writer isolation, or an external
release. Existing scoped/native guards remain mandatory. No file or wire schema.
"""
import os
import secrets
from scoped_deadline import ScopedDeadline, DeadlineStop, digest


def fail(deadline, code):
    if isinstance(deadline, ScopedDeadline):deadline.mark_unknown()
    raise DeadlineStop(code)


def timing_pin(deadline):
    return (deadline,deadline._root,deadline._end,deadline.scope_sha256,deadline.window_sha256,
        id(deadline.authority),deadline.authority,digest(vars(deadline.authority)),
        deadline._origin_wall,deadline._origin_mono,deadline._clock_margin,
        deadline._verify,deadline._wall,deadline._mono,deadline.command_id,
        getattr(deadline,'lease_wire_sha256',None),getattr(deadline,'_runtime_payload_sha256',None))


def source_snapshot(session):
    if (getattr(session,'closed',True) or getattr(session,'_retired_for_runtime',False)
            or session.window.get('purpose')!='inventory' or session.native_verified is not True
            or session.window.get('command_binding_sha256')!=digest({})
            or session.window.get('identity_receipt_sha256')!=digest(None)
            or getattr(session,'_expected_identity_sha',False) is not None
            or session.window.get('owner_birth',{}).get('pid')!=os.getpid()
            or session.phase not in {'NATIVE_VERIFIED','HELD_VERIFIED'} or session.expected is None):
        raise DeadlineStop('INVENTORY_OBSERVER_NOT_AVAILABLE')
    references=(id(session.expected),id(session.ledger),id(session.window),id(session.core_birth),
        tuple((name,getattr(session,name,None)) for name in ('fd','core_fd','old_core_fd','panel_fd','wd')))
    return (os.getpid(),digest(session.scope),digest(session.window),digest(session.core_birth),digest(session.expected),references)


class InventoryProbeCompletion:
    """Private result association; not a current/native/resource-release proof."""
    def __init__(self, work):
        self.work=work
        self.issued=False
        self.consumed=False
        self.result_accepted_at=None  # monotonic ordering only; never SaaS UTC
        self.post_work=None

    def history(self, executor):
        work=self.work;root=work.parent
        try:
            if (work.completion is not self or work.state!='RESULT_ACCEPTED' or work.executor is not executor
                    or executor._inventory_owner_session is not work.session
                    or executor.scoped_deadline is not root or root._root is not root
                    or work.session._inventory_parent_budget is not root
                    or not any(item is work for item in work.session._inventory_probe_history)
                    or source_snapshot(work.session)!=work.source
                    or getattr(executor,'_command_active',False) or getattr(executor,'_command_lease',None) is not None):
                raise ValueError()
            # Inspect the OLD claim as immutable history; never check/revive its
            # expired child to authorize a later scope phase.
            work.check_claim_values()
            root.assert_scope(work.session.scope);root.check()
        except BaseException:
            fail(root,'INVENTORY_RESULT_ASSOCIATION_UNKNOWN')


class InventoryProbeWork:
    STAGES=('CURRENT_BEFORE','OBSERVATION','HEARTBEAT','READINESS','CURRENT_AFTER')

    @classmethod
    def begin(cls, session, deadline, after_result=None, *, prelease_owner=None):
        from stock_cold_start import StockColdSession
        try:
            if type(session) is not StockColdSession or not isinstance(deadline,ScopedDeadline):raise ValueError()
            deadline.assert_scope(session.scope);deadline.check()
            parent=deadline._root
            if parent._root is not parent or parent.command_id is not None:raise ValueError()
            snapshot=source_snapshot(session)
            if getattr(session,'_inventory_active_probe',None) is not None:raise ValueError()
            previous=getattr(session,'_inventory_parent_budget',None)
            if previous is not None and previous is not parent:raise ValueError()
            if prelease_owner is not None:
                from inventory_handback import OwnerIO,preready_history
                if (type(prelease_owner) is not OwnerIO or deadline is not parent or after_result is not None
                        or prelease_owner.session is not session
                        or prelease_owner.executor._inventory_prepared_owner is not prelease_owner):raise ValueError()
                preready_history(prelease_owner,prelease_owner.executor)
                if (getattr(prelease_owner.executor,'_command_active',False)
                        or getattr(prelease_owner.executor,'_command_lease',None) is not None
                        or parent._used):raise ValueError()
                phase='prelease'
            elif after_result is None:
                if deadline is parent or deadline.command_id is None or not hasattr(deadline,'lease_wire_sha256'):raise ValueError()
                from inventory_handback import preready_history
                prepared=getattr(getattr(session,'_inventory_initial_claim',None),'executor',None)
                if prepared is None:raise ValueError()
                owner=prepared._inventory_prepared_owner
                if not preready_history(owner,prepared):raise ValueError()
                phase='preparation'
            else:
                if (type(after_result) is not InventoryProbeCompletion or deadline is not parent
                        or after_result.work.session is not session or not after_result.issued or after_result.consumed):raise ValueError()
                after_result.history(after_result.work.executor)
                # Consume before any later call; UNKNOWN cannot be retried.
                after_result.consumed=True
                phase='post-result'
            work=cls(session,deadline,parent,snapshot,phase,after_result)
            session._inventory_parent_budget=parent
            session._inventory_probe_history=(*getattr(session,'_inventory_probe_history',()),work)
            session._inventory_active_probe=work
            if after_result is not None:after_result.post_work=work
            return work
        except BaseException:
            fail(deadline,'INVENTORY_PROBE_BEGIN_UNKNOWN')

    def __init__(self,session,deadline,parent,snapshot,phase,predecessor):
        self.session,self.deadline,self.parent=session,deadline,parent
        self.source,self.phase,self.predecessor=snapshot,phase,predecessor
        self.claim=(deadline,deadline._root,deadline._end,getattr(deadline,'lease_wire_sha256',None),deadline.command_id,os.getpid())
        self.deadline_pin=timing_pin(deadline)
        # The old child and the source-window parent are different authorities.
        # Pin the ORIGINAL parent interval/clock/window before the first probe;
        # object identity alone would accept a later in-place extension.
        self.parent_claim=(parent,parent._root,parent._end,parent.scope_sha256,parent.window_sha256,
            parent.authority,digest(vars(parent.authority)),parent._origin_wall,parent._origin_mono,
            parent._clock_margin,parent._verify,parent._wall,parent._mono)
        self.observer_references=(session.expected,session.ledger,session.window,session.core_birth,
            tuple((name,getattr(session,name,None)) for name in ('fd','core_fd','old_core_fd','panel_fd','wd')))
        self.executor=None;self.executor_claim=None
        self.state='CREATED';self.steps=();self.pending=None
        self.probe_receipt=None;self.completion=None;self.failure_phase=None
        self._fresh_deadline=None;self._fresh_pin=None;self._fresh_retired=False
        self._current_reads=();self._current_inflight=None

    def check_claim_values(self):
        p=self.parent;original=self.parent_claim
        if (p is not original[0] or p._root is not original[1] or p._end!=original[2]
                or p.scope_sha256!=original[3] or p.window_sha256!=original[4]
                or p.authority is not original[5] or digest(vars(p.authority))!=original[6]
                or p._origin_wall!=original[7] or p._origin_mono!=original[8] or p._clock_margin!=original[9]
                or p._verify is not original[10] or p._wall is not original[11] or p._mono is not original[12]):
            raise DeadlineStop('INVENTORY_ORIGINAL_PARENT_WINDOW_LOST')
        d=self.deadline;c=self.claim
        if (d is not c[0] or d._root is not c[1] or d._end!=c[2]
                or getattr(d,'lease_wire_sha256',None)!=c[3] or d.command_id!=c[4] or os.getpid()!=c[5]):
            raise DeadlineStop('INVENTORY_ORIGINAL_CLAIM_LOST')
        if timing_pin(d)!=self.deadline_pin:
            raise DeadlineStop('INVENTORY_ORIGINAL_TIMING_LOST')

    def fresh_probe(self, deadline):
        try:
            self.require()
            if (deadline is not self.deadline or self.state!='RUNNING' or self.pending is None
                    or self.pending[0]!='OBSERVATION' or self._fresh_deadline is not None):
                raise DeadlineStop('INVENTORY_FRESH_PROBE_CONTEXT')
            fresh=deadline.fresh_probe()
            if (fresh is deadline or fresh._root is not deadline._root or fresh.command_id!=deadline.command_id
                    or fresh._end>deadline._end or fresh._end>deadline.check()+30-deadline._clock_margin):
                raise DeadlineStop('INVENTORY_FRESH_PROBE_DERIVATION')
            self._fresh_deadline=fresh;self._fresh_pin=timing_pin(fresh)
            return fresh
        except BaseException:
            self.unknown();raise

    def require_current_deadline(self, requested):
        self.require()
        if self.state!='RUNNING' or self.pending is None:
            raise DeadlineStop('INVENTORY_CURRENT_OUTSIDE_WORK')
        if requested is self.deadline:
            if self.pending[0]=='OBSERVATION':raise DeadlineStop('INVENTORY_CURRENT_FRESH_REQUIRED')
        elif requested is self._fresh_deadline:
            if (self.pending[0]!='OBSERVATION' or self._fresh_retired or self._fresh_pin is None
                    or timing_pin(requested)!=self._fresh_pin):
                raise DeadlineStop('INVENTORY_CURRENT_FRESH_LOST')
        else:
            raise DeadlineStop('INVENTORY_CURRENT_FOREIGN_DEADLINE')
        requested.assert_scope(self.session.scope);requested.check()

    def adopt(self,executor,claim):
        try:
            if (self.state!='CREATED' or self.executor is not None
                    or executor._inventory_probe_work is not self or executor._inventory_work_claim is not claim
                    or claim[0] is not self or claim[1] is not self.deadline
                    or getattr(executor,'_inventory_owner_session',None) not in (None,self.session)):
                raise ValueError()
            self.executor=executor;self.executor_claim=claim
            executor._inventory_owner_session=self.session
            self.state='ADOPTED';self.require()
        except BaseException:
            self.unknown();raise

    def require(self):
        self.check_claim_values()
        if (self.state=='UNKNOWN' or source_snapshot(self.session)!=self.source
                or self.session._inventory_active_probe is not self
                or not any(item is self for item in self.session._inventory_probe_history)
                or self.session._inventory_parent_budget is not self.parent
                or self.executor is None or self.executor._inventory_probe_work is not self
                or self.executor._inventory_work_claim is not self.executor_claim):
            raise DeadlineStop('INVENTORY_PROBE_CUSTODY_UNKNOWN')
        e=self.executor
        if self.phase=='preparation':
            if self.executor_claim[2] is not e._command_lease:raise DeadlineStop('INVENTORY_COMMAND_CLAIM_LOST')
            if e._require_command_deadline(self.deadline) is not self.deadline:raise ValueError()
        else:
            if e._phase_deadline(None) is not self.deadline or self.deadline is not e.scoped_deadline:raise ValueError()
        self.deadline.assert_scope(self.session.scope);self.deadline.check()

    def unknown(self):
        if self.failure_phase is None:
            self.failure_phase=self.pending[0] if self.pending else self.state
        self.state='UNKNOWN'
        self.parent.mark_unknown()
        # No close, no active-slot clearing, no lost call/session/claim references.

    def call(self,stage,operation):
        self.require()
        if self.pending is not None or self.steps!=self.STAGES[:len(self.steps)] or stage!=self.STAGES[len(self.steps)]:
            raise DeadlineStop('INVENTORY_PROBE_ORDER')
        self.pending=(stage,operation)
        try:
            result=operation()
            self.require()
            self.steps=(*self.steps,stage);self.pending=None
            if stage=='OBSERVATION':self._fresh_retired=True
            return result
        except BaseException:
            self.unknown();raise

    def run(self):
        e=self.executor;d=self.deadline
        command_deadline=d if self.phase=='preparation' else None
        try:
            self.require()
            if self.state!='ADOPTED':raise DeadlineStop('INVENTORY_PROBE_ALREADY_USED')
            self.state='RUNNING'
            before=self.call('CURRENT_BEFORE',lambda:self.session.current(scoped_deadline=d))
            self.call('OBSERVATION',lambda:e.observe_stock(self.session,command_deadline=command_deadline))
            self.probe_receipt=e._last_stock_probe
            heartbeat=self.call('HEARTBEAT',lambda:e.heartbeat(command_deadline=command_deadline))
            readiness=self.call('READINESS',lambda:e._readiness_locked(secrets.token_hex(16),command_deadline=command_deadline))
            self.readiness_claim=getattr(e,'_inventory_readiness_claim',None)
            after=self.call('CURRENT_AFTER',lambda:self.session.current(scoped_deadline=d))
            expected_lease=d if self.phase=='preparation' else None
            if (digest(before)!=digest(self.session.expected[0]) or digest(after)!=digest(self.session.expected[0])
                    or self.steps!=self.STAGES or self.pending is not None
                    or heartbeat!={'state':'HEARTBEAT_ACCEPTED'} or readiness!={'state':'SCOPED_READINESS_ACCEPTED'}
                    or e._stock_probe_session is not self.session or e._last_stock_probe is not self.probe_receipt
                    or e._last_stock_probe_lease is not expected_lease or e._last_heartbeat_lease is not expected_lease
                    or e._stock_probe_consumed is not True
                    or (self.predecessor is not None and self.probe_receipt is self.predecessor.work.probe_receipt)):
                raise DeadlineStop('INVENTORY_PROBE_NOT_COMPLETED')
            self.require()
            # Only command-local references. Native descriptors and source stay
            # with their original window owner. No native finish/close/restart.
            e._stock_probe_session=None;e._last_stock_probe=None;e._last_stock_probe_lease=None
            e._stock_probe_consumed=True
            self.state='LOCAL_COMPLETED'
            if self.phase=='prelease':
                self.session._inventory_active_probe=None
                self.state='PREREADY_COMPLETED'
            elif self.phase=='post-result':
                self.session._inventory_active_probe=None
                self.state='POST_RESULT_COMPLETED'
            return self
        except BaseException:
            self.unknown();raise

    def accept_result(self):
        try:
            self.require()
            if (self.phase!='preparation' or self.state!='LOCAL_COMPLETED' or self.completion is not None
                    or self.executor._stock_probe_session is not None or self.pending is not None or self.steps!=self.STAGES):
                raise DeadlineStop('INVENTORY_RESULT_ORDER')
            self.completion=InventoryProbeCompletion(self)
            self.completion.result_accepted_at=self.parent.check()
            self.state='RESULT_ACCEPTED'
            self.session._inventory_active_probe=None
            return self.completion
        except BaseException:
            self.unknown();raise
