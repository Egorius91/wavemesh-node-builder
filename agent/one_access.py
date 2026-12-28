"""Opt-in single-cycle executor. No ordinary queue fallback and no retry.

The immutable operator scope is never obtained from a command, header or API.
The ordinary Agent command consumer must be disabled in this sidecar context.
Any lost lease/start/material/result reply leaves durable UNKNOWN. Only separate
read-only reconciliation may resolve it; this module has no repair/reset path.
"""
from __future__ import annotations
import argparse
from copy import deepcopy
from datetime import datetime, timezone
import os
import re
import hashlib
import secrets
import inspect
from pathlib import Path
import sys

from access_runtime import node_mutation_lock
from runtime_findings import digest, read_json, write_json, private_directory
from node_agent import (AgentConfig, NodeAgent, build_mtls_runtime, validate_access_command,
                        format_timestamp, observation_digest, AgentError, NODE_CONFIG_PATH)
from node_mtls_runtime import NodeMtlsRuntime
from placement_profiles import collect_profile
from scoped_auto import parse_scope


class OneAccessError(RuntimeError):
    pass


def load_scope(path: Path):
    # Root/operator-owned, private existing file; no chmod/reown or credentials.
    if os.name != "posix" or os.geteuid() != 0:
        raise OneAccessError("ONE_ACCESS_OPERATOR_REQUIRED")
    return parse_scope(read_json(path))


class OneAccessExecutor:
    def __init__(self, agent: NodeAgent, scope: dict, journal_root: Path, *, scoped_deadline=None):
        self.agent, self.scope, self.root = agent, parse_scope(scope), journal_root
        self.scoped_deadline = scoped_deadline
        self._initial_owner = None
        self._first_preparation = None
        self._command_active = False
        self._command_lease = None
        self._retained_stock_probe_sessions = ()
        self._inventory_probe_custody=()
        self._inventory_probe_work=None
        self._inventory_work_claim=None
        self._inventory_owner_session=None
        self._inventory_result_completion=None
        self._inventory_result_journal=None
        self._inventory_post_journal_claim=None
        self._inventory_prepared_owner=None
        self._inventory_local_handback=None
        self._inventory_terminal=None
        if (not isinstance(agent.mtls_runtime, NodeMtlsRuntime)
                or (agent.mtls_runtime.config.node_id, agent.mtls_runtime.config.tenant_id)
                   != (scope["node_id"], scope["tenant_id"])
                or agent.config.auth_mode != "mtls" or agent.config.command_mode != "disabled"
                or (agent.config.node_id, agent.config.tenant_id, agent.config.observed_version)
                   != (scope["node_id"], scope["tenant_id"], scope["node_version"])):
            raise OneAccessError("ONE_ACCESS_CONTEXT")
        self.prefix = f"internal/v1/nodes/{scope['node_id']}/one-access/commands"

    def _deadline_gate(self, *, command_deadline=None, step=None):
        from scoped_deadline import ScopedDeadline, DeadlineStop
        if not isinstance(self.scoped_deadline, ScopedDeadline):
            raise DeadlineStop("DEADLINE_AUTHORITY_REQUIRED")
        self.scoped_deadline.assert_scope(self.scope)
        self.scoped_deadline.check()
        # Gate BEFORE journal/LEASE: stock HTTP has no audited absolute deadline.
        deadline = self._phase_deadline(command_deadline)
        self.agent.mtls_runtime.assert_scoped_deadline_supported(deadline)
        flow = getattr(self, "_first_preparation", None)
        if flow is None or step is None:
            raise DeadlineStop("DEADLINE_FULL_SCOPED_CHAIN_REQUIRED")
        from first_preparation import FirstPreparation
        if type(flow) is not FirstPreparation or flow.executor is not self:
            deadline.mark_unknown()
            raise DeadlineStop("DEADLINE_FULL_SCOPED_CHAIN_REQUIRED")
        flow.enter(step, deadline)

    @staticmethod
    def _owner_deadline_abi(owner):
        # A local callable signature is necessary, never proof of a real owner.
        # Do not silently call the old zero-argument producer after dispatch.
        try:
            for target in (owner,getattr(owner,"__call__",None)):
                if (inspect.iscoroutinefunction(target) or inspect.isasyncgenfunction(target)
                        or inspect.isgeneratorfunction(target)):
                    raise ValueError()
            signature = inspect.signature(owner,follow_wrapped=False)
            parameter = signature.parameters["scoped_deadline"]
            if parameter.kind is not inspect.Parameter.KEYWORD_ONLY:
                raise ValueError()
            signature.bind(scoped_deadline=None)
        except (TypeError,ValueError,KeyError):
            raise OneAccessError("ONE_ACCESS_PREPARATION_DEADLINE_OWNER_REQUIRED") from None

    def _require_command_deadline(self, deadline):
        from scoped_deadline import ScopedDeadline, DeadlineStop
        claim = getattr(self,"_command_lease",None)
        try:
            if (getattr(self,"_command_active",False) is not True or type(claim) is not tuple or len(claim)!=6
                    or deadline is not claim[0] or not isinstance(deadline,ScopedDeadline)
                    or self.scoped_deadline is not claim[5] or deadline._root is not claim[4]
                    or deadline.command_id!=claim[1] or deadline.lease_wire_sha256!=claim[2] or deadline._end!=claim[3]):
                raise ValueError()
            deadline.assert_scope(self.scope)
            deadline.check()
            return deadline
        except BaseException:
            if isinstance(self.scoped_deadline,ScopedDeadline): self.scoped_deadline.mark_unknown()
            if type(claim) is tuple and len(claim)==6 and isinstance(claim[4],ScopedDeadline): claim[4].mark_unknown()
            raise DeadlineStop("DEADLINE_COMMAND_LEASE_LOST_NO_REPLAY") from None

    def _phase_deadline(self, command_deadline):
        from scoped_deadline import DeadlineStop
        if getattr(self,"_command_active",False) or getattr(self,"_command_lease",None) is not None:
            # Missing/foreign/cloned child is an error, never a fallback to scope.
            return self._require_command_deadline(command_deadline)
        if command_deadline is not None:
            self.scoped_deadline.mark_unknown()
            raise DeadlineStop("DEADLINE_UNCLAIMED_COMMAND_LEASE")
        self.scoped_deadline.assert_scope(self.scope)
        self.scoped_deadline.check()
        return self.scoped_deadline

    def _require_stock_handback(self):
        # Retention is reconciliation custody, never proof that native work ended.
        # There is deliberately no release inferred from material, close or CLI rc.
        if getattr(self,"_retained_stock_probe_sessions",()):
            raise OneAccessError("ONE_ACCESS_STOCK_HANDBACK_REQUIRED")

    def _retain_stock_probe(self, command_deadline):
        self._require_command_deadline(command_deadline)
        sessions=[]
        for session in (getattr(self,"_stock_probe_session",None),getattr(self,"_inventory_owner_session",None)):
            if session is not None and not any(session is item for item in sessions):sessions.append(session)
        for session in sessions:
            from stock_cold_start import StockColdSession
            if not isinstance(session,StockColdSession):
                raise OneAccessError("ONE_ACCESS_LIVE_STOCK_PROOF_REQUIRED")
            # Keep the exact owner and child claim BEFORE invalidating active proof.
            # Appending preserves every earlier reference, also on UNKNOWN.
            self._retained_stock_probe_sessions=(*getattr(self,"_retained_stock_probe_sessions",()),
                (session,self._command_lease))
            session.retire_for_runtime()
        self._stock_probe_session=None
        self._last_stock_probe=None
        self._last_stock_probe_lease=None
        self._last_heartbeat_lease=None
        self._stock_probe_consumed=True

    def bind_initial_owner(self, session, *, saas_scope, retain_pin):
        # Trusted in-process inputs only. Never read a deadline or grant from
        # CLI, disk history or the command. Do not construct a fresh clock.
        from one_access_owner import InitialOwner
        from scoped_deadline import ScopedDeadline, DeadlineStop
        if type(self.scoped_deadline) is not ScopedDeadline:
            raise DeadlineStop("DEADLINE_AUTHORITY_REQUIRED")
        try:
            owner = InitialOwner(self, session, saas_scope, retain_pin)
            self._initial_owner = owner
            owner.check(self.scoped_deadline)
        except BaseException:
            self.scoped_deadline.mark_unknown()
            raise

    def hold_initial_mtls(self, credential, *, server_ca_sha256):
        # Local inputs from the same admitted owner. Never a dispatch permit.
        from scoped_identity import hold_identity
        return hold_identity(self, credential, server_ca_sha256=server_ca_sha256)

    def bind_initial_probes(self, panel_backend, *, runtime_sha256):
        from scoped_observation import bind
        bind(self, panel_backend, runtime_sha256)

    def prepare_first_secondary(self, *, clock, trust, panel_backend, runtime_sha256):
        """Inside the original owner's hold_initial_mtls, before assignment."""
        from first_preparation import FirstPreparation
        from scoped_deadline import ScopedDeadline, DeadlineStop
        root = self.scoped_deadline
        if type(root) is not ScopedDeadline or self._first_preparation is not None:
            raise DeadlineStop("DEADLINE_FULL_SCOPED_CHAIN_REQUIRED")
        try:
            root.check()
            self.bind_initial_probes(panel_backend, runtime_sha256=runtime_sha256)
            flow = FirstPreparation(self, clock=clock, trust=trust)
            flow.prepare()
            return flow
        except BaseException:
            root.mark_unknown()
            raise

    def _check_secondary_sources(self):
        from scoped_deadline import DeadlineStop
        owner = self._initial_owner
        scope = owner.saas_scope
        if (scope.get("readinessProducerSha256") != hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
                or scope["secondary"].get("runtimeSha256") != owner.runtime_hash
                or hashlib.sha256(owner.config.access_runtime_path.read_bytes()).hexdigest() != owner.runtime_hash):
            raise DeadlineStop("FIRST_PREPARATION_SOURCE_MISMATCH")

    def _prepare_inventory_owner(self, session):
        from inventory_handback import prepare_owner
        from one_access_owner import InitialOwner
        self._deadline_gate(step="prepare")
        owner = self._initial_owner
        if type(owner) is not InitialOwner or owner.session is not session or owner.executor is not self:
            raise OneAccessError("ONE_ACCESS_INITIAL_JOURNAL_OWNER_REQUIRED")
        try:
            owner.check(self.scoped_deadline)
            with node_mutation_lock(self.root/".lock"):
                owner.check(self.scoped_deadline)
                result = prepare_owner(self, session)
                owner.check(self.scoped_deadline)
                return result
        except BaseException:
            self.scoped_deadline.mark_unknown()
            raise

    def refresh_initial_inventory(self):
        # Local native-window owner only; never supplied by a command or API.
        self._deadline_gate(step="prelease")
        self._require_stock_handback()
        from inventory_handback import refresh_initial
        with node_mutation_lock(self.root/".lock"):
            self._initial_owner.check(self.scoped_deadline)
            return refresh_initial(self)

    def cycle(self, *, preparation_session=None):
        # A second scoped poll cannot discover a protective command: /next
        # already leases. A known live inventory owner keeps its original
        # completion budget intact on this refusal (outside the UNKNOWN handler).
        from inventory_probe_owner import InventoryProbeCompletion
        local_completion=getattr(self,"_inventory_result_completion",None)
        if (type(local_completion) is InventoryProbeCompletion
                and local_completion.work.executor is self
                and local_completion.work.state=="RESULT_ACCEPTED"
                and getattr(self,"_inventory_owner_session",None) is local_completion.work.session):
            raise OneAccessError("ONE_ACCESS_LOCAL_INVENTORY_OWNER_PENDING")
        # Trusted in-process owner integration only, never command/API input.
        if preparation_session is not None and not callable(preparation_session):
            raise OneAccessError("ONE_ACCESS_PREPARATION_OWNER_REQUIRED")
        if preparation_session is not None: self._owner_deadline_abi(preparation_session)
        if getattr(self,"_command_active",False) or getattr(self,"_command_lease",None) is not None:
            self._require_command_deadline(None)
        self._deadline_gate(step="cycle")
        flow = self._first_preparation
        try:
            from one_access_owner import InitialOwner
            owner = self._initial_owner
            if type(owner) is not InitialOwner or owner.executor is not self:
                raise OneAccessError("ONE_ACCESS_INITIAL_JOURNAL_OWNER_REQUIRED")
            owner.check(self.scoped_deadline)
            private_directory(self.root)
            with node_mutation_lock(self.root / ".lock"):
                current = read_json(NODE_CONFIG_PATH, private=False)
                if digest(current) != self.scope["config_sha256"]:
                    raise OneAccessError("ONE_ACCESS_CONFIG_PIN")
                if self.agent.mtls_runtime.status().capability().get("state") != "SHADOW_ACTIVE":
                    raise OneAccessError("ONE_ACCESS_MTLS_NOT_ACTIVE")
                path = self.root / "execution.json"
                # Missing execution is not evidence that a previous accepted
                # inventory RESULT never happened. Preparation has its real
                # native-window initializer; ordinary mode remains separate.
                if not path.exists():
                    raise OneAccessError("ONE_ACCESS_INITIAL_JOURNAL_OWNER_REQUIRED")
                prepared=getattr(self,"_inventory_prepared_owner",None)
                if prepared is not None:
                    from inventory_handback import OwnerIO
                    initial_io=OwnerIO(self,prepared.session)
                    saved,initial_identity=initial_io.read(path)
                else:
                    initial_identity=self._inventory_journal_identity(path.lstat())
                    saved=read_json(path)
                    if self._inventory_journal_identity(path.lstat())!=initial_identity:
                        raise OneAccessError("ONE_ACCESS_INVENTORY_JOURNAL_DRIFT")
                tracked=(deepcopy(saved),initial_identity)
                # /next acquires a lease. Never call it to discover whether a
                # command is protective while inventory completion is pending.
                # Protective commands have their independent ordinary path.
                if saved.get("phase")!="READY":
                    raise OneAccessError("ONE_ACCESS_RECONCILIATION_REQUIRED")
                known=getattr(self,"_execution_predecessor",None)
                if not saved.get("commands"):
                    from inventory_handback import OwnerIO
                    if (type(prepared) is not OwnerIO or known!=tracked
                            or getattr(prepared.session,"_inventory_initial_claim",None) is not prepared
                            or prepared.read(self.root/"inventory-handback.json")!=prepared.initial_marker):
                        raise OneAccessError("ONE_ACCESS_INITIAL_JOURNAL_OWNER_REQUIRED")
                if saved.get("commands") and tracked!=known:
                    raise OneAccessError("ONE_ACCESS_RECONCILIATION_REQUIRED")
                if (saved.get("scope_sha256") != digest(self.scope)
                        or saved.get("phase")!="READY"
                        or set(saved) != {"schema_version", "scope_sha256", "phase", "commands"}
                        or type(saved.get("schema_version")) is not int or saved["schema_version"] != 1
                        or not isinstance(saved["commands"], list) or len(saved["commands"]) >= 8
                        or any(not isinstance(row, dict) or set(row) != {"command_id", "attempt", "payload_sha256"}
                            or not isinstance(row["command_id"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", row["command_id"])
                            or type(row["attempt"]) is not int or not 1 <= row["attempt"] <= 1000000
                            or not isinstance(row["payload_sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", row["payload_sha256"])
                            for row in saved["commands"])):
                    raise OneAccessError("ONE_ACCESS_RECONCILIATION_REQUIRED")
                def intent(phase, *, material_binding=None):
                    nonlocal tracked
                    if self._command_active: self._require_command_deadline(command_deadline)
                    owner.check(command_deadline if self._command_active else self.scoped_deadline)
                    saved["phase"] = phase
                    if phase == "MATERIAL_UNKNOWN":
                        saved["material_binding"] = deepcopy(material_binding)
                    else:
                        saved.pop("material_binding", None)
                    prepared=getattr(self,"_inventory_prepared_owner",None)
                    if prepared is not None and not getattr(prepared.session,"_retired_for_runtime",False):
                        from inventory_handback import OwnerIO
                        io=OwnerIO(self,prepared.session,deadline=command_deadline if self._command_active else None)
                        self._inventory_journal_io=io
                        prior=io.read(path)
                        if prior!=tracked:
                            raise OneAccessError("ONE_ACCESS_INVENTORY_JOURNAL_DRIFT")
                        tracked=io.write(path,saved,prior)
                    else:
                        if (read_json(path),self._inventory_journal_identity(path.lstat()))!=tracked:
                            raise OneAccessError("ONE_ACCESS_INVENTORY_JOURNAL_DRIFT")
                        write_json(path, saved)
                        tracked=(deepcopy(saved),self._inventory_journal_identity(path.lstat()))
                        if read_json(path) != saved or self._inventory_journal_identity(path.lstat()) != tracked[1]:
                            raise OneAccessError("ONE_ACCESS_INVENTORY_JOURNAL_DRIFT")
                    self._execution_predecessor=tracked
                    if self._command_active: self._require_command_deadline(command_deadline)
                    owner.check(command_deadline if self._command_active else self.scoped_deadline)
                from inventory_handback import assert_preready,OwnerIO,preready_history
                if type(prepared) is not OwnerIO:
                    raise OneAccessError("ONE_ACCESS_INITIAL_JOURNAL_OWNER_REQUIRED")
                from one_access_initial import InitialDispatch
                channel = getattr(prepared, "initial_dispatch", None)
                if type(channel) is not InitialDispatch or saved["commands"]:
                    raise OneAccessError("ONE_ACCESS_INITIAL_JOURNAL_OWNER_REQUIRED")
                assert_preready(self,initial_io,tracked)
                owner.check(self.scoped_deadline)
                stage = channel.check(self)
                if prepared.session is not owner.session or stage != owner.stage:
                    raise OneAccessError("ONE_ACCESS_INITIAL_STAGE_MISMATCH")
                # The operator callback is never the source of the role.
                preparation = stage == "B_PREPARATION"
                if preparation and preparation_session is None:
                    raise OneAccessError("ONE_ACCESS_PREPARATION_OWNER_REQUIRED")
                self._require_stock_handback()
                if (getattr(self, "_stock_probe_session", None) is not None
                        or getattr(self, "_inventory_owner_session", None) is not None):
                    raise OneAccessError("ONE_ACCESS_STOCK_HANDBACK_REQUIRED")
                assert_preready(self,OwnerIO(self,prepared.session),tracked)
                if flow is not None:
                    flow.before_lease(channel, preparation_session)
                    assert_preready(self, OwnerIO(self, prepared.session), tracked)
                intent("LEASE_UNKNOWN")
                assert_preready(self,OwnerIO(self,prepared.session),tracked)
                owner.check(self.scoped_deadline)
                if flow is not None:
                    flow.confirm(channel)
                command = channel.lease(self, stage)
                owner.check(self.scoped_deadline)
                command_id, attempt, kind, payload = validate_access_command(command,
                    self.scope["node_id"], self.scope["tenant_id"])
                command_deadline = self.scoped_deadline.command(command)
                if (payload.get("schema_version") not in {2, 3} or payload["access_id"] != self.scope["access_id"]
                        or kind not in {"access.provision", "access.update_entitlements"}
                        or any(row["command_id"] == command_id for row in saved["commands"])
                        or not self.agent.placement_runtime_ready(payload["schema_version"], scoped_deadline=command_deadline)):
                    raise OneAccessError("ONE_ACCESS_COMMAND_BINDING")
                channel.verify_before_start(self, stage, kind, payload)
                preready_history(prepared,self,freshness=True)
                self._command_lease=(command_deadline,command_id,command_deadline.lease_wire_sha256,
                    command_deadline._end,command_deadline._root,self.scoped_deadline)
                self._command_active=True
                self._require_command_deadline(command_deadline)
                owner.bind(command_deadline, payload)
                if flow is not None:
                    flow.leased(channel, command_deadline)
                saved["commands"].append({"command_id": command_id, "attempt": attempt,
                                          "payload_sha256": digest(payload)})
                intent("START_UNKNOWN")
                assert_preready(self,OwnerIO(self,prepared.session,deadline=command_deadline),tracked)
                command_deadline.assert_runtime_payload(payload)
                channel.confirm_start(self, command_deadline, command)
                owner.check(command_deadline)
                self.agent.mtls_runtime.api_json("POST", f"{self.prefix}/{command_id}/started",
                    {"attempt": attempt}, expected=(204,), scoped_deadline=command_deadline)
                intent("RUNTIME_UNKNOWN")
                if not preparation:
                    # The A denial invalidates the initial cold proof. Keep
                    # the original owner for handback and never infer release.
                    self._stock_probe_session = prepared.session
                self._retain_stock_probe(command_deadline)
                material = self.agent.execute_access_runtime(kind, payload, scoped_deadline=command_deadline,
                                                             initial_owner=owner)
                if payload.get("schema_version") == 3 and payload.get("enabled") is True:
                    self._require_command_deadline(command_deadline)
                    self._require_stock_handback()
                    self.agent.require_scoped_enable_handback(payload, material, scoped_deadline=command_deadline)
                    self._require_command_deadline(command_deadline)
                intent("MATERIAL_UNKNOWN", material_binding=owner.proof)
                owner.preserve(command_deadline, tracked)
                material_path = (f"internal/v1/nodes/{self.scope['node_id']}/accesses/{payload['access_id']}/"
                                 f"placements/{payload['placement_id']}/materialize")
                owner.verify_material(command_deadline, material, tracked)
                ack = self.agent.mtls_runtime.api_json("POST", material_path, material, expected=(200,), scoped_deadline=command_deadline)
                owner.verify_material(command_deadline, material, tracked)
                if (type(ack) is not dict or ack.get("accepted") is not True
                        or ack.get("already_processed") is not False):
                    raise OneAccessError("ONE_ACCESS_MATERIAL_ACK_UNKNOWN")
                owner.state = "MATERIAL_ACKNOWLEDGED"
                if preparation:
                    intent("READINESS_UNKNOWN")
                    self._refresh_preparation_locked(preparation_session,command_deadline=command_deadline)
                intent("RESULT_UNKNOWN")
                owner.check(command_deadline)
                self.agent.mtls_runtime.api_json("POST", f"{self.prefix}/{command_id}/result", {
                    "status": "succeeded", "attempt": attempt, "observed_version": payload["desired_version"],
                    "redacted_result": {"access_materialized": True},
                    "completed_at": format_timestamp(datetime.now(timezone.utc))}, expected=(204,), scoped_deadline=command_deadline)
                self._require_command_deadline(command_deadline)
                if preparation:
                    work=getattr(self,"_inventory_probe_work",None)
                    from inventory_probe_owner import InventoryProbeWork
                    if type(work) is not InventoryProbeWork:
                        raise OneAccessError("ONE_ACCESS_INVENTORY_RESULT_WORK_REQUIRED")
                    self._inventory_result_completion=work.accept_result()
                intent("INVENTORY_HANDBACK_PENDING" if preparation else "PRIMARY_HANDBACK_PENDING")
                if preparation:
                    self._capture_inventory_result_journal(self._inventory_result_completion,saved)
                self._command_active=False
                self._command_lease=None
                if preparation:
                    self._inventory_probe_work=None
                    self._inventory_work_claim=None
                return {"state": "COMMAND_ACCEPTED"}
        except BaseException:
            self._unknown_inventory_probe()
            if self._initial_owner is not None:
                self._initial_owner.root.mark_unknown()
            self.scoped_deadline.mark_unknown()
            raise

    def _refresh_preparation_locked(self, owner, *, command_deadline):
        self._deadline_gate(command_deadline=command_deadline, step="material")
        self._require_stock_handback()
        deadline=self._require_command_deadline(command_deadline)
        self._owner_deadline_abi(owner)
        work=None
        try:
            work=owner(scoped_deadline=deadline)
            # Keep even an invalid/foreign returned object and the original
            # claim before type checking or the first native current call.
            self._adopt_inventory_probe_work(work,command_deadline=deadline)
            work.run()
            self._require_command_deadline(deadline)
        except BaseException:
            self._unknown_inventory_probe()
            deadline.mark_unknown()
            from scoped_deadline import DeadlineStop
            raise DeadlineStop("DEADLINE_CONTINUATION_UNKNOWN_NO_REPLAY") from None

    def _adopt_inventory_probe_work(self, work, *, command_deadline=None):
        deadline=self.scoped_deadline if command_deadline is None else command_deadline
        claim=(work,deadline,getattr(self,"_command_lease",None))
        self._inventory_probe_custody=(*getattr(self,"_inventory_probe_custody",()),claim)
        self._inventory_probe_work=work
        self._inventory_work_claim=claim
        if self._phase_deadline(command_deadline) is not deadline:
            raise OneAccessError("ONE_ACCESS_INVENTORY_CLAIM_UNKNOWN")
        from inventory_probe_owner import InventoryProbeWork
        if type(work) is not InventoryProbeWork:
            raise OneAccessError("ONE_ACCESS_INVENTORY_WORK_REQUIRED")
        work.adopt(self,claim)

    def _unknown_inventory_probe(self):
        from inventory_probe_owner import InventoryProbeWork
        work=getattr(self,"_inventory_probe_work",None)
        if type(work) is InventoryProbeWork:work.unknown()

    def pending_inventory_completion(self):
        from inventory_probe_owner import InventoryProbeCompletion
        completion=getattr(self,"_inventory_result_completion",None)
        if type(completion) is not InventoryProbeCompletion or completion.issued or completion.consumed:
            raise OneAccessError("ONE_ACCESS_INVENTORY_COMPLETION_UNAVAILABLE")
        completion.history(self)
        completion.issued=True
        return completion

    @staticmethod
    def _inventory_journal_identity(info):
        return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns)

    def _read_inventory_execution(self):
        path=self.root/"execution.json"
        prepared=getattr(self,"_inventory_prepared_owner",None)
        if prepared is not None:
            from inventory_handback import OwnerIO
            child=self._command_lease[0] if self._command_active else None
            io=OwnerIO(self,prepared.session,deadline=child)
            self._inventory_journal_io=io
            record,after=io.read(path);before=after
        else:
            before=self._inventory_journal_identity(path.lstat())
            record=read_json(path)
            after=self._inventory_journal_identity(path.lstat())
        if (before!=after or set(record)!={"schema_version","scope_sha256","phase","commands"}
                or type(record.get("schema_version")) is not int or record["schema_version"]!=1
                or record.get("scope_sha256")!=digest(self.scope) or not isinstance(record.get("phase"),str)
                or not isinstance(record.get("commands"),list) or not 1<=len(record["commands"])<=8
                or any(not isinstance(row,dict) or set(row)!={"command_id","attempt","payload_sha256"}
                    or not isinstance(row["command_id"],str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,128}",row["command_id"])
                    or type(row["attempt"]) is not int or not 1<=row["attempt"]<=1000000
                    or not isinstance(row["payload_sha256"],str) or not re.fullmatch(r"[a-f0-9]{64}",row["payload_sha256"])
                    for row in record["commands"])
                or len({row["command_id"] for row in record["commands"]})!=len(record["commands"])):
            raise OneAccessError("ONE_ACCESS_INVENTORY_JOURNAL_INVALID")
        return deepcopy(record),after

    def _capture_inventory_result_journal(self, completion, expected):
        # Called under cycle's existing lock, before the original child claim is
        # cleared. A later post-result phase may not guess its accepted history.
        work=completion.work
        self._require_command_deadline(work.deadline)
        if (completion is not self._inventory_result_completion or work.executor is not self
                or work.state!="RESULT_ACCEPTED"):
            raise OneAccessError("ONE_ACCESS_INVENTORY_RESULT_JOURNAL_BINDING")
        record,identity=self._read_inventory_execution()
        last={"command_id":work.deadline.command_id,"attempt":1,
              "payload_sha256":work.deadline._runtime_payload_sha256}
        if record!=expected or record["phase"]!="INVENTORY_HANDBACK_PENDING" or record["commands"][-1]!=last:
            raise OneAccessError("ONE_ACCESS_INVENTORY_RESULT_JOURNAL_BINDING")
        self._require_command_deadline(work.deadline)
        self._inventory_result_journal=(completion,record,identity,digest(record))

    def _assert_inventory_execution(self, expected):
        record,identity=self._read_inventory_execution()
        if record!=expected[0] or identity!=expected[1]:
            raise OneAccessError("ONE_ACCESS_INVENTORY_JOURNAL_DRIFT")
        return record,identity

    def refresh_post_result_inventory(self, completion):
        self._deadline_gate(step="post-result")
        self._require_stock_handback()
        from inventory_probe_owner import InventoryProbeCompletion
        try:
            private_directory(self.root)
            with node_mutation_lock(self.root / ".lock"):
                if (type(completion) is not InventoryProbeCompletion
                        or completion is not getattr(self,"_inventory_result_completion",None)
                        or not completion.issued or completion.consumed):
                    raise OneAccessError("ONE_ACCESS_INVENTORY_COMPLETION_UNAVAILABLE")
                completion.history(self)
                baseline=getattr(self,"_inventory_result_journal",None)
                if (type(baseline) is not tuple or len(baseline)!=4 or baseline[0] is not completion
                        or digest(baseline[1])!=baseline[3] or baseline[1].get("phase")!="INVENTORY_HANDBACK_PENDING"):
                    raise OneAccessError("ONE_ACCESS_INVENTORY_RESULT_JOURNAL_BINDING")
                ready=(baseline[1],baseline[2])
                self._assert_inventory_execution(ready)
                self._phase_deadline(None)
                pending={**deepcopy(ready[0]),"phase":"POST_RESULT_PROBE_UNKNOWN"}
                # Preserve the original receipt/history and intended replacement
                # even if write_json fails before or after its atomic replace.
                self._inventory_post_journal_claim=(completion,ready,pending)
                self._assert_inventory_execution(ready)
                completion.work.check_claim_values()
                self._phase_deadline(None)
                from inventory_handback import OwnerIO,finish_owner
                io=OwnerIO(self,completion.work.session)
                self._inventory_journal_io=io
                prior=io.read(self.root/"execution.json")
                if prior!=ready:raise OneAccessError("ONE_ACCESS_INVENTORY_JOURNAL_DRIFT")
                recorded=io.write(self.root/"execution.json",pending,prior)
                if recorded[0]!=pending:
                    raise OneAccessError("ONE_ACCESS_INVENTORY_JOURNAL_DRIFT")
                self._phase_deadline(None)
                completion.history(self)
                work=completion.work.session.begin_inventory_probe(scoped_deadline=self.scoped_deadline,after_result=completion)
                self._adopt_inventory_probe_work(work)
                work.run()
                self._phase_deadline(None)
                if work.state!="POST_RESULT_COMPLETED" or work.pending is not None:
                    raise OneAccessError("ONE_ACCESS_INVENTORY_POST_WORK_INCOMPLETE")
                self._assert_inventory_execution(recorded)
                self._phase_deadline(None)
                token=finish_owner(self,completion,work,recorded)
                self._inventory_terminal=token
                work.check_claim_values()
                self._phase_deadline(None)
                token.consume(self)
                self._inventory_post_journal_claim=(completion,ready,pending,recorded,token)
                self._inventory_probe_work=None
                self._inventory_work_claim=None
                # The local owner is complete; external writer handback is not.
                # Keep the owner reference and non-READY durable journal.
                return {"state":"POST_RESULT_READINESS_ACCEPTED"}
        except BaseException:
            self._unknown_inventory_probe()
            self.scoped_deadline.mark_unknown()
            raise

    def confirm_heartbeat_scope(self, agent, config):
        self._require_stock_handback()
        # The immutable operator scope is process-owned, never a request field.
        if (agent is not self.agent or self.agent.config.command_mode != "disabled"
                or self.agent.config.auth_mode != "mtls"
                or not isinstance(self.agent.mtls_runtime, NodeMtlsRuntime)
                or (agent.config.node_id,agent.config.tenant_id,agent.config.observed_version)
                   != (self.scope["node_id"],self.scope["tenant_id"],self.scope["node_version"])
                or digest(config) != self.scope["config_sha256"]
                or self.agent.mtls_runtime.status().capability().get("state") != "SHADOW_ACTIVE"):
            raise OneAccessError("ONE_ACCESS_HEARTBEAT_SCOPE_UNVERIFIED")

    def heartbeat(self, *, command_deadline=None):
        self._deadline_gate(command_deadline=command_deadline, step="HEARTBEAT")
        self._require_stock_handback()
        deadline=self._phase_deadline(command_deadline)
        # Installed runtime ABI facts do not enable the ordinary consumer.
        self.agent._record_mtls_status(self.agent.mtls_runtime.status().capability(),scoped_deadline=deadline)
        self._phase_deadline(command_deadline)
        body = self.agent.build_heartbeat_payload(scoped_executor=self,scoped_deadline=deadline)
        self._phase_deadline(command_deadline)
        self.agent.send_heartbeat(body,scoped_deadline=deadline)
        self._phase_deadline(command_deadline)
        self._last_heartbeat_lease=deadline if self._command_active else None
        self._last_heartbeat_at = body["sent_at"]
        self._last_heartbeat_scope = digest(self.scope)
        caps=body["capabilities"]
        self._last_heartbeat_abi = (caps.get("access_placements_v2") is True and caps.get("access_quota_v3") is True
                                    and caps.get("command_polling") is False and caps.get("command_execution") is False)
        return {"state": "HEARTBEAT_ACCEPTED"}

    def observe_stock(self, session, *, command_deadline=None):
        self._deadline_gate(command_deadline=command_deadline, step="OBSERVATION")
        self._require_stock_handback()
        deadline=self._phase_deadline(command_deadline)
        from one_access_probes import collect_health_stock
        receipts=[]
        def collect(config):
            if hasattr(deadline._root, "_initial_identity"):
                from one_access_probes import ScopeProbePanel
                from scoped_observation import require_ledger
                ledger = require_ledger(self.agent, deadline, "OBSERVATION")
                if ledger.work.session is not session or ledger.phase != "COLLECTING":
                    raise OneAccessError("ONE_ACCESS_PROBE_OWNER_REQUIRED")
                return collect_health_stock(config, self.scope, session,
                    panel_factory=lambda cfg: ScopeProbePanel(cfg, scoped_backend=ledger.panel),
                    receipt_sink=receipts.append, scoped_deadline=deadline)
            return collect_health_stock(config,self.scope,session,receipt_sink=receipts.append,scoped_deadline=deadline)
        self._stock_collector, self._stock_collector_work = collect, self._inventory_probe_work
        try:
            self.agent.collect_and_send_observation(one_access_probe=collect,scoped_deadline=deadline)
        finally:
            self._stock_collector = self._stock_collector_work = None
        self._phase_deadline(command_deadline)
        state=self.agent.last_health_state
        if (len(receipts)!=1 or self.agent.runtime.get("pending_health_observation") is not None
                or self.agent.runtime.get("last_observation_hash")!=observation_digest(state)
                or self.agent.runtime.get("last_observation_version")!=self.scope["node_version"]):
            raise OneAccessError("ONE_ACCESS_OBSERVATION_UNACKNOWLEDGED")
        self._last_stock_probe_lease=deadline if self._command_active else None
        self._last_stock_probe=receipts[0]
        self._stock_probe_session=session
        self._stock_probe_consumed=False

    def readiness(self, nonce, *, command_deadline=None):
        self._deadline_gate(command_deadline=command_deadline)
        deadline=self._phase_deadline(command_deadline)
        private_directory(self.root)
        with node_mutation_lock(self.root / ".lock"):
            return self._readiness_locked(nonce,command_deadline=command_deadline)

    def _readiness_locked(self, nonce, *, command_deadline=None):
        self._deadline_gate(command_deadline=command_deadline, step="READINESS")
        self._require_stock_handback()
        deadline=self._phase_deadline(command_deadline)
        if hasattr(deadline._root, "_initial_identity"):
            from scoped_observation import require_ledger
            require_ledger(self.agent, deadline, "READINESS").readiness()
        # Public readiness and cycle each already own executor/.lock. Never
        # reacquire that non-reentrant flock from the materialize callback.
        from node_agent import run_json_command, parse_timestamp, health_observation_identity
        if self._command_active and (getattr(self,"_last_stock_probe_lease",None) is not deadline
                or getattr(self,"_last_heartbeat_lease",None) is not deadline):
            deadline.mark_unknown()
            from scoped_deadline import DeadlineStop
            raise DeadlineStop("DEADLINE_READINESS_LEASE_MISMATCH")
        state=self.agent.last_health_state
        observed=self.agent.runtime.get("last_observation_at")
        probe=getattr(self,"_last_stock_probe",None)
        session=getattr(self,"_stock_probe_session",None)
        from stock_cold_start import StockColdSession
        if not isinstance(session,StockColdSession):
            raise OneAccessError("ONE_ACCESS_LIVE_STOCK_PROOF_REQUIRED")
        session.current(scoped_deadline=deadline)
        self._phase_deadline(command_deadline)  # a prior receipt never survives a changed PID/quiesce
        heartbeat_at=getattr(self,"_last_heartbeat_at",None)
        if (not isinstance(observed,str) or not isinstance(nonce,str) or not re.fullmatch(r"[a-f0-9]{32}",nonce)
                or getattr(self,"_stock_probe_consumed",True) is not False
                or getattr(self,"_last_heartbeat_abi",False) is not True
                or not isinstance(probe,dict) or probe.get("scope_sha256")!=digest(self.scope)
                or probe.get("config_sha256")!=self.scope["config_sha256"] or probe.get("exit_ids")!=self.scope["exit_ids"]
                or probe.get("results")!=[True,True] or any(type(v) is not bool for v in probe.get("results",[]))
                or not 0 <= (datetime.now(timezone.utc)-parse_timestamp(probe["sample_completed_at"])).total_seconds() <= 30
                or not parse_timestamp(probe["sample_started_at"]) <= parse_timestamp(probe["sample_completed_at"])
                or not isinstance(heartbeat_at,str) or getattr(self,"_last_heartbeat_scope",None)!=digest(self.scope)
                or not 0 <= (datetime.now(timezone.utc)-parse_timestamp(heartbeat_at)).total_seconds() <= 60
                or parse_timestamp(heartbeat_at)<parse_timestamp(probe["sample_completed_at"])
                or state.get("healthy_exits")!=2 or state.get("total_exits")!=2
                or self.agent.runtime.get("last_observation_hash")!=observation_digest(state)
                or self.agent.runtime.get("pending_health_observation") is not None
                or self.agent.runtime.get("last_observation_version")!=self.scope["node_version"]
                or self.agent.mtls_runtime.status().capability().get("state")!="SHADOW_ACTIVE"
                or not self.agent.placement_runtime_ready(2, scoped_deadline=deadline)
                or not self.agent.placement_runtime_ready(3, scoped_deadline=deadline)):
            raise OneAccessError("ONE_ACCESS_READINESS_NOT_CURRENT")
        if digest(read_json(NODE_CONFIG_PATH,private=False))!=self.scope["config_sha256"]:
            raise OneAccessError("ONE_ACCESS_CONFIG_PIN")
        artifact=self.agent.config.access_runtime_path
        before=artifact.read_bytes();caps=run_json_command(["/usr/bin/python3",str(artifact),"--capabilities"],timeout=10,scoped_deadline=deadline)
        if artifact.read_bytes()!=before:
            raise OneAccessError("ONE_ACCESS_RUNTIME_DRIFT")
        body={"schema_version":1,"scope_sha256":digest(self.scope),"runtime_sha256":hashlib.sha256(before).hexdigest(),
              "producer_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "runtime_capabilities":caps,"observed_at":format_timestamp(datetime.now(timezone.utc)),"observation_nonce":nonce,
              "health_observation_type":"node.health."+health_observation_identity(
                   {"node_id":self.scope["node_id"],"tenant_id":self.scope["tenant_id"]},
                   self.scope["node_version"],observation_digest(state))[:16],
              "health_observation_at":observed,"health_state_sha256":observation_digest(state),"probe_receipt":probe}
        path=self.root/"readiness.json"
        history=[]
        if path.exists():
            saved=read_json(path)
            if (set(saved)!={"phase","body_sha256","scope_sha256","nonces"} or saved.get("phase")!="ACCEPTED"
                    or saved.get("scope_sha256")!=digest(self.scope) or not isinstance(saved.get("nonces"),list)
                    or len(saved["nonces"])>=16 or nonce in saved["nonces"]
                    or any(not isinstance(v,str) or not re.fullmatch(r"[a-f0-9]{32}",v) for v in saved["nonces"])):
                raise OneAccessError("ONE_ACCESS_READINESS_RECONCILIATION_REQUIRED")
            history=saved["nonces"]
        record={"phase":"UNKNOWN","body_sha256":digest(body),"scope_sha256":digest(self.scope),"nonces":[*history,nonce]}
        self._phase_deadline(command_deadline)
        write_json(path,record)
        session.current(scoped_deadline=deadline)
        self._phase_deadline(command_deadline)
        accepted=self.agent.mtls_runtime.api_json("POST",f"internal/v1/nodes/{self.scope['node_id']}/one-access/readiness",body,expected=(200,),scoped_deadline=deadline)
        self._phase_deadline(command_deadline)
        if (not isinstance(accepted,dict) or accepted.get("accepted") is not True
                or accepted.get("observation_nonce")!=nonce or accepted.get("readiness_sha256")!=digest(body)):
            raise OneAccessError("ONE_ACCESS_READINESS_ACK_UNKNOWN")
        session.current(scoped_deadline=deadline)
        self._phase_deadline(command_deadline)
        self._phase_deadline(command_deadline)
        write_json(path,{**record,"phase":"ACCEPTED"})
        self._phase_deadline(command_deadline)
        self._inventory_readiness_claim=(deadline,session,probe,{**deepcopy(record),"phase":"ACCEPTED"},
            digest({**record,"phase":"ACCEPTED"}))
        work = getattr(self, "_inventory_probe_work", None)
        if work is not None and work.phase == "prelease":
            self._inventory_prepared_owner.initial_dispatch.acknowledge(
                self, work, self._inventory_readiness_claim, accepted)
        self._stock_probe_consumed=True
        return {"state":"SCOPED_READINESS_ACCEPTED"}

    def observe(self, current_engine, *, command_deadline=None):
        self._deadline_gate(command_deadline=command_deadline)
        self._require_stock_handback()
        deadline=self._phase_deadline(command_deadline)
        from one_access_probes import collect_health
        return self.agent.collect_and_send_observation(one_access_probe=lambda config:
            collect_health(config, self.scope, current_engine,scoped_deadline=deadline),scoped_deadline=deadline)

    def profile(self, config_path: Path, effective: dict | None, runtime_view: dict | None, identity_receipt: dict, *, stock_session=None, command_deadline=None):
        self._deadline_gate(command_deadline=command_deadline)
        self._require_stock_handback()
        deadline=self._phase_deadline(command_deadline)
        # Read-only collection is separate from execution and cannot replay a
        # runtime command, even when publication loses its acknowledgement.
        scope = deepcopy(self.scope)
        saved = read_json(self.root / "execution.json")
        if (saved.get("scope_sha256") != digest(scope) or saved.get("phase") != "READY"
                or not saved.get("commands") or not isinstance(identity_receipt, dict)
                or saved["commands"][-1].get("command_id") != identity_receipt.get("command_id")):
            raise OneAccessError("ONE_ACCESS_RECONCILIATION_REQUIRED")
        result = collect_profile(config_path, self.agent.config.access_state_root,
            scope["node_id"], scope["tenant_id"], scope["node_version"], 0,
            scope=scope, effective_config=effective, runtime_view=runtime_view, identity_receipt=identity_receipt, stock_session=stock_session,scoped_deadline=deadline)
        profile = result["profile"]
        if not isinstance(profile, dict) or profile.get("access_id") != scope["access_id"] or len(profile["profiles"]) != 1:
            raise OneAccessError("ONE_ACCESS_PROFILE_BLOCKED")
        path = (f"internal/v1/nodes/{scope['node_id']}/accesses/{scope['access_id']}/"
                f"placements/{profile['placement_id']}/public-profile")
        accepted = self.agent.mtls_runtime.api_json("POST", path, profile, expected=(200,),scoped_deadline=deadline)
        if (accepted.get("accepted") is not True or not isinstance(accepted.get("profile_hash"), str)
                or not re.fullmatch(r"[a-f0-9]{64}", accepted["profile_hash"])):
            raise OneAccessError("ONE_ACCESS_PROFILE_ACK_UNKNOWN")
        return {"state": "CONFIGURATION_REPORTED"}


def main():
    parser = argparse.ArgumentParser(description="One bound command cycle; never the ordinary Agent queue")
    parser.add_argument("--agent-env", required=True, type=Path)
    parser.add_argument("--scope", required=True, type=Path)
    parser.add_argument("--journal-root", required=True, type=Path)
    args = parser.parse_args()
    try:
        scope = load_scope(args.scope)
        config = AgentConfig.load(args.agent_env)
        executor = OneAccessExecutor(NodeAgent(config, build_mtls_runtime(config)), scope, args.journal_root)
        result = executor.cycle()
        print(result["state"])
        return 0
    except Exception:
        print("ONE_ACCESS_BLOCKED")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
