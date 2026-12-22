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
    def __init__(self, agent: NodeAgent, scope: dict, journal_root: Path):
        self.agent, self.scope, self.root = agent, parse_scope(scope), journal_root
        if (not isinstance(agent.mtls_runtime, NodeMtlsRuntime)
                or (agent.mtls_runtime.config.node_id, agent.mtls_runtime.config.tenant_id)
                   != (scope["node_id"], scope["tenant_id"])
                or agent.config.auth_mode != "mtls" or agent.config.command_mode != "disabled"
                or (agent.config.node_id, agent.config.tenant_id, agent.config.observed_version)
                   != (scope["node_id"], scope["tenant_id"], scope["node_version"])):
            raise OneAccessError("ONE_ACCESS_CONTEXT")
        self.prefix = f"internal/v1/nodes/{scope['node_id']}/one-access/commands"

    def cycle(self, *, preparation_session=None):
        # Trusted in-process owner integration only, never command/API input.
        if preparation_session is not None and not callable(preparation_session):
            raise OneAccessError("ONE_ACCESS_PREPARATION_OWNER_REQUIRED")
        private_directory(self.root)
        with node_mutation_lock(self.root / ".lock"):
            current = read_json(NODE_CONFIG_PATH, private=False)
            if digest(current) != self.scope["config_sha256"]:
                raise OneAccessError("ONE_ACCESS_CONFIG_PIN")
            if self.agent.mtls_runtime.status().capability().get("state") != "SHADOW_ACTIVE":
                raise OneAccessError("ONE_ACCESS_MTLS_NOT_ACTIVE")
            path = self.root / "execution.json"
            saved = read_json(path) if path.exists() else {"schema_version": 1, "scope_sha256": digest(self.scope),
                "phase": "READY", "commands": []}
            if (saved.get("scope_sha256") != digest(self.scope) or saved.get("phase") != "READY"
                    or set(saved) != {"schema_version", "scope_sha256", "phase", "commands"}
                    or type(saved.get("schema_version")) is not int or saved["schema_version"] != 1
                    or not isinstance(saved["commands"], list) or len(saved["commands"]) >= 8
                    or any(not isinstance(row, dict) or set(row) != {"command_id", "attempt", "payload_sha256"}
                        or not isinstance(row["command_id"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", row["command_id"])
                        or type(row["attempt"]) is not int or not 1 <= row["attempt"] <= 1000000
                        or not isinstance(row["payload_sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", row["payload_sha256"])
                        for row in saved["commands"])):
                raise OneAccessError("ONE_ACCESS_RECONCILIATION_REQUIRED")
            def intent(phase):
                saved["phase"] = phase
                write_json(path, saved)  # persisted BEFORE each possible side effect
            intent("LEASE_UNKNOWN")
            command = self.agent.mtls_runtime.api_json("GET", self.prefix + "/next", None, expected=(200, 204))
            if not command:
                intent("READY")
                return {"state": "IDLE"}
            command_id, attempt, kind, payload = validate_access_command(command,
                self.scope["node_id"], self.scope["tenant_id"])
            if (payload.get("schema_version") not in {2, 3} or payload["access_id"] != self.scope["access_id"]
                    or kind not in {"access.provision", "access.update_entitlements"}
                    or any(row["command_id"] == command_id for row in saved["commands"])
                    or not self.agent.placement_runtime_ready(payload["schema_version"])):
                raise OneAccessError("ONE_ACCESS_COMMAND_BINDING")
            preparation = (kind == "access.update_entitlements" and payload.get("schema_version") == 3
                and payload.get("enabled") is False and payload.get("desired_version") == 1
                and payload.get("expected_version") == 0 and payload.get("generation") == 1
                and not payload["placement_id"].startswith("legacy:")
                and payload.get("quota_bytes") == "0" and payload.get("traffic_budget") is None)
            # Scope has no A/B role; the bound lease identifies this case. Refuse
            # before START/runtime when the session owner is not integrated.
            if preparation and preparation_session is None:
                raise OneAccessError("ONE_ACCESS_PREPARATION_OWNER_REQUIRED")
            saved["commands"].append({"command_id": command_id, "attempt": attempt,
                                      "payload_sha256": digest(payload)})
            intent("START_UNKNOWN")
            self.agent.mtls_runtime.api_json("POST", f"{self.prefix}/{command_id}/started",
                {"attempt": attempt}, expected=(204,))
            intent("RUNTIME_UNKNOWN")
            self._last_stock_probe = None
            self._stock_probe_session = None  # quiesce/runtime may replace the core
            material = self.agent.execute_access_runtime(kind, payload)
            intent("MATERIAL_UNKNOWN")
            material_path = (f"internal/v1/nodes/{self.scope['node_id']}/accesses/{payload['access_id']}/"
                             f"placements/{payload['placement_id']}/materialize")
            self.agent.mtls_runtime.api_json("POST", material_path, material, expected=(200,))
            if preparation:
                intent("READINESS_UNKNOWN")
                self._refresh_preparation_locked(preparation_session)
            intent("RESULT_UNKNOWN")
            self.agent.mtls_runtime.api_json("POST", f"{self.prefix}/{command_id}/result", {
                "status": "succeeded", "attempt": attempt, "observed_version": payload["desired_version"],
                "redacted_result": {"access_materialized": True},
                "completed_at": format_timestamp(datetime.now(timezone.utc))}, expected=(204,))
            intent("READY")
            return {"state": "COMMAND_ACCEPTED"}

    def _refresh_preparation_locked(self, owner):
        from stock_cold_start import StockColdSession
        session = owner()
        if (not isinstance(session, StockColdSession) or digest(session.scope) != digest(self.scope)
                or session.window.get("purpose") != "inventory" or session.native_verified is not True):
            raise OneAccessError("ONE_ACCESS_PREPARATION_SESSION_UNVERIFIED")
        session.current()  # owner must retain/requalify the real post-runtime core
        self.observe_stock(session)  # new probes; the pre-runtime receipt was cleared
        self.heartbeat()
        self._readiness_locked(secrets.token_hex(16))
        session.current()

    def confirm_heartbeat_scope(self, agent, config):
        # The immutable operator scope is process-owned, never a request field.
        if (agent is not self.agent or self.agent.config.command_mode != "disabled"
                or self.agent.config.auth_mode != "mtls"
                or not isinstance(self.agent.mtls_runtime, NodeMtlsRuntime)
                or (agent.config.node_id,agent.config.tenant_id,agent.config.observed_version)
                   != (self.scope["node_id"],self.scope["tenant_id"],self.scope["node_version"])
                or digest(config) != self.scope["config_sha256"]
                or self.agent.mtls_runtime.status().capability().get("state") != "SHADOW_ACTIVE"):
            raise OneAccessError("ONE_ACCESS_HEARTBEAT_SCOPE_UNVERIFIED")

    def heartbeat(self):
        # Installed runtime ABI facts do not enable the ordinary consumer.
        self.agent._record_mtls_status(self.agent.mtls_runtime.status().capability())
        body = self.agent.build_heartbeat_payload(scoped_executor=self)
        self.agent.send_heartbeat(body)
        self._last_heartbeat_at = body["sent_at"]
        self._last_heartbeat_scope = digest(self.scope)
        caps=body["capabilities"]
        self._last_heartbeat_abi = (caps.get("access_placements_v2") is True and caps.get("access_quota_v3") is True
                                    and caps.get("command_polling") is False and caps.get("command_execution") is False)
        return {"state": "HEARTBEAT_ACCEPTED"}

    def observe_stock(self, session):
        from one_access_probes import collect_health_stock
        receipts=[]
        def collect(config):
            return collect_health_stock(config,self.scope,session,receipt_sink=receipts.append)
        self.agent.collect_and_send_observation(one_access_probe=collect)
        state=self.agent.last_health_state
        if (len(receipts)!=1 or self.agent.runtime.get("pending_health_observation") is not None
                or self.agent.runtime.get("last_observation_hash")!=observation_digest(state)
                or self.agent.runtime.get("last_observation_version")!=self.scope["node_version"]):
            raise OneAccessError("ONE_ACCESS_OBSERVATION_UNACKNOWLEDGED")
        self._last_stock_probe=receipts[0]
        self._stock_probe_session=session
        self._stock_probe_consumed=False

    def readiness(self, nonce):
        private_directory(self.root)
        with node_mutation_lock(self.root / ".lock"):
            return self._readiness_locked(nonce)

    def _readiness_locked(self, nonce):
        # Public readiness and cycle each already own executor/.lock. Never
        # reacquire that non-reentrant flock from the materialize callback.
        from node_agent import run_json_command, parse_timestamp, health_observation_identity
        state=self.agent.last_health_state
        observed=self.agent.runtime.get("last_observation_at")
        probe=getattr(self,"_last_stock_probe",None)
        session=getattr(self,"_stock_probe_session",None)
        from stock_cold_start import StockColdSession
        if not isinstance(session,StockColdSession):
            raise OneAccessError("ONE_ACCESS_LIVE_STOCK_PROOF_REQUIRED")
        session.current()  # a prior receipt never survives a changed PID/quiesce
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
                or not self.agent.placement_runtime_ready(2) or not self.agent.placement_runtime_ready(3)):
            raise OneAccessError("ONE_ACCESS_READINESS_NOT_CURRENT")
        if digest(read_json(NODE_CONFIG_PATH,private=False))!=self.scope["config_sha256"]:
            raise OneAccessError("ONE_ACCESS_CONFIG_PIN")
        artifact=self.agent.config.access_runtime_path
        before=artifact.read_bytes();caps=run_json_command(["/usr/bin/python3",str(artifact),"--capabilities"],timeout=10)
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
        write_json(path,record)
        session.current()
        accepted=self.agent.mtls_runtime.api_json("POST",f"internal/v1/nodes/{self.scope['node_id']}/one-access/readiness",body,expected=(200,))
        if (not isinstance(accepted,dict) or accepted.get("accepted") is not True
                or accepted.get("observation_nonce")!=nonce or accepted.get("readiness_sha256")!=digest(body)):
            raise OneAccessError("ONE_ACCESS_READINESS_ACK_UNKNOWN")
        session.current()
        write_json(path,{**record,"phase":"ACCEPTED"})
        self._stock_probe_consumed=True
        return {"state":"SCOPED_READINESS_ACCEPTED"}

    def observe(self, current_engine):
        from one_access_probes import collect_health
        return self.agent.collect_and_send_observation(one_access_probe=lambda config:
            collect_health(config, self.scope, current_engine))

    def profile(self, config_path: Path, effective: dict | None, runtime_view: dict | None, identity_receipt: dict, *, stock_session=None):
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
            scope=scope, effective_config=effective, runtime_view=runtime_view, identity_receipt=identity_receipt, stock_session=stock_session)
        profile = result["profile"]
        if not isinstance(profile, dict) or profile.get("access_id") != scope["access_id"] or len(profile["profiles"]) != 1:
            raise OneAccessError("ONE_ACCESS_PROFILE_BLOCKED")
        path = (f"internal/v1/nodes/{scope['node_id']}/accesses/{scope['access_id']}/"
                f"placements/{profile['placement_id']}/public-profile")
        accepted = self.agent.mtls_runtime.api_json("POST", path, profile, expected=(200,))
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
