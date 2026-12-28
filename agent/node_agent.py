#!/usr/bin/env python3
"""WaveMesh Node Agent with opt-in access lifecycle execution.

The agent sends redacted heartbeat and topology health observations to WaveVPN
SaaS. Access command execution is disabled by default and uses authenticated
mTLS when explicitly enabled. Bearer remains the compatibility default while
primary mTLS mode never downgrades network requests to bearer.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import logging
import os
import re
from pathlib import Path
import secrets
import shlex
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib import error, parse, request

try:
    from runtime_findings import RuntimeFindingCycle
except ImportError:  # Old/staged packages keep ordinary Agent duties available.
    RuntimeFindingCycle = None  # type: ignore[assignment,misc]

try:
    from node_mtls_runtime import MtlsApiError, MtlsRuntimeConfig, MtlsRuntimeError, NodeMtlsRuntime
except ImportError:  # Preserve bearer-only compatibility during staged upgrades.
    MtlsRuntimeConfig = None  # type: ignore[assignment,misc]
    NodeMtlsRuntime = None  # type: ignore[assignment,misc]
    MtlsRuntimeError = RuntimeError  # type: ignore[assignment,misc]
    MtlsApiError = None  # type: ignore[assignment,misc]

AGENT_VERSION = "0.7.0-placement-v2"
DEFAULT_ENV_PATH = Path("/etc/wavemesh-agent/agent.env")
DEFAULT_RUNTIME_PATH = Path("/etc/wavemesh-agent/runtime.json")
NODE_CONFIG_PATH = Path("/etc/wavemesh-node/config.json")
TOKEN_PREFIX = "wvn_"
AUTH_MODES = {"bearer", "bootstrap-mtls", "mtls"}
FORBIDDEN_KEY_PARTS = (
    "authorization",
    "cookie",
    "credential",
    "manifest",
    "password",
    "privatekey",
    "secret",
    "subid",
    "subscriptionuri",
    "subscriptionurl",
    "token",
    "uuid",
)
ROTATION_RETRY_KEYS = (
    "rotation_retry_attempts",
    "rotation_retry_at",
    "rotation_retry_credential_expires_at",
    "rotation_retry_code",
    "rotation_retryable",
)

LOG = logging.getLogger("wavemesh-node-agent")
_STOP = False


class AgentError(RuntimeError):
    pass


class ApiError(AgentError):
    def __init__(self, status: int, code: str, retryable: bool, message: str = "") -> None:
        super().__init__(f"HTTP {status} {code}: {message}".strip())
        self.status = status
        self.code = code
        self.retryable = retryable


@dataclass
class AgentConfig:
    env_path: Path
    api_base: str
    node_id: str
    tenant_id: str
    auth_mode: str
    agent_token: str | None
    token_expires_at: datetime | None
    mode: str
    observed_version: int
    heartbeat_seconds: int
    observation_seconds: int
    rotate_before_seconds: int
    rotation_jitter_seconds: int
    rotation_retry_base_seconds: int
    rotation_retry_max_seconds: int
    request_timeout_seconds: int
    runtime_path: Path
    mtls_mode: str
    mtls_api_base: str | None
    mtls_environment: str
    mtls_state_root: Path
    mtls_server_ca_file: Path | None
    mtls_rotate_before_seconds: int
    mtls_retry_base_seconds: int
    mtls_retry_max_seconds: int
    mtls_retry_max_attempts: int
    mtls_retry_jitter_seconds: int
    command_mode: str
    access_runtime_path: Path
    access_state_root: Path
    runtime_finding_mode: str = "disabled"
    runtime_finding_state_root: Path = Path("/var/lib/wavemesh-agent/runtime-findings")
    public_profiles_enabled: bool = False
    managed_observation_manifest: Path | None = None

    @classmethod
    def load(cls, env_path: Path) -> "AgentConfig":
        values = read_env_file(env_path)
        required = (
            "WAVEMESH_API_BASE",
            "WAVEMESH_NODE_ID",
            "WAVEMESH_TENANT_ID",
        )
        missing = [key for key in required if not values.get(key)]
        if missing:
            raise AgentError("Missing agent settings: " + ", ".join(missing))

        mode = values.get("WAVEMESH_AGENT_MODE", "observe-only")
        if mode != "observe-only":
            raise AgentError("Only WAVEMESH_AGENT_MODE=observe-only is supported")

        auth_mode = values.get("WAVEMESH_AGENT_AUTH_MODE", "bearer")
        if auth_mode not in AUTH_MODES:
            raise AgentError(
                "WAVEMESH_AGENT_AUTH_MODE must be bearer, bootstrap-mtls or mtls"
            )

        token_raw = values.get("WAVEMESH_AGENT_TOKEN") or None
        expiry_raw = values.get("WAVEMESH_AGENT_TOKEN_EXPIRES_AT") or None
        bearer_required = auth_mode in {"bearer", "bootstrap-mtls"}
        if bearer_required and (not token_raw or not expiry_raw):
            raise AgentError(
                "Bearer/bootstrap authentication requires WAVEMESH_AGENT_TOKEN and WAVEMESH_AGENT_TOKEN_EXPIRES_AT"
            )
        if bool(token_raw) != bool(expiry_raw):
            raise AgentError("Bearer token and expiry must be configured together")
        if token_raw and not valid_token(token_raw):
            raise AgentError("WAVEMESH_AGENT_TOKEN has an invalid format")

        agent_token = token_raw if bearer_required else None
        token_expires_at = parse_timestamp(expiry_raw) if bearer_required and expiry_raw else None

        retry_base = bounded_int(
            values.get("WAVEMESH_AGENT_ROTATION_RETRY_BASE_SECONDS"),
            30,
            5,
            300,
        )
        retry_max = max(
            retry_base,
            bounded_int(
                values.get("WAVEMESH_AGENT_ROTATION_RETRY_MAX_SECONDS"),
                900,
                30,
                3600,
            ),
        )
        mtls_mode = values.get("WAVEMESH_AGENT_MTLS_MODE", "disabled")
        if mtls_mode not in {"disabled", "shadow"}:
            raise AgentError("WAVEMESH_AGENT_MTLS_MODE must be disabled or shadow")
        if auth_mode in {"bootstrap-mtls", "mtls"} and mtls_mode != "shadow":
            raise AgentError("mTLS primary authentication requires WAVEMESH_AGENT_MTLS_MODE=shadow")
        mtls_api_base = values.get("WAVEMESH_AGENT_MTLS_API_BASE") or None
        if mtls_mode == "shadow" and (
            not mtls_api_base
            or not mtls_api_base.startswith("https://")
        ):
            raise AgentError("Shadow mode requires an HTTPS WAVEMESH_AGENT_MTLS_API_BASE")
        command_mode = values.get("WAVEMESH_AGENT_COMMAND_MODE", "disabled")
        if command_mode not in {"disabled", "access"}:
            raise AgentError("WAVEMESH_AGENT_COMMAND_MODE must be disabled or access")
        if command_mode == "access" and mtls_mode != "shadow":
            raise AgentError("Access command mode requires WAVEMESH_AGENT_MTLS_MODE=shadow")
        finding_mode = values.get("WAVEMESH_AGENT_RUNTIME_FINDINGS_MODE", "disabled")
        if finding_mode not in {"disabled", "observe"}:
            raise AgentError("WAVEMESH_AGENT_RUNTIME_FINDINGS_MODE must be disabled or observe")
        if finding_mode == "observe" and auth_mode != "mtls":
            raise AgentError("Runtime findings require primary mTLS authentication")
        public_profiles = values.get("WAVEMESH_AGENT_PUBLIC_PROFILES_ENABLED", "false")
        if public_profiles not in {"false", "true"} or public_profiles == "true" and (auth_mode != "mtls" or mtls_mode != "shadow"):
            raise AgentError("Public profile observation requires primary mTLS shadow mode")
        return cls(
            env_path=env_path,
            api_base=values["WAVEMESH_API_BASE"].rstrip("/"),
            node_id=values["WAVEMESH_NODE_ID"],
            tenant_id=values["WAVEMESH_TENANT_ID"],
            auth_mode=auth_mode,
            agent_token=agent_token,
            token_expires_at=token_expires_at,
            mode=mode,
            observed_version=bounded_int(values.get("WAVEMESH_OBSERVED_VERSION"), 0, 0, 2_147_483_647),
            heartbeat_seconds=bounded_int(values.get("WAVEMESH_AGENT_HEARTBEAT_SECONDS"), 60, 15, 3600),
            observation_seconds=bounded_int(values.get("WAVEMESH_AGENT_OBSERVATION_SECONDS"), 300, 60, 86400),
            rotate_before_seconds=bounded_int(values.get("WAVEMESH_AGENT_ROTATE_BEFORE_SECONDS"), 21600, 3600, 604800),
            rotation_jitter_seconds=bounded_int(
                values.get("WAVEMESH_AGENT_ROTATION_JITTER_SECONDS"),
                0,
                0,
                3600,
            ),
            rotation_retry_base_seconds=retry_base,
            rotation_retry_max_seconds=retry_max,
            request_timeout_seconds=bounded_int(values.get("WAVEMESH_AGENT_REQUEST_TIMEOUT_SECONDS"), 30, 5, 120),
            runtime_path=Path(values.get("WAVEMESH_AGENT_RUNTIME_PATH", str(DEFAULT_RUNTIME_PATH))),
            mtls_mode=mtls_mode,
            mtls_api_base=mtls_api_base.rstrip("/") if mtls_api_base else None,
            mtls_environment=values.get("WAVEMESH_AGENT_MTLS_ENVIRONMENT", "staging"),
            mtls_state_root=Path(
                values.get(
                    "WAVEMESH_AGENT_MTLS_STATE_ROOT",
                    "/etc/wavemesh-agent/tls",
                )
            ),
            mtls_server_ca_file=(
                Path(values["WAVEMESH_AGENT_MTLS_SERVER_CA_FILE"])
                if values.get("WAVEMESH_AGENT_MTLS_SERVER_CA_FILE")
                else None
            ),
            mtls_rotate_before_seconds=bounded_int(
                values.get("WAVEMESH_AGENT_MTLS_ROTATE_BEFORE_SECONDS"),
                6 * 60 * 60,
                15 * 60,
                3 * 24 * 60 * 60,
            ),
            mtls_retry_base_seconds=bounded_int(
                values.get("WAVEMESH_AGENT_MTLS_RETRY_BASE_SECONDS"),
                30,
                5,
                300,
            ),
            mtls_retry_max_seconds=bounded_int(
                values.get("WAVEMESH_AGENT_MTLS_RETRY_MAX_SECONDS"),
                900,
                30,
                3600,
            ),
            mtls_retry_max_attempts=bounded_int(
                values.get("WAVEMESH_AGENT_MTLS_RETRY_MAX_ATTEMPTS"),
                8,
                1,
                32,
            ),
            mtls_retry_jitter_seconds=bounded_int(
                values.get("WAVEMESH_AGENT_MTLS_RETRY_JITTER_SECONDS"),
                0,
                0,
                300,
            ),
            command_mode=command_mode,
            runtime_finding_mode=finding_mode,
            public_profiles_enabled=public_profiles == "true",
            managed_observation_manifest=(Path(values['WAVEMESH_AGENT_MANAGED_OBSERVATION_MANIFEST'])
                if values.get('WAVEMESH_AGENT_MANAGED_OBSERVATION_MANIFEST') else None),
            runtime_finding_state_root=Path(values.get("WAVEMESH_AGENT_RUNTIME_FINDINGS_STATE_ROOT", "/var/lib/wavemesh-agent/runtime-findings")),
            access_runtime_path=Path(
                values.get(
                    "WAVEMESH_AGENT_ACCESS_RUNTIME_PATH",
                    "/usr/local/lib/wavemesh-agent/access_runtime.py",
                )
            ),
            access_state_root=Path(
                values.get(
                    "WAVEMESH_AGENT_ACCESS_STATE_ROOT",
                    "/var/lib/wavemesh-agent/access",
                )
            ),
        )

    @property
    def pending_rotation_path(self) -> Path:
        return self.env_path.with_name("rotation.pending")

    def save_rotated_token(self, token: str, expires_at: datetime) -> None:
        if self.auth_mode == "mtls":
            raise AgentError("Bearer credential rotation is disabled in mTLS-only mode")
        values = read_env_file(self.env_path)
        values["WAVEMESH_AGENT_TOKEN"] = token
        values["WAVEMESH_AGENT_TOKEN_EXPIRES_AT"] = format_timestamp(expires_at)
        write_env_file(self.env_path, values)
        self.agent_token = token
        self.token_expires_at = expires_at


def subscription_edge_status(config: dict[str, Any]) -> tuple[str | None, bool]:
    """Registration is carried by the existing authenticated heartbeat.

    Until SaaS has seen a first degraded heartbeat and checked the actual
    HTTPS route, this node is not available for assignments. Never follow
    redirects and never send a real subscription identifier.
    """
    sub = (config.get("network") or {}).get("subscription") or {}
    if "edge_v1" not in sub:
        return None, True
    if (sub["edge_v1"] is not True or sub.get("backend") != "xui-native"
            or (config.get("node") or {}).get("role") not in ("entry", "standalone")):
        return None, False
    domain = str((config.get("server") or {}).get("domain", "")).lower()
    path = str(sub.get("path", ""))
    if not re.fullmatch(r"/[A-Za-z0-9_-]{10}/[A-Za-z0-9_-]{18}/", path) or not domain:
        return None, False
    key = hashlib.sha256((domain + path.rstrip("/")).encode()).hexdigest()
    proof = hashlib.sha256(("ready/" + key).encode()).hexdigest().encode("ascii")
    conn = http.client.HTTPSConnection("wmsub.duckdns.org", timeout=8)
    try:
        conn.request("GET", "/n/" + key + path + "check", headers={"User-Agent": "WaveMesh-Check"})
        response = conn.getresponse()
        return key, response.status == 200 and response.read(65) == proof
    except (OSError, http.client.HTTPException):
        return key, False
    finally:
        conn.close()


class NodeAgent:
    def __init__(self, config: AgentConfig, mtls_runtime: Any | None = None) -> None:
        self.config = config
        self.mtls_runtime = mtls_runtime
        self.last_mtls_status: dict[str, Any] = {
            "mode": "disabled",
            "state": "BEARER_ONLY",
            "retry_attempts": 0,
            "retry_at": None,
            "code": None,
        }
        self.last_health_state: dict[str, Any] = {
            "mode": "observe_only",
            "node_status": "unknown",
            "healthy_exits": 0,
            "total_exits": 0,
            "routes": [],
            "auto_routes": [],
        }
        self.runtime = read_json_file(config.runtime_path, default={})
        self.last_finding_status: dict[str, Any] = {"state": "DISABLED"}
        self.profile_cursor = 0
        self.profile_priority_access_id: str | None = None
        self.last_profile_status: dict[str, Any] = {"state": "DISABLED"}
        self.managed_observer: Any | None = None
        self.managed_observation_status = "DISABLED"

    def run(self, once: bool = False) -> None:
        # Installation/check never starts a writer. Only the existing service's
        # run lifecycle can consume an explicitly admitted observation manifest.
        if getattr(self.config,'managed_observation_manifest',None) is not None:
            try:
                from managed_observation import ManagedObserver
                self.managed_observer = ManagedObserver(self.config.managed_observation_manifest,self.config)
                self.managed_observation_status = "ACTIVE"
            except Exception:
                self.managed_observation_status = "BLOCKED_STARTUP"
                LOG.warning("Managed observation blocked; private evidence retained")
        try:
            self._run_loop(once)
        finally:
            if self.managed_observer is not None:
                self.managed_observer.interrupt()

    def _run_loop(self, once: bool = False) -> None:
        next_observation = 0.0
        while not _STOP:
            started = time.monotonic()

            try:
                self.rotate_if_due()
            except ApiError as exc:
                LOG.warning(
                    "Credential rotation failed: status=%s code=%s retryable=%s",
                    exc.status,
                    exc.code,
                    exc.retryable,
                )
            except Exception as exc:  # noqa: BLE001 - long-running service boundary
                LOG.exception("Credential rotation cycle failed: %s", exc)

            self.run_mtls_lifecycle()
            self.run_access_command_cycle()

            if time.monotonic() >= next_observation:
                try:
                    self.collect_and_send_observation()
                    next_observation = time.monotonic() + self.config.observation_seconds
                except ApiError as exc:
                    next_observation = time.monotonic() + min(60, self.config.observation_seconds)
                    LOG.warning(
                        "Health observation failed: status=%s code=TRANSPORT_UNAVAILABLE retryable=%s",
                        exc.status,
                        exc.retryable,
                    )
                except Exception:  # Raw local config/transport errors stay private.
                    self.mark_health_degraded()
                    next_observation = time.monotonic() + min(60, self.config.observation_seconds)
                    LOG.warning("Health observation cycle blocked: EVIDENCE_UNAVAILABLE")

            heartbeat_payload = self.build_heartbeat_payload()
            try:
                self.send_heartbeat(heartbeat_payload)
            except ApiError as exc:
                LOG.warning("Heartbeat failed: status=%s code=%s retryable=%s", exc.status, exc.code, exc.retryable)
            except Exception as exc:  # noqa: BLE001 - long-running service boundary
                LOG.exception("Heartbeat cycle failed: %s", exc)
            self.run_mtls_shadow_heartbeat(heartbeat_payload)
            self.run_runtime_finding_cycle()
            self.run_public_profile_cycle()

            if once:
                return
            elapsed = time.monotonic() - started
            stop_aware_sleep(max(1.0, self.config.heartbeat_seconds - elapsed))

    def mark_health_degraded(self) -> None:
        self.last_health_state = {
            **self.last_health_state,
            "node_status": "degraded",
        }

    def run_runtime_finding_cycle(self) -> None:
        if self.config.runtime_finding_mode != "observe":
            return
        if (self.config.auth_mode != "mtls" or self.mtls_runtime is None
                or self.last_mtls_status.get("state") != "SHADOW_ACTIVE"):
            self.last_finding_status = {"state": "MTLS_NOT_READY"}
            return
        try:
            if RuntimeFindingCycle is None:
                raise AgentError("Finding collector is unavailable")
            # A separate process bounds even a stalled local HTTP stream. Its
            # private journal survives a timeout; stdout/stderr never reach logs.
            completed = subprocess.run([
                "/usr/bin/python3", str(Path(__file__).with_name("runtime_findings.py")),
                "--node-id", self.config.node_id, "--tenant-id", self.config.tenant_id,
                "--state-root", str(self.config.runtime_finding_state_root),
                "--access-root", str(self.config.access_state_root), "--config", str(NODE_CONFIG_PATH),
            ], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
            if completed.returncode != 0:
                raise AgentError("Finding collection requires review")
            self.last_finding_status = RuntimeFindingCycle(
                self.config.node_id, self.config.tenant_id, self.config.runtime_finding_state_root,
                NODE_CONFIG_PATH, self.config.access_state_root,
            ).cycle(self.mtls_runtime)
        except Exception:  # Isolate optional evidence work and never log raw errors.
            self.last_finding_status = {"state": "COLLECTION_BLOCKED"}
            LOG.warning("Runtime finding cycle blocked; private state retained")

    def run_public_profile_cycle(self) -> None:
        if not self.config.public_profiles_enabled:
            return
        if (self.config.auth_mode != "mtls" or self.mtls_runtime is None
                or self.last_mtls_status.get("state") != "SHADOW_ACTIVE"):
            self.last_profile_status = {"state": "MTLS_NOT_READY"}
            return
        try:
            with tempfile.TemporaryDirectory(prefix=".public-profile.", dir=self.config.env_path.parent) as directory:
                os.chmod(directory, 0o700)
                output = Path(directory) / "profile.json"
                args = ["/usr/bin/python3", str(Path(__file__).with_name("placement_profiles.py")),
                    "--config", str(NODE_CONFIG_PATH), "--access-root", str(self.config.access_state_root),
                    "--node-id", self.config.node_id, "--tenant-id", self.config.tenant_id,
                    "--node-version", str(self.config.observed_version), "--cursor", str(self.profile_cursor), "--output", str(output)]
                if self.profile_priority_access_id:
                    args += ["--priority-access-id", self.profile_priority_access_id]
                completed = subprocess.run(args, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
                if completed.returncode != 0:
                    raise AgentError("Private profile collection is unavailable")
                from runtime_findings import read_json
                result = read_json(output)
                if (set(result) != {"cursor", "profile"} or type(result["cursor"]) is not int
                        or not 0 <= result["cursor"] <= 2147483647):
                    raise AgentError("Private profile result is invalid")
                self.profile_cursor = result["cursor"]
                profile = result["profile"]
                if profile is None:
                    self.profile_priority_access_id = None
                    self.last_profile_status = {"state": "IDLE"}
                    return
                if (not isinstance(profile, dict) or profile.get("schema_version") != 1
                        or profile.get("node_version") != self.config.observed_version
                        or not isinstance(profile.get("access_id"), str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", profile["access_id"])
                        or not isinstance(profile.get("placement_id"), str) or not re.fullmatch(r"(?:legacy:)?[A-Za-z0-9_-]{1,128}", profile["placement_id"])):
                    raise AgentError("Private profile scope is invalid")
                path = (f"internal/v1/nodes/{self.config.node_id}/accesses/{profile['access_id']}/"
                        f"placements/{profile['placement_id']}/public-profile")
                receipt = self.mtls_runtime.api_json("POST", path, profile, expected=(200,))
                if receipt.get("accepted") is not True or not re.fullmatch(r"[a-f0-9]{64}", str(receipt.get("profile_hash", ""))):
                    raise AgentError("Profile acknowledgement is invalid")
                self.profile_priority_access_id = None
                self.last_profile_status = {"state": "CONFIGURATION_REPORTED"}
        except Exception:
            # Credentials, arbitrary exception text and native output never enter
            # health/runtime logs. Optional evidence cannot fail access execution.
            self.last_profile_status = {"state": "COLLECTION_BLOCKED"}
            LOG.warning("Public profile observation blocked")

    def run_mtls_lifecycle(self) -> None:
        if self.mtls_runtime is None:
            return
        try:
            status = self.mtls_runtime.lifecycle_cycle(AGENT_VERSION)
            self._record_mtls_status(status.capability())
        except Exception as exc:  # noqa: BLE001 - network loop isolation
            self._record_mtls_status(
                {
                    "mode": "shadow",
                    "state": "BLOCKED",
                    "retry_attempts": 0,
                    "retry_at": None,
                    "code": safe_error_code(type(exc).__name__),
                }
            )

    def run_mtls_shadow_heartbeat(self, payload: dict[str, Any]) -> None:
        if self.config.auth_mode != "bearer" or self.mtls_runtime is None:
            return
        try:
            status = self.mtls_runtime.shadow_heartbeat(payload)
            self._record_mtls_status(status.capability())
        except Exception as exc:  # noqa: BLE001 - bearer compatibility isolation
            self._record_mtls_status(
                {
                    "mode": "shadow",
                    "state": "BLOCKED",
                    "retry_attempts": 0,
                    "retry_at": None,
                    "code": safe_error_code(type(exc).__name__),
                }
            )

    def run_access_command_cycle(self) -> None:
        if self.config.command_mode != "access":
            return
        if self.mtls_runtime is None or self.last_mtls_status.get("state") != "SHADOW_ACTIVE":
            return
        command: dict[str, Any] | None = None
        try:
            command = self.mtls_runtime.api_json(
                "GET",
                f"internal/v1/nodes/{self.config.node_id}/commands/next",
                None,
                expected=(200, 204),
            )
            if not command:
                return
            command_id, attempt, command_type, payload = validate_access_command(
                command, self.config.node_id, self.config.tenant_id
            )
            if payload.get("schema_version") in {2, 3} and not self.placement_runtime_ready(payload["schema_version"]):
                raise AgentError("Placement runtime is not installed")
            self.mtls_runtime.api_json(
                "POST",
                f"internal/v1/nodes/{self.config.node_id}/commands/{command_id}/started",
                {"attempt": attempt} if payload.get("schema_version") in {2, 3} else {},
                expected=(204,),
            )
            material = self.execute_access_runtime(command_type, payload)
            material_path = (
                f"internal/v1/nodes/{self.config.node_id}/accesses/{payload['access_id']}/placements/{payload['placement_id']}/materialize"
                if payload.get("schema_version") in {2, 3} else
                f"internal/v1/nodes/{self.config.node_id}/replacements/{payload['replacement_id']}/materialize"
                if command_type == "access.prepare_replacement" else
                f"internal/v1/nodes/{self.config.node_id}/accesses/{payload['access_id']}/materialize"
            )
            self.mtls_runtime.api_json(
                "POST", material_path,
                material,
                expected=(200,),
            )
            if command_type == "access.replace_credential":
                self.cleanup_replaced_access_runtime(payload)
            self.mtls_runtime.api_json(
                "POST",
                f"internal/v1/nodes/{self.config.node_id}/commands/{command_id}/result",
                {
                    "status": "succeeded",
                    "attempt": attempt,
                    "observed_version": payload["desired_version"],
                    "redacted_result": (
                        {"replacement_prepared": True}
                        if command_type == "access.prepare_replacement"
                        else {"access_materialized": True}
                    ),
                    "completed_at": format_timestamp(datetime.now(timezone.utc)),
                },
                expected=(204,),
            )
            if payload.get("schema_version") in {2, 3}:
                self.profile_priority_access_id = payload["access_id"]
            LOG.info("Access command completed: type=%s", command_type)
        except Exception as exc:  # noqa: BLE001 - isolate command work from health loop
            LOG.warning("Access provisioning command failed: code=%s", safe_error_code(type(exc).__name__))
            if command:
                self.report_access_command_failure(command, safe_error_code(type(exc).__name__))

    def execute_access_runtime(
        self,
        command_type: str,
        payload: dict[str, Any],
        *, scoped_deadline=None, initial_owner=None,
    ) -> dict[str, Any]:
        if initial_owner is not None:
            from one_access_owner import InitialOwner
            if type(initial_owner) is not InitialOwner or scoped_deadline is None:
                raise AgentError("Initial command owner is unverified")
            return initial_owner.run(self, command_type, payload, scoped_deadline)
        if scoped_deadline is not None and payload.get("schema_version") == 3 and payload.get("enabled") is True:
            return self._execute_scoped_enable_runtime(command_type, payload, scoped_deadline=scoped_deadline)
        operation = None
        if scoped_deadline is not None:
            from scoped_deadline import ScopedDeadline, DeadlineStop
            if not isinstance(scoped_deadline, ScopedDeadline) or scoped_deadline.command_id != payload.get("command_id"):
                raise DeadlineStop("DEADLINE_RUNTIME_BINDING")
            scoped_deadline.assert_runtime_payload(payload)
            operation = scoped_deadline.slice(90)
        if not self.config.access_runtime_path.is_file():
            raise AgentError("Access runtime is not installed")
        if payload.get("schema_version") == 3 and not self.placement_runtime_ready(3):
            raise AgentError("Budgeted access runtime protocol is unsupported")
        work_root = self.config.env_path.parent
        work_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".access-command.", dir=work_root) as directory:
            os.chmod(directory, 0o700)
            request_path = Path(directory) / "request.json"
            output_path = Path(directory) / "material.json"
            challenge = None
            if operation is not None and payload.get("schema_version") == 3 and payload.get("enabled") is True:
                challenge = {"nonce": secrets.token_hex(16), "command_id": scoped_deadline.command_id}
                write_json_file(Path(directory) / "sync.json", challenge)
            write_json_file(
                request_path,
                {**payload, "operation": command_type},
            )
            try:
                completed = subprocess.run(
                    [
                        "/usr/bin/python3",
                        str(self.config.access_runtime_path),
                        "--request",
                        str(request_path),
                        "--state-root",
                        str(self.config.access_state_root),
                        "--output",
                        str(output_path),
                        *(["--require-local-vless-sync"] if challenge is not None else []),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=90 if operation is None else operation.timeout(),
                    env={**os.environ, "LC_ALL": "C.UTF-8"},
                )
                if operation is not None: operation.confirm()
                if completed.returncode != 0 or not output_path.is_file():
                    raise AgentError("Access runtime failed")
                material = read_json_file(output_path, default={})
                if challenge is not None:
                    if (not isinstance(material, dict) or set(material) != {"sync", "material"}
                            or material["sync"] != challenge or not isinstance(material["material"], dict)):
                        raise AgentError("Live sync confirmation unavailable")
                    material = material["material"]
                if payload.get("schema_version") in {2, 3}:
                    validate_placement_material(material, payload)
                else:
                    validate_access_material(material, payload["desired_version"])
                if operation is not None: operation.confirm()
                return material
            except Exception:
                if scoped_deadline is not None: scoped_deadline.mark_unknown()
                raise

    def _execute_scoped_enable_runtime(self, command_type, payload, *, scoped_deadline):
        """Dedicated positive CLI, no fallback to the ordinary subprocess path."""
        from scoped_deadline import ScopedDeadline, DeadlineStop
        from access_runtime import strict_object
        from scoped_enable_completion import PrivateRuntimeDirectory
        deadline = scoped_deadline
        process = None
        try:
            if not isinstance(deadline, ScopedDeadline) or deadline.command_id != payload.get("command_id"):
                raise DeadlineStop("DEADLINE_RUNTIME_BINDING")
            deadline.assert_runtime_payload(payload)
            original_claim = (deadline._root, deadline._end, deadline.lease_wire_sha256, os.getpid())
            def require_original_claim():
                if (deadline._root is not original_claim[0] or deadline._end != original_claim[1]
                        or deadline.lease_wire_sha256 != original_claim[2] or os.getpid() != original_claim[3]):
                    raise DeadlineStop("SCOPED_ENABLE_ORIGINAL_CHILD_LOST")
                deadline.assert_runtime_payload(payload)
                deadline.check()
            if getattr(self, "_scoped_enable_pending", None) or getattr(self, "_scoped_enable_completion", None):
                raise DeadlineStop("SCOPED_ENABLE_PRIOR_OWNER_PENDING")
            if (not self.config.access_runtime_path.is_file() or not self.placement_runtime_ready(3)
                    or os.name != "posix"):
                raise DeadlineStop("SCOPED_ENABLE_PROCESS_BACKEND_REQUIRED")
            operation = deadline.slice(90)
            config_before = read_json_file(NODE_CONFIG_PATH, default={})
            deadline.check()
            work_root = self.config.env_path.parent
            work_root.mkdir(parents=True, exist_ok=True)
            # Keep directory/process references on every uncertain exit. Deleting
            # an unknown child's input/output is not resource reconciliation.
            directory = PrivateRuntimeDirectory(work_root)
            pending = {"directory": directory, "process": None, "child": deadline,
                       "lease": deadline.lease_wire_sha256, "end": deadline._end}
            self._scoped_enable_pending = pending
            os.chmod(directory.name, 0o700)
            request_path = Path(directory.name) / "request.json"
            output_path = Path(directory.name) / "material.json"
            challenge = {"nonce": secrets.token_hex(16), "command_id": deadline.command_id}
            write_json_file(request_path.with_name("sync.json"), challenge)
            write_json_file(request_path, {**payload, "operation": command_type})
            require_original_claim()
            operation.timeout()
            process = subprocess.Popen([
                "/usr/bin/python3", str(self.config.access_runtime_path), "--request", str(request_path),
                "--state-root", str(self.config.access_state_root), "--output", str(output_path),
                "--require-local-vless-sync"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, start_new_session=True, close_fds=True,
                env={**os.environ, "LC_ALL": "C.UTF-8"})
            pending["process"] = process
            # One own group and one exact child. A timeout neither proves process
            # cancellation nor authorizes a second launch; references stay held.
            process.communicate(timeout=operation.timeout())
            require_original_claim()
            process.wait(timeout=operation.timeout())
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None:
                    stream.close()
            operation.confirm()
            require_original_claim()
            if process.returncode != 0 or not output_path.is_file():
                raise DeadlineStop("SCOPED_ENABLE_CLI_OUTCOME_UNKNOWN")
            with output_path.open(encoding="utf8") as source:
                envelope = json.load(source, object_pairs_hook=strict_object)
            config_after = read_json_file(NODE_CONFIG_PATH, default={})
            require_original_claim()
            material, completion = self._complete_scoped_enable_runtime(command_type, payload, envelope,
                scoped_deadline=deadline, challenge=challenge, process=process,
                config_before=config_before, config_after=config_after)
            operation.confirm()
            directory.cleanup()
            deadline.check()
            self._scoped_enable_completion = completion
            self._scoped_enable_pending = None
            return material
        except BaseException:
            if isinstance(deadline, ScopedDeadline):
                deadline.mark_unknown()
            raise

    def _complete_scoped_enable_runtime(self, command_type, payload, envelope, *, scoped_deadline,
                                       challenge, process, config_before, config_after):
        from scoped_enable_completion import complete_scoped_enable_runtime
        material, completion = complete_scoped_enable_runtime(command_type, payload, envelope,
            scoped_deadline=scoped_deadline, challenge=challenge, process=process,
            config_before=config_before, config_after=config_after)
        validate_placement_material(material, payload)
        completion.require(scoped_deadline, payload, material)
        return material, completion

    def require_scoped_enable_handback(self, payload, material, *, scoped_deadline):
        """No release inferred from CLI success or the final #265 observation."""
        from scoped_deadline import DeadlineStop
        from scoped_enable_completion import ScopedEnableCompletion
        completion = getattr(self, "_scoped_enable_completion", None)
        try:
            if type(completion) is not ScopedEnableCompletion or getattr(self, "_scoped_enable_pending", None):
                raise DeadlineStop("SCOPED_ENABLE_COMPLETION_REQUIRED")
            completion.require(scoped_deadline, payload, material)
            # No current producer binds this observation to retained phase-owner
            # custody and excludes external writers through the acceptance point.
            # Keep the proof/claim for reconciliation; never clear old custody.
            raise DeadlineStop("SCOPED_RUNTIME_RESOURCE_HANDBACK_REQUIRED")
        except BaseException:
            scoped_deadline.mark_unknown()
            raise

    def cleanup_replaced_access_runtime(self, payload: dict[str, Any]) -> None:
        work_root = self.config.env_path.parent
        work_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".access-cleanup.", dir=work_root) as directory:
            os.chmod(directory, 0o700)
            request_path = Path(directory) / "request.json"
            write_json_file(request_path, payload)
            completed = subprocess.run(
                [
                    "/usr/bin/python3",
                    str(self.config.access_runtime_path),
                    "--request",
                    str(request_path),
                    "--state-root",
                    str(self.config.access_state_root),
                    "--cleanup-previous",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=90,
                env={**os.environ, "LC_ALL": "C.UTF-8"},
            )
            if completed.returncode != 0:
                raise AgentError("Replaced access cleanup failed")

    def report_access_command_failure(self, command: dict[str, Any], code: str) -> None:
        try:
            command_id = safe_id(command.get("command_id"), "command_id")
            attempt = safe_int(command.get("attempt"), 1, 1_000_000)
            payload = command.get("payload") if isinstance(command.get("payload"), dict) else {}
            desired_version = safe_int(payload.get("desired_version"), 1, 2_147_483_647)
            self.mtls_runtime.api_json(
                "POST",
                f"internal/v1/nodes/{self.config.node_id}/commands/{command_id}/result",
                {
                    "status": "retryable_failed",
                    "attempt": attempt,
                    "observed_version": desired_version,
                    "error_code": code,
                    "redacted_result": {"access_materialized": False},
                    "completed_at": format_timestamp(datetime.now(timezone.utc)),
                },
                expected=(204,),
            )
        except Exception:  # noqa: BLE001 - the next lease expiry remains the recovery path
            LOG.warning("Could not report access command failure")

    def _record_mtls_status(self, status: dict[str, Any], *, scoped_deadline=None) -> None:
        if scoped_deadline is not None:
            scoped_deadline.check()
            if getattr(scoped_deadline._root, "_initial_identity", None) is not None:
                from scoped_observation import require_ledger
                return require_ledger(self, scoped_deadline, "HEARTBEAT").status(status)
            scoped_deadline.mark_unknown()
            from scoped_deadline import DeadlineStop
            raise DeadlineStop("DEADLINE_HEARTBEAT_STATUS_JOURNAL_REQUIRED")
        assert_redacted(status)
        if status == self.last_mtls_status:
            return
        self.last_mtls_status = dict(status)
        LOG.info(
            "mTLS state changed: state=%s retry_attempts=%s code=%s",
            safe_text(status.get("state"), 32),
            safe_int(status.get("retry_attempts"), 0, 32),
            safe_text(status.get("code"), 96) or "none",
        )

    def _bearer_expiry(self) -> datetime:
        if self.config.token_expires_at is None:
            raise AgentError("Bearer token expiry is unavailable")
        return self.config.token_expires_at

    def rotation_schedule_jitter_seconds(self) -> int:
        return deterministic_jitter_seconds(
            self.config.node_id,
            self._bearer_expiry(),
            self.config.rotation_jitter_seconds,
            namespace="rotation-schedule",
        )

    def rotation_due_at(self) -> datetime:
        return self._bearer_expiry() - timedelta(seconds=self.config.rotate_before_seconds) + timedelta(
            seconds=self.rotation_schedule_jitter_seconds()
        )

    def rotation_is_due(self, now: datetime) -> bool:
        if self.config.auth_mode == "mtls":
            return False
        if self.config.pending_rotation_path.is_file():
            return True
        return now >= self.rotation_due_at()

    def rotate_if_due(self) -> None:
        if self.config.auth_mode == "mtls":
            return
        now = datetime.now(timezone.utc)
        self.record_rotation_schedule()
        if not self.rotation_is_due(now):
            return

        retry_at = self.rotation_retry_at()
        if retry_at and now < retry_at:
            return

        replacement = self.load_or_create_pending_replacement()
        try:
            response = self.api_json(
                "POST",
                f"internal/v1/nodes/{self.config.node_id}/credentials/rotate",
                {
                    "next_token_hash": token_hash(replacement),
                    "agent_version": AGENT_VERSION,
                },
                expected=(201,),
            )
        except ApiError as exc:
            if exc.code == "NODE_CREDENTIAL_ROTATION_NOT_DUE":
                self.schedule_rotation_retry(now, exc.code, True)
                return
            if exc.code in {
                "NODE_CREDENTIAL_HASH_CONFLICT",
                "NODE_CREDENTIAL_REUSE_FORBIDDEN",
                "NODE_CREDENTIAL_NOT_ACTIVE",
            }:
                self.clear_pending_replacement()
            self.schedule_rotation_retry(now, exc.code, exc.retryable)
            raise
        except Exception as exc:  # noqa: BLE001 - retry boundary
            self.schedule_rotation_retry(now, type(exc).__name__, True)
            raise

        expires_at = parse_timestamp(require_string(response, "expires_at"))
        self.config.save_rotated_token(replacement, expires_at)
        self.clear_pending_replacement()
        self.clear_rotation_retry_state()
        self.record_rotation_schedule()
        LOG.info("Node credential rotated; expires_at=%s", format_timestamp(expires_at))

    def record_rotation_schedule(self) -> None:
        if self.config.auth_mode == "mtls":
            return
        expires_at_value = self._bearer_expiry()
        expires_at = format_timestamp(expires_at_value)
        due_at = format_timestamp(self.rotation_due_at())
        jitter = self.rotation_schedule_jitter_seconds()
        changed = any(
            (
                self.runtime.get("rotation_credential_expires_at") != expires_at,
                self.runtime.get("rotation_due_at") != due_at,
                self.runtime.get("rotation_jitter_seconds") != jitter,
            )
        )
        if not changed:
            return
        self.runtime["rotation_credential_expires_at"] = expires_at
        self.runtime["rotation_due_at"] = due_at
        self.runtime["rotation_jitter_seconds"] = jitter
        write_json_file(self.config.runtime_path, self.runtime)

    def rotation_retry_at(self) -> datetime | None:
        if self.config.auth_mode == "mtls":
            return None
        current_expiry = format_timestamp(self._bearer_expiry())
        if self.runtime.get("rotation_retry_credential_expires_at") != current_expiry:
            self.clear_rotation_retry_state()
            return None
        raw = self.runtime.get("rotation_retry_at")
        if not isinstance(raw, str):
            return None
        try:
            return parse_timestamp(raw)
        except (AgentError, ValueError):
            self.clear_rotation_retry_state()
            return None

    def schedule_rotation_retry(self, now: datetime, code: str, retryable: bool) -> None:
        if self.config.auth_mode == "mtls":
            raise AgentError("Bearer rotation retry is disabled in mTLS-only mode")
        expires_at = self._bearer_expiry()
        current_expiry = format_timestamp(expires_at)
        previous_attempts = 0
        if self.runtime.get("rotation_retry_credential_expires_at") == current_expiry:
            previous_attempts = safe_int(self.runtime.get("rotation_retry_attempts"), 0, 1_000_000)
        attempts = previous_attempts + 1
        if retryable:
            delay = rotation_backoff_seconds(
                self.config.rotation_retry_base_seconds,
                self.config.rotation_retry_max_seconds,
                attempts,
                self.config.node_id,
                expires_at,
            )
        else:
            delay = self.config.rotation_retry_max_seconds
        retry_at = now + timedelta(seconds=delay)
        self.runtime.update(
            {
                "rotation_retry_attempts": attempts,
                "rotation_retry_at": format_timestamp(retry_at),
                "rotation_retry_credential_expires_at": current_expiry,
                "rotation_retry_code": safe_text(code, 96),
                "rotation_retryable": bool(retryable),
            }
        )
        write_json_file(self.config.runtime_path, self.runtime)
        LOG.info(
            "Credential rotation retry scheduled: attempts=%s delay_seconds=%s retryable=%s",
            attempts,
            delay,
            retryable,
        )

    def clear_rotation_retry_state(self) -> None:
        changed = False
        for key in ROTATION_RETRY_KEYS:
            if key in self.runtime:
                del self.runtime[key]
                changed = True
        if changed:
            write_json_file(self.config.runtime_path, self.runtime)

    def load_or_create_pending_replacement(self) -> str:
        if self.config.auth_mode == "mtls":
            raise AgentError("Bearer replacement is disabled in mTLS-only mode")
        path = self.config.pending_rotation_path
        if path.is_file():
            values = read_env_file(path)
            pending = values.get("WAVEMESH_PENDING_AGENT_TOKEN", "")
            if not valid_token(pending):
                raise AgentError("Pending rotation token has an invalid format")
            return pending

        pending = generate_token()
        write_env_file(path, {"WAVEMESH_PENDING_AGENT_TOKEN": pending})
        return pending

    def clear_pending_replacement(self) -> None:
        try:
            self.config.pending_rotation_path.unlink()
        except FileNotFoundError:
            pass

    def collect_and_send_observation(self, *, one_access_probe=None, scoped_deadline=None) -> None:
        ledger = None
        timing = {}
        if scoped_deadline is not None:
            from scoped_deadline import ScopedDeadline, DeadlineStop
            if not isinstance(scoped_deadline,ScopedDeadline): raise DeadlineStop("DEADLINE_AUTHORITY_REQUIRED")
            scoped_deadline.check()
            if getattr(scoped_deadline._root, "_initial_identity", None) is None:
                scoped_deadline.mark_unknown()
                raise DeadlineStop("DEADLINE_HEALTH_FILES_JOURNAL_REQUIRED")
            from scoped_observation import require_ledger
            ledger = require_ledger(self, scoped_deadline, "OBSERVATION")
            config = ledger.begin(one_access_probe)
            timing = {"scoped_deadline": scoped_deadline}
        else:
            if hasattr(self, "_scoped_probe_owner") or "scoped_probe_pending" in getattr(self, "runtime", {}):
                raise AgentError("Scoped probe reconciliation required")
            config = read_json_file(NODE_CONFIG_PATH, default={})
        if (config.get("node") or {}).get("role") == "exit":
            route_health = run_json_command(["wavemesh", "diagnostics", "--json"], timeout=90)
            auto_health = {}
        else:
            route_health = run_json_command(["wavemesh", "cascade", "health", "--json"], timeout=90, **timing)
            if ledger is not None:
                ledger.read()
            auto_health = run_json_command(["wavemesh", "cascade", "auto", "health", "--json"], timeout=90, **timing)
        state = build_observation_state(route_health, auto_health)
        if one_access_probe is not None:
            # Trusted in-process opt-in adapter only; no env/header/body flag.
            if ledger is not None:
                ledger.read()
            scoped = one_access_probe(config)
            if (not isinstance(scoped, dict) or set(scoped) != {"healthy_exits", "total_exits", "node_status"}
                    or type(scoped["total_exits"]) is not int or scoped["total_exits"] != 2
                    or type(scoped["healthy_exits"]) is not int or not 0 <= scoped["healthy_exits"] <= 2
                    or scoped["node_status"] != ("healthy" if scoped["healthy_exits"] == 2 else "unhealthy")):
                raise AgentError("Scoped Exit observation is not verified")
            if state.get("node_status") != "healthy":
                scoped["node_status"] = state["node_status"]
            state.update(scoped)
        if (self.config.auth_mode == "mtls" and self.mtls_runtime is not None
                and self.last_mtls_status.get("state") == "SHADOW_ACTIVE"):
            prepared = negative_prepared_route_state(config)
            if prepared is not None:
                state.update(prepared)
        assert_redacted(state)
        if ledger is not None:
            return ledger.observe(state)
        self.last_health_state = state

        # The SaaS consumer replaces the complete Node.observedState. Keep a
        # single full-health stream; a partial prepared-only POST loses health.
        state_hash = observation_digest(state)
        pending = self.runtime.get("pending_health_observation")
        scope = {"node_id": self.config.node_id, "tenant_id": self.config.tenant_id}
        if pending is not None and self.runtime.get("pending_health_observation_scope") != scope:
            raise AgentError("Health observation scope is unavailable")
        if pending is None:
            if (self.runtime.get("last_observation_hash") == state_hash
                    and self.runtime.get("last_observation_version") == self.config.observed_version
                    and self.runtime.get("last_observation_scope") == scope):
                return
            identity = health_observation_identity(scope, self.config.observed_version, state_hash)
            pending = {
                "type": f"node.health.{identity[:16]}",
                "schema_version": 1,
                "observed_version": self.config.observed_version,
                "state": state,
                "observed_at": format_timestamp(datetime.now(timezone.utc)),
            }
            self.runtime["pending_health_observation"] = pending
            self.runtime["pending_health_observation_scope"] = scope
            self.runtime["pending_health_observation_key"] = f"node-health-{self.config.node_id}-{identity[:32]}"
        validate_health_observation(pending, scope)
        key = self.runtime.get("pending_health_observation_key")
        if not isinstance(key, str) or not re.fullmatch(r"node-health-"+re.escape(self.config.node_id)+r"-[a-f0-9]{32}", key):
            raise AgentError("Health observation identity is unavailable")
        if pending["observed_version"] > self.config.observed_version:
            raise AgentError("Health observation version is unavailable")
        if "prepared_eu_paths" in pending["state"] and not (
                self.config.auth_mode == "mtls" and self.mtls_runtime is not None
                and self.last_mtls_status.get("state") == "SHADOW_ACTIVE"):
            raise AgentError("Prepared observation authentication is unavailable")
        pending_hash = observation_digest(pending["state"])
        # Persist before every attempt, including a retry after a local write
        # failure. A lost reply retains the exact original body and timestamp.
        write_json_file(self.config.runtime_path, self.runtime)
        try:
            self.api_json(
                "POST", f"internal/v1/nodes/{self.config.node_id}/observations", pending,
                expected=(202,), headers={"Idempotency-Key": key},
            )
        except Exception as exc:
            authenticated_error = isinstance(exc, ApiError) or (MtlsApiError is not None and isinstance(exc, MtlsApiError))
            if not (authenticated_error and exc.status == 409 and exc.code == "STALE_OBSERVED_VERSION"
                    and exc.retryable is False and self.config.observed_version > pending["observed_version"]):
                raise
            resolved = dict(self.runtime)
            # One bounded resolved receipt, not another queue. The first lost
            # dispatch may have been accepted; the stale reply proves only that
            # this retry was refused before effects at the old Node version.
            resolved["last_superseded_health_observation"] = {
                "envelope": pending, "scope": scope, "idempotency_key": key,
                "configured_version": self.config.observed_version,
                "response": {"status": 409, "code": "STALE_OBSERVED_VERSION"},
                "prior_dispatch_outcome": "UNKNOWN_OR_ACCEPTED",
                "resolved_at": format_timestamp(datetime.now(timezone.utc)),
            }
            for name in ("pending_health_observation", "pending_health_observation_scope", "pending_health_observation_key"):
                resolved.pop(name, None)
            write_json_file(self.config.runtime_path, resolved)
            self.runtime = resolved
            return  # The next existing periodic cycle collects current health.
        accepted = dict(self.runtime)
        accepted["last_observation_hash"] = pending_hash
        accepted["last_observation_at"] = pending["observed_at"]
        accepted["last_observation_version"] = pending["observed_version"]
        accepted["last_observation_scope"] = scope
        for name in ("pending_health_observation", "pending_health_observation_scope", "pending_health_observation_key"):
            accepted.pop(name, None)
        write_json_file(self.config.runtime_path, accepted)
        self.runtime = accepted
        LOG.info(
            "Health observation accepted: node_status=%s healthy_exits=%s/%s",
            pending["state"].get("node_status"),
            pending["state"].get("healthy_exits"),
            pending["state"].get("total_exits"),
        )

    def build_heartbeat_payload(self, *, scoped_executor=None, scoped_deadline=None) -> dict[str, Any]:
        ledger = None
        timing = {}
        if scoped_deadline is not None:
            scoped_deadline.check()
            if getattr(scoped_deadline._root, "_initial_identity", None) is None:
                scoped_deadline.mark_unknown()
                from scoped_deadline import DeadlineStop
                raise DeadlineStop("DEADLINE_HEARTBEAT_FILES_REQUIRED")
            from scoped_observation import require_ledger
            ledger = require_ledger(self, scoped_deadline, "HEARTBEAT")
            timing = {"scoped_deadline": scoped_deadline}
        state = self.last_health_state
        node_status = str(state.get("node_status", "unknown"))
        status = "active" if node_status == "healthy" else "degraded"
        config = ledger.heartbeat_config(scoped_executor) if ledger is not None else read_json_file(NODE_CONFIG_PATH, default={})
        builder_version = str((config.get("builder") or {}).get("version") or "unknown")
        node_role = str((config.get("node") or {}).get("role") or "unknown")
        command_ready = (
            self.config.command_mode == "access"
            and self.last_mtls_status.get("state") == "SHADOW_ACTIVE"
        )
        installed_runtime = command_ready
        if scoped_executor is not None:
            # Explicit trusted local invocation only; never from an environment,
            # command payload or ordinary Agent heartbeat.
            from one_access import OneAccessExecutor
            if not isinstance(scoped_executor, OneAccessExecutor):
                raise AgentError("Scoped heartbeat context is unavailable")
            scoped_executor.confirm_heartbeat_scope(self, config)
            installed_runtime = True
        capabilities = {
            "mode": "access_lifecycle" if self.config.command_mode == "access" else "observe_only",
            "auth_mode": self.config.auth_mode,
            "command_polling": command_ready,
            "command_execution": command_ready,
            "access_lifecycle": command_ready,
            "access_entitlements_v2": command_ready,
            "access_placements_v2": installed_runtime and self.placement_runtime_ready(**timing),
            "access_quota_v3": installed_runtime and self.placement_runtime_ready(3, **timing),
            "access_replacement_prepare_v1": command_ready,
            "node_role": node_role,
            "cascade_routes_total": len(state.get("routes") or []),
            "auto_routes_total": len(state.get("auto_routes") or []),
            "healthy_exits": int(state.get("healthy_exits") or 0),
            "total_exits": int(state.get("total_exits") or 0),
            "mtls_shadow": self.last_mtls_status,
            "runtime_findings": {"mode": self.config.runtime_finding_mode, **self.last_finding_status},
        }
        if has_prepared_routes(config):
            # A saved receipt, template, heartbeat or matching PID cannot
            # manufacture the unavailable stock full-execution guarantee.
            capabilities["prepared_eu_paths_v1"] = False
        if ledger is not None and "edge_v1" in ((config.get("network") or {}).get("subscription") or {}):
            raise AgentError("Scoped heartbeat cannot perform an external edge check")
        route_key, edge_ready = subscription_edge_status(config)
        if route_key:
            capabilities["subscription_edge_v1"] = route_key
            capabilities["subscription_edge_ready"] = edge_ready
        if not edge_ready:
            status = "degraded"
        assert_redacted(capabilities)
        body = {
            "agent_version": AGENT_VERSION,
            "builder_version": builder_version,
            "observed_version": self.config.observed_version,
            "status": status,
            "capabilities": capabilities,
            "sent_at": format_timestamp(datetime.now(timezone.utc)),
        }
        if ledger is not None:
            ledger.remember(body)
        return body

    def placement_runtime_ready(self, schema: int = 2, *, scoped_deadline=None) -> bool:
        """Read-only installed-runtime probe, cached by actual artifact bytes."""
        try:
            path = self.config.access_runtime_path
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            cached = getattr(self, "_placement_runtime_probe", None)
            if cached is not None and cached[0] == digest:
                result = cached[1]
            else:
                timing = {} if scoped_deadline is None else {"scoped_deadline": scoped_deadline}
                result = run_json_command(["/usr/bin/python3", str(path), "--capabilities"], timeout=10, **timing)
                self._placement_runtime_probe = (digest, result)
            v2 = {"access_command_schemas": [1, 2], "placement_fence": 3, "disable_absent": True, "unknown_effect_barrier": 1}
            v3 = {"access_command_schemas": [1, 2, 3], "placement_fence": 5, "disable_absent": True,
                  "unknown_effect_barrier": 1, "traffic_budget": 1, "counter_observations": 1,
                  "quota_protocol_version": 2}
            return schema == 2 and result in (v2, v3) or schema == 3 and result == v3
        except Exception:
            return False

    def send_heartbeat(self, payload: dict[str, Any] | None = None, *, scoped_deadline=None) -> None:
        if scoped_deadline is None and (hasattr(self, "_scoped_probe_owner")
                                        or "scoped_probe_pending" in getattr(self, "runtime", {})):
            raise AgentError("Scoped probe reconciliation required")
        if scoped_deadline is not None:
            scoped_deadline.check()
            if type(payload) is not dict or not payload or getattr(self,"managed_observer",None) is not None:
                scoped_deadline.mark_unknown()
                from scoped_deadline import DeadlineStop
                raise DeadlineStop("DEADLINE_HEARTBEAT_OBSERVER_OR_PAYLOAD_REQUIRED")
            if hasattr(scoped_deadline._root, "_initial_identity"):
                from scoped_observation import require_ledger
                return require_ledger(self, scoped_deadline, "HEARTBEAT").heartbeat(payload)
        body=payload or self.build_heartbeat_payload()
        observer=getattr(self,'managed_observer',None)
        attempt=None
        if observer is not None:
            try:
                attempt=observer.begin(request_sent_at=body.get('sent_at'))
            except Exception:
                try:observer.block('LOCAL_PROBE_FAILED')
                except Exception:pass
                self.managed_observation_status="BLOCKED_RETAINED"
        receipts=[]
        succeeded=False
        try:
            observation={"heartbeat_receipt":receipts.append} if attempt is not None else {}
            if scoped_deadline is not None: observation["scoped_deadline"]=scoped_deadline
            self.api_json("POST",f"internal/v1/nodes/{self.config.node_id}/heartbeat",body,expected=(204,),**observation)
            if scoped_deadline is not None: scoped_deadline.check()
            succeeded=True
        except BaseException:
            if scoped_deadline is not None: scoped_deadline.mark_unknown()
            raise
        finally:
            if attempt is not None:
                # The callback only buffers validated metadata. Disk work occurs
                # after the actual existing request and runtime state transition.
                try:
                    status=self.mtls_runtime.status().capability() if self.mtls_runtime is not None else {}
                    observer.finish(attempt,transport_succeeded=succeeded,request_sent_at=body.get('sent_at'),
                        receipt=receipts[0] if len(receipts)==1 else None,mtls_status=status,health=self.last_health_state)
                    self.managed_observation_status=observer.status
                except Exception:
                    # Observation cannot turn a committed heartbeat into a retry.
                    try:observer.block('JOURNAL_UNCERTAIN')
                    except Exception:pass
                    self.managed_observation_status="BLOCKED_RETAINED"

    def api_json(
        self,
        method: str,
        path: str,
        payload: dict[str, Any],
        expected: tuple[int, ...],
        headers: dict[str, str] | None = None,
        *,
        heartbeat_receipt: Any | None = None,
        scoped_deadline=None,
    ) -> dict[str, Any]:
        if scoped_deadline is not None:
            from scoped_deadline import ScopedDeadline, DeadlineStop
            if not isinstance(scoped_deadline,ScopedDeadline): raise DeadlineStop("DEADLINE_AUTHORITY_REQUIRED")
            try:
                scoped_deadline.check()
                if self.config.auth_mode!="mtls" or self.mtls_runtime is None:
                    raise DeadlineStop("DEADLINE_MTLS_IDENTITY_REQUIRED")
                observation={} if heartbeat_receipt is None else {"heartbeat_receipt":heartbeat_receipt}
                result=self.mtls_runtime.api_json(method,path,payload,expected=expected,headers=headers,
                    scoped_deadline=scoped_deadline,**observation)
                scoped_deadline.check()
                return result
            except BaseException:
                scoped_deadline.mark_unknown()
                raise DeadlineStop("DEADLINE_API_UNKNOWN_NO_REPLAY") from None
        if self.config.auth_mode in {"bootstrap-mtls", "mtls"}:
            if self.mtls_runtime is None:
                raise AgentError("mTLS primary transport is not configured")
            if self.config.auth_mode == "mtls":
                observation={"heartbeat_receipt":heartbeat_receipt} if heartbeat_receipt is not None else {}
                return self.mtls_runtime.api_json(
                    method,
                    path,
                    payload,
                    expected=expected,
                    headers=headers,
                    **observation,
                )
            try:
                return self.mtls_runtime.api_json(
                    method,
                    path,
                    payload,
                    expected=expected,
                    headers=headers,
                )
            except MtlsRuntimeError:
                # Bootstrap mode may use bearer only while no usable mTLS identity exists.
                # TLS/auth/network failures from an active identity are not downgraded.
                pass

        if not self.config.agent_token:
            raise AgentError("Bearer authentication is unavailable")
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        request_headers = {
            "Authorization": f"Bearer {self.config.agent_token}",
            "X-WaveVPN-Tenant-Id": self.config.tenant_id,
            "Content-Type": "application/json",
            "User-Agent": f"wavemesh-node-agent/{AGENT_VERSION}",
        }
        if headers:
            request_headers.update(headers)
        req = request.Request(
            f"{self.config.api_base}/{path.lstrip('/')}",
            data=body,
            headers=request_headers,
            method=method,
        )
        try:
            with request.urlopen(req, timeout=self.config.request_timeout_seconds) as response:
                status = response.status
                raw = response.read()
        except error.HTTPError as exc:
            problem = parse_problem(exc.read())
            raise ApiError(
                exc.code,
                str(problem.get("code") or "HTTP_ERROR"),
                bool(problem.get("retryable", False)),
                str(problem.get("message") or ""),
            ) from None
        except error.URLError as exc:
            raise ApiError(0, "NETWORK_ERROR", True, str(exc.reason)) from None

        if status not in expected:
            raise ApiError(status, "UNEXPECTED_STATUS", True)
        if not raw:
            return {}
        decoded = json.loads(raw.decode("utf-8"))
        if not isinstance(decoded, dict):
            raise AgentError("SaaS returned a non-object JSON response")
        return decoded


def observation_digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")).hexdigest()


def health_observation_identity(scope: dict[str, str], version: int, state_hash: str) -> str:
    return observation_digest({**scope, "observed_version": version, "state_sha256": state_hash})


def has_prepared_routes(config: dict[str, Any]) -> bool:
    routes = config.get("routes")
    return isinstance(routes, list) and any(isinstance(route, dict) and route.get("kind") == "auto" and "prepared_plan" in route for route in routes)


def negative_prepared_route_state(config: dict[str, Any]) -> dict[str, Any] | None:
    if not has_prepared_routes(config):
        return None
    rows = []
    seen = set()
    for route in config["routes"]:
        if not isinstance(route, dict) or route.get("kind") != "auto" or "prepared_plan" not in route:
            continue
        route_id = route.get("id")
        if not isinstance(route_id, str) or not re.fullmatch(r"route-auto-[a-z0-9][a-z0-9-]{1,47}", route_id) or route_id in seen:
            raise AgentError("Prepared route identity is unavailable")
        seen.add(route_id)
        plan = route["prepared_plan"]
        rows.append({
            "route_id": route_id, "route_binding": None, "descriptor": None,
            "state": "unqualified", "engine_instance": None, "effective_config_sha256": None,
            "plan_sha256": observation_digest(plan) if isinstance(plan, dict) else None,
            "sample_started_at": None, "sample_completed_at": None, "selected_path": None,
            "deny_outcome": "not_verified", "readback": "unavailable", "entry_profile_sha256": None,
        })
    return {"prepared_eu_paths": {"schema_version": 1, "scope": "node_route_only", "routes": sorted(rows, key=lambda row: row["route_id"])}}


def validate_health_observation(envelope: Any, scope: dict[str, str]) -> None:
    """Reject cached positives/private fields before any authenticated send."""
    if not isinstance(envelope, dict) or set(envelope) != {"type", "schema_version", "observed_version", "state", "observed_at"}:
        raise AgentError("Prepared observation envelope is unavailable")
    if (type(envelope["schema_version"]) is not int or envelope["schema_version"] != 1
            or type(envelope["observed_version"]) is not int or envelope["observed_version"] < 0
            or not isinstance(envelope["observed_at"], str)):
        raise AgentError("Prepared observation version is unavailable")
    parse_timestamp(envelope["observed_at"])
    state = envelope["state"]
    required = {"mode", "node_status", "healthy_exits", "total_exits", "routes", "auto_routes"}
    if not isinstance(state, dict) or not required.issubset(state) or set(state)-required-{"prepared_eu_paths"}:
        raise AgentError("Health observation scope is unavailable")
    for key, fields in (("routes", {"route_id", "exit_id", "enabled", "status", "latency_ms"}),
                        ("auto_routes", {"route_id", "enabled", "published", "status", "strategy", "healthy_exits", "total_exits"})):
        if not isinstance(state[key], list) or any(not isinstance(row, dict) or set(row) != fields for row in state[key]):
            raise AgentError("Health observation fields are unavailable")
    # Validate the saved body/scope, never the newer configured version. The
    # actual HTTP key remains the original persisted key on every retry.
    identity = health_observation_identity(scope, envelope["observed_version"], observation_digest(state))
    if envelope["type"] != f"node.health.{identity[:16]}":
        raise AgentError("Health observation identity is unavailable")
    assert_redacted(envelope)
    if "prepared_eu_paths" not in state:
        return
    body = state["prepared_eu_paths"]
    if (not isinstance(body, dict) or set(body) != {"schema_version", "scope", "routes"}
            or type(body["schema_version"]) is not int or body["schema_version"] != 1
            or body["scope"] != "node_route_only" or not isinstance(body["routes"], list)):
        raise AgentError("Prepared observation scope is unavailable")
    expected = {"route_id", "route_binding", "descriptor", "state", "engine_instance", "effective_config_sha256", "plan_sha256", "sample_started_at", "sample_completed_at", "selected_path", "deny_outcome", "readback", "entry_profile_sha256"}
    seen = set()
    for row in body["routes"]:
        if not isinstance(row, dict) or set(row) != expected:
            raise AgentError("Prepared observation fields are unavailable")
        route_id = row["route_id"]
        if not isinstance(route_id, str) or not re.fullmatch(r"route-auto-[a-z0-9][a-z0-9-]{1,47}", route_id) or route_id in seen:
            raise AgentError("Prepared observation identity is unavailable")
        seen.add(route_id)
        if (row["state"] != "unqualified" or row["deny_outcome"] != "not_verified" or row["readback"] != "unavailable"
                or any(row[key] is not None for key in ("route_binding", "descriptor", "engine_instance", "effective_config_sha256", "sample_started_at", "sample_completed_at", "selected_path", "entry_profile_sha256"))
                or row["plan_sha256"] is not None and (not isinstance(row["plan_sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", row["plan_sha256"]))):
            raise AgentError("Prepared positive evidence is unavailable")


def build_observation_state(route_health: dict[str, Any], auto_health: dict[str, Any]) -> dict[str, Any]:
    routes = []
    for route in route_health.get("routes") or []:
        if not isinstance(route, dict):
            continue
        routes.append(
            {
                "route_id": safe_text(route.get("route_id"), 96),
                "exit_id": safe_text(route.get("exit_id"), 96),
                "enabled": bool(route.get("enabled")),
                "status": safe_text(route.get("status"), 32),
                "latency_ms": safe_int(route.get("latency_ms"), 0, 3_600_000),
            }
        )

    auto_routes = []
    for auto_route in auto_health.get("auto_routes") or []:
        if not isinstance(auto_route, dict):
            continue
        auto_routes.append(
            {
                "route_id": safe_text(auto_route.get("id"), 96),
                "enabled": bool(auto_route.get("enabled")),
                "published": bool(auto_route.get("published")),
                "status": safe_text(auto_route.get("status"), 32),
                "strategy": safe_text(auto_route.get("strategy"), 32),
                "healthy_exits": safe_int(auto_route.get("healthy_exits"), 0, 10000),
                "total_exits": safe_int(auto_route.get("total_exits"), 0, 10000),
            }
        )

    healthy_exits = sum(1 for route in routes if route["enabled"] and route["status"] == "healthy")
    total_exits = sum(1 for route in routes if route["enabled"])
    node_status = safe_text(route_health.get("node_status"), 32) or ("healthy" if healthy_exits else "degraded")
    return {
        "mode": "observe_only",
        "node_status": node_status,
        "healthy_exits": healthy_exits,
        "total_exits": total_exits,
        "routes": sorted(routes, key=lambda item: str(item["route_id"])),
        "auto_routes": sorted(auto_routes, key=lambda item: str(item["route_id"])),
    }


def run_json_command(command: list[str], timeout: int, *, scoped_deadline=None) -> dict[str, Any]:
    operation = None
    if scoped_deadline is not None:
        from scoped_deadline import ScopedDeadline, DeadlineStop
        if not isinstance(scoped_deadline,ScopedDeadline): raise DeadlineStop("DEADLINE_AUTHORITY_REQUIRED")
        operation = scoped_deadline.slice(timeout)
    try:
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout if operation is None else operation.timeout(),
            env={**os.environ, "LC_ALL": "C.UTF-8"},
        )
        if operation is not None: operation.confirm()
        if completed.returncode != 0:
            raise AgentError(f"Command failed with exit code {completed.returncode}: {' '.join(command[:3])}")
        decoded = json.loads(completed.stdout)
        if not isinstance(decoded, dict):
            raise AgentError("WaveMesh CLI returned a non-object JSON response")
        if operation is not None: operation.confirm()
        return decoded
    except BaseException:
        if scoped_deadline is None: raise
        scoped_deadline.mark_unknown()
        from scoped_deadline import DeadlineStop
        raise DeadlineStop("DEADLINE_PROCESS_UNKNOWN_NO_REPLAY") from None


def generate_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def valid_token(token: str) -> bool:
    if not token.startswith(TOKEN_PREFIX):
        return False
    tail = token[len(TOKEN_PREFIX) :]
    return 32 <= len(tail) <= 128 and all(character.isalnum() or character in "_-" for character in tail)


def deterministic_jitter_seconds(
    node_id: str,
    expires_at: datetime,
    maximum: int,
    namespace: str,
    attempt: int = 0,
) -> int:
    if maximum <= 0:
        return 0
    material = "\0".join(
        (
            namespace,
            node_id,
            format_timestamp(expires_at),
            str(max(0, attempt)),
        )
    ).encode("utf-8")
    value = int.from_bytes(hashlib.sha256(material).digest()[:8], "big")
    return value % (maximum + 1)


def rotation_backoff_seconds(
    base_seconds: int,
    max_seconds: int,
    attempt: int,
    node_id: str,
    expires_at: datetime,
) -> int:
    bounded_attempt = max(1, attempt)
    exponent = min(20, bounded_attempt - 1)
    ceiling = min(max_seconds, base_seconds * (2**exponent))
    floor = max(1, ceiling // 2)
    spread = max(0, ceiling - floor)
    return floor + deterministic_jitter_seconds(
        node_id,
        expires_at,
        spread,
        namespace="rotation-retry",
        attempt=bounded_attempt,
    )


def read_env_file(path: Path) -> dict[str, str]:
    if not path.is_file():
        raise AgentError(f"Agent environment file is missing: {path}")
    values: dict[str, str] = {}
    for number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise AgentError(f"Invalid environment line {number} in {path}")
        key, raw_value = line.split("=", 1)
        key = key.strip()
        if key.startswith("WAVEMESH_AGENT_RUNTIME_FINDINGS_") and key in values:
            raise AgentError("Duplicate runtime finding configuration")
        if not key or not key.replace("_", "").isalnum():
            raise AgentError(f"Invalid environment key on line {number} in {path}")
        parsed = shlex.split(raw_value, posix=True)
        if len(parsed) > 1:
            raise AgentError(f"Invalid environment value on line {number} in {path}")
        values[key] = parsed[0] if parsed else ""
    return values


def write_env_file(path: Path, values: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "".join(f"{key}={shlex.quote(str(value))}\n" for key, value in sorted(values.items()))
    atomic_write(path, content.encode("utf-8"), 0o600)


def read_json_file(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    if not path.is_file():
        return dict(default)
    decoded = json.loads(path.read_text(encoding="utf-8"))
    return decoded if isinstance(decoded, dict) else dict(default)


def write_json_file(path: Path, value: dict[str, Any]) -> None:
    body = (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    atomic_write(path, body, 0o600)


def atomic_write(path: Path, content: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as handle:
        temporary = Path(handle.name)
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def assert_redacted(value: Any, depth: int = 0) -> None:
    if depth > 20:
        raise AgentError("Observed state is nested too deeply")
    if isinstance(value, dict):
        for key, item in value.items():
            normalized = "".join(character.lower() for character in str(key) if character.isalnum())
            if any(part in normalized for part in FORBIDDEN_KEY_PARTS):
                raise AgentError(f"Observed state contains a forbidden key: {key}")
            assert_redacted(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            assert_redacted(item, depth + 1)
    elif isinstance(value, str):
        lowered = value.lower()
        if any(prefix in lowered for prefix in ("vless://", "vmess://", "trojan://", "hysteria://", "hysteria2://")):
            raise AgentError("Observed state contains connection material")


def parse_problem(raw: bytes) -> dict[str, Any]:
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}
    if not isinstance(value, dict):
        return {}
    if isinstance(value.get("error"), dict):
        return value["error"]
    return value


def parse_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise AgentError("Timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def format_timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def bounded_int(value: str | None, fallback: int, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value) if value is not None else fallback
    except ValueError:
        parsed = fallback
    return max(minimum, min(maximum, parsed))


def safe_int(value: Any, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = minimum
    return max(minimum, min(maximum, parsed))


def safe_text(value: Any, maximum: int) -> str:
    if value is None:
        return ""
    return str(value)[:maximum]


def safe_error_code(value: Any) -> str:
    normalized = "".join(
        character if character.isalnum() else "_"
        for character in str(value).upper()
    )[:96]
    return normalized if normalized and normalized[0].isalpha() else "MTLS_INTERNAL_ERROR"


def build_mtls_runtime(config: AgentConfig) -> Any | None:
    if config.mtls_mode == "disabled":
        return None
    if NodeMtlsRuntime is None or MtlsRuntimeConfig is None:
        raise AgentError("Node Agent mTLS runtime modules are not installed")
    return NodeMtlsRuntime(
        MtlsRuntimeConfig(
            mode=config.mtls_mode,
            bearer_api_base=(config.api_base if config.auth_mode != "mtls" else None),
            mtls_api_base=config.mtls_api_base,
            node_id=config.node_id,
            tenant_id=config.tenant_id,
            environment=config.mtls_environment,
            bearer_token=config.agent_token,
            state_root=config.mtls_state_root,
            bearer_bootstrap_enabled=config.auth_mode != "mtls",
            server_ca_file=config.mtls_server_ca_file,
            request_timeout_seconds=config.request_timeout_seconds,
            rotate_before_seconds=config.mtls_rotate_before_seconds,
            retry_base_seconds=config.mtls_retry_base_seconds,
            retry_max_seconds=max(
                config.mtls_retry_base_seconds,
                config.mtls_retry_max_seconds,
            ),
            retry_max_attempts=config.mtls_retry_max_attempts,
            retry_jitter_seconds=config.mtls_retry_jitter_seconds,
        )
    )


def require_string(value: dict[str, Any], key: str) -> str:
    item = value.get(key)
    if not isinstance(item, str) or not item:
        raise AgentError(f"SaaS response is missing {key}")
    return item


def safe_id(value: Any, name: str) -> str:
    item = str(value or "")
    if not 8 <= len(item) <= 128 or not all(character.isalnum() or character in "_-" for character in item):
        raise AgentError(f"{name} is invalid")
    return item


def validate_access_command(
    command: dict[str, Any],
    node_id: str,
    tenant_id: str | None = None,
) -> tuple[str, int, str, dict[str, Any]]:
    command_type = command.get("type")
    if command_type not in {
        "access.provision",
        "access.replace_credential",
        "access.update_entitlements",
        "access.prepare_replacement",
    }:
        raise AgentError("Unsupported Node command type")
    schema = command.get("schema_version")
    if command.get("target_node_id") != node_id or type(schema) is not int or schema not in {1, 2, 3}:
        raise AgentError("Node command target or schema is invalid")
    command_id = safe_id(command.get("command_id"), "command_id")
    attempt = safe_int(command.get("attempt"), 1, 1_000_000)
    if attempt != command.get("attempt"):
        raise AgentError("Node command attempt is invalid")
    payload = command.get("payload")
    required = {
        "access_id",
        "desired_version",
        "enabled",
        "expires_at",
        "device_limit",
        "quota_bytes",
    }
    if command_type == "access.prepare_replacement":
        required.add("replacement_id")
    if schema in {2, 3}:
        if command_type == "access.prepare_replacement" or not tenant_id or command.get("tenant_id") != tenant_id:
            raise AgentError("Placement command tenant or operation is invalid")
        required.update({"placement_id", "generation", "entitlement_revision", "plan_hash", "command_id"})
        if schema == 3:
            required.update({"traffic_budget", "quota_protocol_version"})
    if not isinstance(payload, dict) or set(payload) != required:
        raise AgentError("Node command payload is invalid")
    if command_type == "access.prepare_replacement":
        safe_id(payload.get("replacement_id"), "replacement_id")
        if payload.get("enabled") is not False:
            raise AgentError("Replacement preparation must be disabled")
    if type(payload.get("enabled")) is not bool or (
        payload["enabled"] is False and command_type not in {"access.update_entitlements", "access.prepare_replacement"}
    ):
        raise AgentError("Access enabled state is invalid for this operation")
    safe_id(payload.get("access_id"), "access_id")
    desired_version = safe_int(payload.get("desired_version"), 1, 2_147_483_647)
    if desired_version != payload.get("desired_version"):
        raise AgentError("Access desired version is invalid")
    parse_timestamp(require_string(payload, "expires_at"))
    if isinstance(payload.get("device_limit"), bool):
        raise AgentError("Access device limit is invalid")
    if safe_int(payload.get("device_limit"), 0, 10_000) != payload.get("device_limit"):
        raise AgentError("Access device limit is invalid")
    quota = payload.get("quota_bytes")
    if not isinstance(quota, str) or not quota.isdigit() or int(quota) > 9_223_372_036_854_775_807:
        raise AgentError("Access quota is invalid")
    result = dict(payload)
    if schema in {2, 3}:
        if any(type(value) is not int for value in (command.get("attempt"), payload.get("desired_version"), payload.get("device_limit"))):
            raise AgentError("Placement command integer fields are invalid")
        placement = payload.get("placement_id")
        if not isinstance(placement, str) or not re.fullmatch(r"(?:legacy:)?[A-Za-z0-9_-]{1,128}", placement):
            raise AgentError("Placement command identity is invalid")
        for name in ("generation", "entitlement_revision"):
            value = payload.get(name)
            if type(value) is not int or not 1 <= value <= 2_147_483_647:
                raise AgentError("Placement command revision is invalid")
        if payload.get("command_id") != command_id or not isinstance(payload.get("plan_hash"), str) or not re.fullmatch(r"[a-f0-9]{64}", payload["plan_hash"]):
            raise AgentError("Placement command binding is invalid")
        expected = command.get("expected_version")
        if type(expected) is not int or not 0 <= expected < desired_version:
            raise AgentError("Placement command expected version is invalid")
        result.update(schema_version=schema, tenant_id=tenant_id, node_id=node_id, expected_version=expected)
        if schema == 3:
            if type(payload.get("quota_protocol_version")) is not int or payload["quota_protocol_version"] != 2:
                raise AgentError("Placement quota protocol is unsupported")
            budget = validate_traffic_budget(payload["traffic_budget"])
            cap = traffic_bytes(quota)
            if payload["enabled"] and (budget is None and cap != 0 or budget is not None and (cap == 0 or traffic_bytes(budget["credit_bytes"]) > cap)):
                raise AgentError("Enabled finite access requires bounded reserved credit")
    return command_id, attempt, str(command_type), result


def traffic_bytes(value: Any) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"0|[1-9][0-9]{0,18}", value) or int(value) > 9_223_372_036_854_775_807:
        raise AgentError("Placement traffic quantity is invalid")
    return int(value)


def validate_traffic_budget(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    fields = {"epoch_id", "baseline_receipt_id", "credit_receipt_id", "credit_revision", "counter_baseline_bytes",
              "counter_identity_hash", "counter_source_receipt_id", "credit_bytes"}
    if not isinstance(value, dict) or set(value) != fields:
        raise AgentError("Placement traffic budget shape is invalid")
    if not isinstance(value["epoch_id"], str) or not re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}", value["epoch_id"]):
        raise AgentError("Placement meter epoch is invalid")
    for name in ("baseline_receipt_id", "credit_receipt_id"):
        if not isinstance(value[name], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value[name]):
            raise AgentError("Placement credit receipt is invalid")
    if type(value["credit_revision"]) is not int or not 1 <= value["credit_revision"] <= 2_147_483_647:
        raise AgentError("Placement credit revision is invalid")
    base, credit = traffic_bytes(value["counter_baseline_bytes"]), traffic_bytes(value["credit_bytes"])
    if credit == 0 or base + credit > 9_223_372_036_854_775_807:
        raise AgentError("Placement credit is invalid")
    identity, source = value["counter_identity_hash"], value["counter_source_receipt_id"]
    if identity is None:
        if base != 0 or source is not None:
            raise AgentError("New placement meter must start at zero")
    elif (not isinstance(identity, str) or not re.fullmatch(r"[a-f0-9]{64}", identity) or
          not isinstance(source, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", source)):
        raise AgentError("Placement counter source is invalid")
    return dict(value)


def validate_placement_material(material: dict[str, Any], payload: dict[str, Any]) -> None:
    common = {"schema_version", "desired_version", "placement_id", "generation", "entitlement_revision", "plan_hash", "command_id", "client_exists", "enabled"}
    if payload["schema_version"] == 3:
        common.update({"quota_protocol_version", "traffic_budget", "traffic_counters", "quota_history_complete"})
        if type(material.get("quota_protocol_version")) is not int or material["quota_protocol_version"] != 2:
            raise AgentError("Placement quota material protocol is unsupported")
        if type(material.get("quota_history_complete")) is not bool or payload["enabled"] and not material["quota_history_complete"]:
            raise AgentError("Placement quota history is unverified")
        if material.get("traffic_budget") != payload["traffic_budget"]:
            raise AgentError("Placement material credit binding is invalid")
        validate_traffic_budget(material.get("traffic_budget"))
        counters = material.get("traffic_counters")
        if not isinstance(counters, list) or len(counters) > 1_000_000:
            raise AgentError("Placement traffic observations are invalid")
        seen = set()
        for counter in counters:
            if not isinstance(counter, dict) or set(counter) != {"identity_hash", "up_bytes", "down_bytes"}:
                raise AgentError("Placement traffic observation shape is invalid")
            identity = counter["identity_hash"]
            if not isinstance(identity, str) or not re.fullmatch(r"[a-f0-9]{64}", identity) or identity in seen:
                raise AgentError("Placement traffic identity is invalid")
            seen.add(identity)
            if traffic_bytes(counter["up_bytes"]) + traffic_bytes(counter["down_bytes"]) > 9_223_372_036_854_775_807:
                raise AgentError("Placement traffic observation overflows")
        if payload["enabled"]:
            identity = hashlib.sha256(json.dumps([material.get("panel_email"), material.get("client_uuid"), material.get("sub_id")],
                                                 separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
            if identity not in seen or payload["traffic_budget"] is not None and payload["traffic_budget"]["counter_identity_hash"] not in (None, identity):
                raise AgentError("Enabled placement counter identity is missing")
            if payload["traffic_budget"] is not None:
                counter = next(row for row in counters if row["identity_hash"] == identity)
                used = traffic_bytes(counter["up_bytes"]) + traffic_bytes(counter["down_bytes"])
                base = traffic_bytes(payload["traffic_budget"]["counter_baseline_bytes"])
                if not base <= used < base + traffic_bytes(payload["traffic_budget"]["credit_bytes"]):
                    raise AgentError("Enabled placement has no usable credit")
        elif len(counters) != material.get("disabled_identity_count"):
            raise AgentError("Placement deny traffic inventory is incomplete")
    for key in common - {"client_exists", "traffic_budget", "traffic_counters", "quota_history_complete"}:
        if material.get(key) != payload.get(key) or type(material.get(key)) is not type(payload.get(key)):
            raise AgentError("Placement material binding is invalid")
    if type(material.get("client_exists")) is not bool:
        raise AgentError("Placement material existence proof is invalid")
    legacy = {"desired_version", "panel_email", "client_uuid", "sub_id", "primary_inbound_id", "protocol", "subscription_url"}
    if payload["enabled"]:
        if not material["client_exists"] or set(material) != common | legacy:
            raise AgentError("Placement profile material is incomplete")
        validate_access_material({k: material[k] for k in legacy}, payload["desired_version"])
    elif set(material) != common | {"disabled_identity_count", "inventory_hash"} or type(material.get("disabled_identity_count")) is not int or not int(material["client_exists"]) <= material["disabled_identity_count"] <= 1_000_000 or not isinstance(material.get("inventory_hash"), str) or not re.fullmatch(r"[a-f0-9]{64}", material["inventory_hash"]):
        raise AgentError("Placement disable material is invalid")


def validate_access_material(material: dict[str, Any], desired_version: int) -> None:
    required = {
        "desired_version",
        "panel_email",
        "client_uuid",
        "sub_id",
        "primary_inbound_id",
        "protocol",
        "subscription_url",
    }
    if set(material) != required or material.get("desired_version") != desired_version:
        raise AgentError("Access runtime output is invalid")
    safe_id(material.get("sub_id"), "sub_id")
    safe_id(material.get("panel_email"), "panel_email")
    try:
        import uuid
        uuid.UUID(str(material.get("client_uuid")), version=4)
    except (ValueError, AttributeError) as exc:
        raise AgentError("Access runtime UUID is invalid") from exc
    if material.get("protocol") != "vless":
        raise AgentError("Access runtime protocol is invalid")
    if safe_int(material.get("primary_inbound_id"), 1, 2_147_483_647) != material.get("primary_inbound_id"):
        raise AgentError("Access runtime inbound is invalid")
    parsed = parse.urlsplit(require_string(material, "subscription_url"))
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise AgentError("Access runtime subscription URL is invalid")


def stop_aware_sleep(seconds: float) -> None:
    deadline = time.monotonic() + seconds
    while not _STOP:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(1.0, remaining))


def handle_stop(_signum: int, _frame: Any) -> None:
    global _STOP
    _STOP = True


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="WaveMesh observe-only Node Agent")
    parser.add_argument("command", choices=("run", "once", "check"))
    parser.add_argument("--env-file", type=Path, default=Path(os.environ.get("WAVEMESH_AGENT_ENV", DEFAULT_ENV_PATH)))
    return parser.parse_args()


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    args = parse_args()
    config = AgentConfig.load(args.env_file)
    mtls_runtime = build_mtls_runtime(config)
    if args.command == "check":
        print(
            json.dumps(
                {
                    "ok": True,
                    "mode": config.mode,
                    "auth_mode": config.auth_mode,
                    "node_id": config.node_id,
                    "tenant_id": config.tenant_id,
                    "token_expires_at": (
                        format_timestamp(config.token_expires_at)
                        if config.token_expires_at is not None
                        else None
                    ),
                    "rotation_jitter_seconds": config.rotation_jitter_seconds,
                    "rotation_retry_base_seconds": config.rotation_retry_base_seconds,
                    "rotation_retry_max_seconds": config.rotation_retry_max_seconds,
                    "mtls_mode": config.mtls_mode,
                    "mtls_configured": mtls_runtime is not None,
                    "mtls_state": (
                        mtls_runtime.status().state.value
                        if mtls_runtime is not None
                        else "BEARER_ONLY"
                    ),
                    "agent_version": AGENT_VERSION,
                },
                ensure_ascii=False,
            )
        )
        return 0

    signal.signal(signal.SIGTERM, handle_stop)
    signal.signal(signal.SIGINT, handle_stop)
    NodeAgent(config, mtls_runtime=mtls_runtime).run(once=args.command == "once")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
