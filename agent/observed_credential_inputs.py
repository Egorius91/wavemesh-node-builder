"""Read an existing finite installed observation; never send a heartbeat.

The saved receipt is parsed data, NOT its original response header. Existing
root/private readers reconstruct the entire attempt/sample history and qualify
the installed interval. This returns only a matched expiry upper limit. It does
not issue authority, certify UTC, or prove validity between separate reads.
"""
from dataclasses import dataclass
from datetime import timezone
import hashlib
from pathlib import Path
import managed_observation as M
from heartbeat_observation import heartbeat_node_hash,heartbeat_credential_hash
from scope_time_inputs import TemporalInputs
from scoped_deadline import DeadlineStop
from credential_time_inputs import need


@dataclass(frozen=True)
class ObservedCredentialExpiryBound:
    expires_at: str
    required_credential_sha256: str
    certificate_fingerprint_sha256: str
    temporal_inputs_sha256: str
    raw_manifest_sha256: str
    semantic_manifest_sha256: str
    admission_sha256: str
    journal_tip_sha256: str
    last_sequence: int
    history_samples: int
    parsed_receipt_sha256: str
    raw_central_readback_sha256: str
    local_readback_sha256: str
    qualification_sha256: str
    checked_at: str


def bind_observed_credential_expiry(temporal,*,builder_scope,window,saas_scope,manifest_path,
        central_readback_path,config):
    """Use actual existing readers, not caller PASS/dicts/digests or a new parser.

    config is the existing Agent config object, checked by configured namespace,
    node/version and the existing independently recomputed local config/source
    readback. This function never reads an env/secret or initiates a request.
    Its ordinary read-only local probe and private history reader still require
    their original POSIX/custody admission; no Windows/native bypass is supplied.
    """
    try:
        need(type(temporal) is TemporalInputs)
        temporal.assert_unchanged(builder_scope,window,saas_scope)
        path=Path(manifest_path);central_path=Path(central_readback_path)
        first=M.stopped_history(path)
        manifest,raw_manifest_sha,admission,samples,tip=first
        need(manifest['scope']=='installed_node' and manifest['required_seconds']>=86400
            and config.managed_observation_manifest==path
            and config.node_id==temporal.node_id and config.tenant_id==temporal.tenant_id
            and type(config.observed_version) is int and config.observed_version==builder_scope['node_version'])
        # Preserve the SHA of ORIGINAL manifest bytes (including whitespace/LF).
        # semantic digest is separate and never substituted into central_query.
        current_manifest,manifest_raw=M.read_json(path,M.MAX_MANIFEST)
        need(current_manifest==manifest and hashlib.sha256(manifest_raw).hexdigest()==raw_manifest_sha)
        current_admission,admission_raw=M.read_json(path.parent/'admission.json',M.MAX_MANIFEST)
        need(current_admission==admission)
        need(central_path.parent==path.parent and central_path.name=='central-readback-'+tip[:16]+'.json')
        central,central_raw=M.read_json(central_path,128*1024)
        local=M.independent_local_readback(config)
        need(local['boot_id']==admission['clock_boot_id'])
        # Re-read through the same full original reader before consuming facts.
        # This is point-in-time drift detection, not a continuity/ABA guarantee.
        second=M.stopped_history(path)
        need(first==second)
        again,raw=M.read_json(path,M.MAX_MANIFEST)
        need(again==manifest and raw==manifest_raw)
        again,raw=M.read_json(path.parent/'admission.json',M.MAX_MANIFEST)
        need(again==admission and raw==admission_raw)
        again,raw=M.read_json(central_path,128*1024)
        need(again==central and raw==central_raw)
        now=M.datetime.now(timezone.utc)
        qualification=M.qualify_interval(manifest,raw_manifest_sha,samples,central,local,now)
        need(qualification['scope']=='installed_node' and qualification['measured_24h'] is True
            and qualification['result']=='PASS_INSTALLED_MTLS_OBSERVATION_CONTRACT')
        interval,anchor=M.last_interval(manifest,samples)
        receipt=anchor['receipt']
        expected_node=heartbeat_node_hash(temporal.tenant_id,temporal.node_id)
        expected=heartbeat_credential_hash(temporal.tenant_id,temporal.node_id,temporal.required_credential_id)
        need(receipt is not None and manifest['node_sha256']==expected_node
            and receipt['node_sha256']==expected_node and receipt['credential_sha256']==expected
            and central['active_credential_sha256']==expected
            and central['desired_version']==central['observed_version']==builder_scope['node_version'])
        # Original request timestamp was compared to its original attempt by
        # read_history, and normalized/correlated by existing make_sample. No
        # reconstructed header is presented to the old wire-based binder.
        need(anchor['request_sent_at'] is not None and anchor['transport_succeeded'] is True)
        rows=central['credentials'];matches=[r for r in rows if r['credential_sha256']==expected]
        need(len(matches)==1 and len({r['certificate_fingerprint_sha256'] for r in rows})==len(rows))
        selected=matches[0]
        if (selected['replacement_of_sha256'] is not None or selected['previous_valid_until'] is not None
                or any(r['replacement_of_sha256']==expected for r in rows)):
            raise DeadlineStop('DEADLINE_CREDENTIAL_LINEAGE_WITNESS_REQUIRED')
        need(selected['status']=='ACTIVE' and selected['revoked_at'] is None and selected['issuer_revoked_at'] is None
            and selected['expires_at']==receipt['credential_expires_at']
            and selected['acknowledged_at']==receipt['credential_acknowledged_at']
            and selected['not_before']==receipt['credential_not_before']
            and selected['certificate_fingerprint_sha256']==local['certificate_fingerprint_sha256']
            and selected['certificate_fingerprint_sha256']==receipt['certificate_fingerprint_sha256']
            and M.timestamp(selected['expires_at'])>now)
        temporal.assert_unchanged(builder_scope,window,saas_scope)
        return ObservedCredentialExpiryBound(selected['expires_at'],expected,selected['certificate_fingerprint_sha256'],
            M.digest(vars(temporal)),raw_manifest_sha,M.digest(manifest),hashlib.sha256(admission_raw).hexdigest(),tip,
            anchor['sequence'],len(samples),M.digest(receipt),hashlib.sha256(central_raw).hexdigest(),M.digest(local),
            M.digest(qualification),M.stamp(now))
    except DeadlineStop:
        raise
    except Exception:
        raise DeadlineStop('DEADLINE_OBSERVED_CREDENTIAL_UNVERIFIED') from None
