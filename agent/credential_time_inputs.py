"""Pure binding of existing metadata to one exact credential. NOT authority.

No I/O, current-clock reader, PKI parser, transport, permission or trust callback.
Receipt parsing/request correlation and observation-manifest validation belong
to the unchanged existing modules. Decoded central data must originate from the
admitted existing SELECT-only producer; matching JSON does not prove that origin.
"""
from dataclasses import dataclass
from heartbeat_observation import bind_ingress_receipt,heartbeat_node_hash,heartbeat_credential_hash
from managed_observation import validate_manifest,timestamp,valid_hash,encoded,digest
from scope_time_inputs import TemporalInputs
from scoped_deadline import DeadlineStop

CENTRAL_KEYS=frozenset({'schema_version','kind','manifest_sha256','deployment_preflight_sha256','node_sha256',
    'observed_at','database_at','reader_artifact_sha256','configured_api_producer','effective_gates_sha256',
    'transaction_read_only','source_provenance','last_heartbeat_at','active_credential_sha256',
    'active_certificate_fingerprint_sha256','node_active','node_status','reconciliation_status',
    'desired_version','observed_version','unresolved_lifecycle','credentials'})
CREDENTIAL_KEYS=frozenset({'credential_sha256','certificate_fingerprint_sha256','not_before','expires_at',
    'acknowledged_at','revoked_at','issuer_revoked_at','previous_valid_until','status','replacement_of_sha256'})


def need(condition):
    if not condition:raise DeadlineStop('DEADLINE_CREDENTIAL_METADATA_UNVERIFIED')


@dataclass(frozen=True)
class CredentialExpiryBound:
    """An upper limit from matched snapshots; never a validity/availability grant."""
    required_credential_sha256: str
    certificate_fingerprint_sha256: str
    expires_at: str
    received_at: str
    central_observed_at: str
    checked_at: str
    temporal_inputs_sha256: str
    observation_manifest_sha256: str
    receipt_sha256: str
    central_readback_sha256: str

    def assert_unchanged(self,temporal,**inputs):
        need(self==bind_credential_expiry(temporal,**inputs))


def bind_credential_expiry(temporal,*,builder_scope,window,saas_scope,receipt_header,central_readback,
        observation_manifest,request_sent_at,transport_fingerprint_sha256,checked_at):
    """Match one original request, current DB metadata and TemporalInputs ID.

    checked_at is supplied by the existing caller clock domain, not read here or
    attested by this function. The <=30s comparison is necessary arithmetic, not
    proof of UTC error. The observation run has its own independent window/config
    bindings and is not the native/operator grant. Rotated lineage requires real
    historical witnesses; this minimal consumer refuses it instead of inventing
    samples or accepting the predecessor's former longer expiry.
    """
    try:
        need(type(temporal) is TemporalInputs)
        temporal.assert_unchanged(builder_scope,window,saas_scope)
        manifest=validate_manifest(observation_manifest)
        need(len(encoded(manifest))<=16384 and type(central_readback) is dict
            and set(central_readback)==CENTRAL_KEYS and len(encoded(central_readback))<=128*1024)
        m=manifest['bindings'];central=central_readback;checked=timestamp(checked_at)
        expected_node=heartbeat_node_hash(temporal.tenant_id,temporal.node_id)
        expected_credential=heartbeat_credential_hash(temporal.tenant_id,temporal.node_id,temporal.required_credential_id)
        need(valid_hash(transport_fingerprint_sha256))
        receipt=bind_ingress_receipt(receipt_header,tenant_id=temporal.tenant_id,node_id=temporal.node_id,
            request_sent_at=request_sent_at,certificate_fingerprint_sha256=transport_fingerprint_sha256,now=checked)
        need(receipt is not None and receipt['node_sha256']==expected_node
            and receipt['credential_sha256']==expected_credential
            and receipt['api_producer']==m['api_producer'] and receipt['ingress_producer']==m['ingress_producer'])
        # These are the existing central readback/source bindings. In particular
        # agent config digest is NOT native/SaaS configSha256; windows differ too.
        need(manifest['node_sha256']==expected_node and central['node_sha256']==expected_node
            and type(central['schema_version']) is int and central['schema_version']==1
            and central['kind']=='MANAGED_MTLS_OBSERVATION_CENTRAL_READBACK_V1'
            and central['manifest_sha256']==digest(manifest)
            and central['deployment_preflight_sha256']==m['deployment_preflight_sha256']
            and central['reader_artifact_sha256']==m['central_reader_sha256']
            and central['configured_api_producer']==m['api_producer']
            and central['effective_gates_sha256']==m['central_gates_sha256']
            and central['transaction_read_only'] is True
            and central['source_provenance']=='CONFIGURED_BINDING_REQUIRES_EXECUTOR_ADMISSION'
            and central['node_active'] is True and central['node_status']=='ACTIVE'
            and central['reconciliation_status']=='IN_SYNC' and central['unresolved_lifecycle'] is False
            and type(central['desired_version']) is int and type(central['observed_version']) is int
            and central['desired_version']==central['observed_version']==builder_scope['node_version'])
        observed=timestamp(central['observed_at']);database=timestamp(central['database_at'])
        received=timestamp(receipt['received_at'])
        need(received<=observed<=checked and (checked-observed).total_seconds()<=30
            and abs((database-observed).total_seconds())<=5
            and central['last_heartbeat_at']==receipt['received_at']
            and central['active_credential_sha256']==expected_credential
            and central['active_certificate_fingerprint_sha256']==transport_fingerprint_sha256)
        rows=central['credentials'];need(type(rows) is list and 1<=len(rows)<=96)
        credentials={};fingerprints=set()
        for row in rows:
            need(type(row) is dict and set(row)==CREDENTIAL_KEYS
                and valid_hash(row['credential_sha256']) and valid_hash(row['certificate_fingerprint_sha256'])
                and row['credential_sha256'] not in credentials
                and row['certificate_fingerprint_sha256'] not in fingerprints
                and row['status'] in {'ACTIVE','EXPIRED','REVOKED'})
            for key in ('not_before','expires_at','acknowledged_at'):timestamp(row[key])
            for key in ('revoked_at','issuer_revoked_at','previous_valid_until'):
                if row[key] is not None:timestamp(row[key])
            previous=row['replacement_of_sha256'];cutoff=row['previous_valid_until']
            need((previous is None and cutoff is None) or
                (valid_hash(previous) and previous!=row['credential_sha256'] and cutoff is not None
                    and timestamp(cutoff)>timestamp(row['not_before'])))
            credentials[row['credential_sha256']]=row;fingerprints.add(row['certificate_fingerprint_sha256'])
        row=credentials.get(expected_credential);need(row is not None)
        # One snapshot and one request do not provide observed rotation lineage.
        # Do not synthesize the samples consumed by observed_rotation_cutoffs.
        if (row['replacement_of_sha256'] is not None or row['previous_valid_until'] is not None
                or any(item['replacement_of_sha256']==expected_credential for item in credentials.values())):
            raise DeadlineStop('DEADLINE_CREDENTIAL_LINEAGE_WITNESS_REQUIRED')
        need(row['status']=='ACTIVE' and row['revoked_at'] is None and row['issuer_revoked_at'] is None
            and row['certificate_fingerprint_sha256']==transport_fingerprint_sha256
            and row['not_before']==receipt['credential_not_before']
            and row['acknowledged_at']==receipt['credential_acknowledged_at']
            and row['expires_at']==receipt['credential_expires_at']
            and timestamp(row['not_before'])<=received
            and timestamp(row['acknowledged_at'])<=received and timestamp(row['expires_at'])>checked)
        temporal.assert_unchanged(builder_scope,window,saas_scope)
        return CredentialExpiryBound(expected_credential,transport_fingerprint_sha256,row['expires_at'],
            receipt['received_at'],central['observed_at'],checked_at,digest(vars(temporal)),digest(manifest),
            digest(receipt),digest(central))
    except DeadlineStop:
        raise
    except Exception:
        raise DeadlineStop('DEADLINE_CREDENTIAL_METADATA_UNVERIFIED') from None
