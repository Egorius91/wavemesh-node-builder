"""Pure real-source binding/math part of G2-A, NOT an authority issuer.

Inputs must be supplied by the existing admitted immutable local readers. This
module neither replaces those readers nor validates custody/permission/UTC.
It deliberately returns a different type from ScopeTimeAuthority. No clock
producer is present in the inspected Builder/SaaS sources; do not unlock G2-A.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
from fractions import Fraction
import math
import re

from scoped_deadline import DeadlineStop, digest, stamp
from scoped_auto import parse_scope
from stock_cold_start import validate_window, instant, window_pin


def _stop(): raise DeadlineStop("DEADLINE_TEMPORAL_INPUTS_UNVERIFIED")


def _upper_float(exact):
    # Never round a conservative error allowance down during future adoption.
    try: result=float(exact)
    except (ValueError,OverflowError): _stop()
    if not math.isfinite(result): _stop()
    if Fraction.from_float(result)<exact: result=math.nextafter(result,math.inf)
    if not math.isfinite(result): _stop()
    return result


@dataclass(frozen=True)
class TemporalInputs:
    scope_sha256: str
    native_window_sha256: str
    full_window_sha256: str
    saas_scope_sha256: str
    scope_id: str
    node_id: str
    tenant_id: str
    access_id: str
    required_credential_id: str
    not_before: str
    not_after: str
    existing_rights_reference_sha256: str

    def assert_unchanged(self, builder_scope, window, saas_scope):
        if self != bind_temporal_inputs(builder_scope,window,saas_scope): _stop()


def _saas_time(value):
    # Match the existing SaaS canonical UTC millisecond contract, not host locale.
    result=stamp(value)
    if datetime.fromtimestamp(result,timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z") != value: _stop()
    return result


def bind_temporal_inputs(builder_scope, window, saas_scope):
    """Cross-bind existing facts without certifying current time or file custody.

    The full SaaS scope must ALREADY pass its real TS loader/parser. Its digest
    pins all other fields too; this function is not a second SaaS manifest parser.
    validate_window is used at the manifest's own start for STRUCTURE only. No
    local datetime.now(), caller now, HTTP Date or sync boolean can qualify it.
    """
    try:
        scope=parse_scope(builder_scope)
        validate_window(window,scope,now=instant(window["not_before"]))
        s=saas_scope
        if (type(s) is not dict or type(s.get("schemaVersion")) is not int or s["schemaVersion"]!=1
                or s.get("tenantId")!=scope["tenant_id"] or s.get("accessId")!=scope["access_id"]
                or s.get("scopeId")!=window["scope_id"]
                or not re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}",s["scopeId"])): _stop()
        nodes=[s["primary"],s["secondary"]]
        if nodes[0]["nodeId"]==nodes[1]["nodeId"]: _stop()
        matches=[n for n in nodes if n["nodeId"]==scope["node_id"]]
        if len(matches)!=1: _stop()
        n=matches[0]
        expected={"schema_version":1,"tenant_id":s["tenantId"],"node_id":n["nodeId"],"access_id":s["accessId"],
            "route_id":n["routeId"],"exit_ids":n["exitIds"],"node_version":n["nodeVersion"],
            "config_sha256":n["configSha256"],"public_name":n["publicName"]}
        if parse_scope(expected)!=scope or not re.fullmatch(r"[A-Za-z0-9_:-]{1,128}",n["credentialId"]): _stop()
        start,end=stamp(window["not_before"]),stamp(window["not_after"])
        before,after=_saas_time(s["notBefore"]),_saas_time(s["notAfter"])
        period_start,period_end=_saas_time(s["periodStartsAt"]),_saas_time(s["periodExpiresAt"])
        # Never clip/rebase dates: native window_pin must remain exact and stable.
        if not (before<=start<end<=after<=period_end and period_start<=start and 0<after-before<=7200): _stop()
        # SaaS readiness compares the hash of these ORIGINAL five fields, not
        # interval containment or parsed instants. Even equal instants spelled
        # differently produce an incompatible window; do not normalize them.
        if window["not_before"]!=s["notBefore"] or window["not_after"]!=s["notAfter"]: _stop()
        saas_window=digest({"scope_id":s["scopeId"],"node_id":n["nodeId"],"access_id":s["accessId"],
            "not_before":s["notBefore"],"not_after":s["notAfter"]})
        if window_pin(window)!=saas_window: _stop()
        return TemporalInputs(digest(scope),window_pin(window),digest(window),digest(s),s["scopeId"],scope["node_id"],
            scope["tenant_id"],scope["access_id"],n["credentialId"],window["not_before"],window["not_after"],
            window["existing_rights_reference_sha256"])
    except Exception:
        _stop()


@dataclass(frozen=True)
class ErrorEnvelope:
    """Proposed numeric witness shape, NOT proof or accepted runtime metadata.

    All numbers must ultimately come from an independently trusted, same-boot
    producer. A caller constructing this dataclass does NOT establish any bound.
    """
    initial_error_seconds: float
    sampling_uncertainty_seconds: float
    rate_error_ppm: float
    sample_age_seconds: float
    coverage_seconds: float

    def worst_case(self,horizon_seconds):
        values=(self.initial_error_seconds,self.sampling_uncertainty_seconds,self.rate_error_ppm,
            self.sample_age_seconds,self.coverage_seconds,horizon_seconds)
        if any(type(v) not in (int,float) or not math.isfinite(v) or v<0 for v in values): _stop()
        total=Fraction(self.sample_age_seconds)+Fraction(horizon_seconds)
        if horizon_seconds<=0 or total>Fraction(self.coverage_seconds): _stop()
        # Cover common-mode frequency error, invisible to wall-minus-monotonic.
        return _upper_float(Fraction(self.initial_error_seconds)+Fraction(self.sampling_uncertainty_seconds)
            +total*Fraction(self.rate_error_ppm)/1_000_000)


def _error_parts(node, central, horizon_seconds, drift_limit_seconds):
    if (type(node) is not ErrorEnvelope or type(central) is not ErrorEnvelope
            or type(drift_limit_seconds) not in (int,float) or not math.isfinite(drift_limit_seconds)
            or drift_limit_seconds<=0): _stop()
    error=Fraction(node.worst_case(horizon_seconds))+Fraction(central.worst_case(horizon_seconds))
    combined=error+Fraction(drift_limit_seconds)
    if error<=0 or Fraction(drift_limit_seconds)>error or combined>5: _stop()
    return error,Fraction(drift_limit_seconds)


@dataclass(frozen=True)
class ErrorComponents:
    """Numeric allowances only, never proof or a ScopeTimeAuthority."""
    clock_error_seconds: float
    drift_limit_seconds: float


def required_error_components(node, central, horizon_seconds, drift_limit_seconds):
    """Separate e=node+central from d for the existing deadline consumer.

    The producer/custody/UTC requirements of ErrorEnvelope remain external.
    Reject if independently rounding e upward makes the representable pair
    exceed 5s; do not lower e or derive it by subtracting d from a rounded total.
    """
    error,drift=_error_parts(node,central,horizon_seconds,drift_limit_seconds)
    e,d=_upper_float(error),_upper_float(drift)
    if Fraction(e)+Fraction(d)>5: _stop()
    return ErrorComponents(e,d)


def required_error_margin(node, central, horizon_seconds, drift_limit_seconds):
    """Legacy total e+d upper bound; not an authority's clock_error_seconds.

    Central covers every clock domain deciding lease/auth/window validity (API,
    and DB if it decides them). Its source/coverage must be established separately.
    Existing G2 limit remains <=5 seconds including observed wall/mono drift.
    """
    error,drift=_error_parts(node,central,horizon_seconds,drift_limit_seconds)
    return _upper_float(error+drift)
