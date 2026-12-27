"""Fixed local data-plane probes for the operator-owned scope; no retries.

This adapter uses the existing panel bearer exclusively in request headers to
its configured loopback origin. No URI, email, token or response body is logged.
The caller supplies freshly qualified executing views before AND after probes.
"""
from datetime import datetime, timezone
import json
from urllib import request, parse

from access_runtime import PanelClient
from runtime_findings import unique_object
from scoped_auto import (verify_inventory, verify, observation, need)
from xray_response import extract_test_outbound


class ScopeProbePanel(PanelClient):
    def __init__(self, config, timeout=20, *, scoped_backend=None):
        super().__init__(config,timeout)
        self.scoped_backend = scoped_backend

    def form(self, operation, payload, *, scoped_deadline=None):
        if scoped_deadline is not None:
            from scoped_io import AbsoluteHttpBackend
            from scoped_deadline import DeadlineStop
            try:
                if not isinstance(self.scoped_backend, AbsoluteHttpBackend):
                    raise DeadlineStop("DEADLINE_ABSOLUTE_PROBE_BACKEND_REQUIRED")
                self.scoped_backend.require_bound(self.base,scoped_deadline,"loopback-panel")
                result = self._form(operation,payload,scoped_deadline=scoped_deadline)
                scoped_deadline.check()
                return result
            except BaseException:
                scoped_deadline.mark_unknown()
                raise DeadlineStop("DEADLINE_IO_UNKNOWN_NO_REPLAY") from None
        return self._form(operation,payload)

    def _form(self, operation, payload, *, scoped_deadline=None):
        need(operation in {"testOutbound", "routeTest"}, "SCOPE_PROBE_OPERATION")
        raw = parse.urlencode(payload).encode()
        need(len(raw) <= 1048576, "SCOPE_PROBE_LIMIT")
        req = request.Request(self.base + "/panel/api/xray/" + operation, data=raw, method="POST",
            headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/x-www-form-urlencoded"})
        class NoRedirect(request.HTTPRedirectHandler):
            def redirect_request(self, *_a, **_kw):
                return None
        try:
            options = {} if scoped_deadline is None else {"scoped_deadline":scoped_deadline,
                "base_url":self.base,"role":"loopback-panel"}
            opener = request.build_opener(NoRedirect).open if scoped_deadline is None else self.scoped_backend.open
            with opener(req,timeout=20,**options) as response:
                body = response.read(1048577)
            if scoped_deadline is not None:
                need(response.status == 200,"SCOPE_PROBE_STATUS")
            need(len(body) <= 1048576, "SCOPE_PROBE_LIMIT")
            result = json.loads(body, object_pairs_hook=unique_object,
                parse_constant=lambda _v: (_ for _ in ()).throw(ValueError()))
            need(isinstance(result, dict) and result.get("success") is True, "SCOPE_PROBE_ENVELOPE")
            if scoped_deadline is not None: response.confirm()
            return result
        except Exception:
            raise ValueError("SCOPE_PROBE_UNKNOWN") from None

    def outbound(self, outbound, all_outbounds, *, scoped_deadline=None):
        result = self.form("testOutbound", {"outbound": json.dumps(outbound, separators=(",", ":")),
            "allOutbounds": json.dumps(all_outbounds, separators=(",", ":")), "mode": "real"},
            **({"scoped_deadline":scoped_deadline} if scoped_deadline is not None else {}))
        return extract_test_outbound(result)["success"] is True

    def route(self, inbound_tag, email, *, scoped_deadline=None):
        try:
            result = self.form("routeTest", {"domain": "example.com", "port": "443", "network": "tcp",
                                            "inboundTag": inbound_tag, "email": email},
                **({} if scoped_deadline is None else {"scoped_deadline":scoped_deadline}))
            obj = result.get("obj")
            if isinstance(obj, str):
                obj = json.loads(obj, object_pairs_hook=unique_object)
            need(isinstance(obj, dict) and obj.get("matched") is True, "SCOPE_ROUTE_UNMATCHED")
            if scoped_deadline is not None: scoped_deadline.check()
            return obj
        except BaseException:
            if scoped_deadline is None: raise
            scoped_deadline.mark_unknown()
            from scoped_deadline import DeadlineStop
            raise DeadlineStop("DEADLINE_PROBE_UNKNOWN_NO_REPLAY") from None



def collect_health(config, scope, current_engine, *, panel_factory=ScopeProbePanel, scoped_deadline=None):
    if scoped_deadline is not None:
        scoped_deadline.assert_scope(scope)
        scoped_deadline.check()
        scoped_deadline.mark_unknown()
        from scoped_deadline import DeadlineStop
        raise DeadlineStop("DEADLINE_EFFECTIVE_ENGINE_REQUIRED")
    # current_engine is the owning collector, never a request/body or saved
    # panel-template loader. A missing unsettled effective view must raise.
    effective, view = current_engine()
    _, selectors = verify_inventory(config, effective, scope, view)
    panel = panel_factory(config)
    probes = []
    for exit_id, tag in zip(scope["exit_ids"], selectors):
        outbound = next(o for o in effective["outbounds"] if o.get("tag") == tag)
        probes.append({"exit_id": exit_id, "outbound_tag": tag, "config_sha256": scope["config_sha256"],
                       "test_outbound": panel.outbound(outbound, effective["outbounds"])})
    after, after_view = current_engine()
    need(after == effective and after_view == view, "SCOPE_ENGINE_DRIFT")
    return observation(config, effective, scope, probes, view)


def verify_route(config, scope, state, fence, receipt, current_engine, *, panel_factory=ScopeProbePanel):
    effective, view = current_engine()
    route, selectors = verify(config, effective, scope, state, fence, receipt, view)
    result = panel_factory(config).route(route["entry"]["inbound_tag"], state["panel_email"])
    need(result.get("outboundTag") in selectors, "SCOPE_ROUTE_DESTINATION")
    after, after_view = current_engine()
    need(after == effective and after_view == view, "SCOPE_ENGINE_DRIFT")
    return {"matched": True, "destination_allowed": True, "physical_path_verified": False}


def collect_health_stock(config, scope, session, *, panel_factory=ScopeProbePanel, receipt_sink=None, scoped_deadline=None):
    from stock_cold_start import StockColdSession
    from scoped_auto import verify_inventory_policy, binding
    need(isinstance(session, StockColdSession), "SCOPE_STOCK_SESSION")
    fresh_deadline=None
    if scoped_deadline is not None:
        from inventory_probe_owner import InventoryProbeWork
        from scoped_deadline import DeadlineStop
        work=getattr(session,"_inventory_active_probe",None)
        if type(work) is not InventoryProbeWork or work.session is not session:
            scoped_deadline.mark_unknown()
            raise DeadlineStop("INVENTORY_FRESH_PROBE_OWNER_REQUIRED")
        fresh_deadline=work.fresh_probe(scoped_deadline)
    sample_start=datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z")
    timing = {} if fresh_deadline is None else {"scoped_deadline":fresh_deadline}
    effective=session.current(**timing)
    _,selectors=verify_inventory_policy(config,effective,scope)
    panel=panel_factory(config)
    successes=[]
    for tag in selectors:
        outbound=next(o for o in effective["outbounds"] if o.get("tag")==tag)
        successes.append(panel.outbound(outbound,effective["outbounds"],
            **({"scoped_deadline":fresh_deadline} if fresh_deadline is not None else {})) is True)
    need(session.current(**timing)==effective,"SCOPE_STOCK_DRIFT")
    count=sum(successes)
    if receipt_sink is not None:
        from runtime_findings import digest
        from stock_cold_start import window_pin
        receipt_sink({"schema":"wm-stock-exit-probes/1","scope_sha256":digest(scope),"config_sha256":scope["config_sha256"],
            "window_sha256":window_pin(session.window),"exit_ids":list(scope["exit_ids"]),"results":successes,
            "sample_started_at":sample_start,
            "sample_completed_at":datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z")})
    return {"healthy_exits":count,"total_exits":2,"node_status":"healthy" if count==2 else "unhealthy"}
