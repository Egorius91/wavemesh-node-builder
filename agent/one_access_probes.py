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
    def form(self, operation, payload):
        need(operation in {"testOutbound", "routeTest"}, "SCOPE_PROBE_OPERATION")
        raw = parse.urlencode(payload).encode()
        need(len(raw) <= 1048576, "SCOPE_PROBE_LIMIT")
        req = request.Request(self.base + "/panel/api/xray/" + operation, data=raw, method="POST",
            headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/x-www-form-urlencoded"})
        class NoRedirect(request.HTTPRedirectHandler):
            def redirect_request(self, *_a, **_kw):
                return None
        try:
            with request.build_opener(NoRedirect).open(req, timeout=20) as response:
                body = response.read(1048577)
            need(len(body) <= 1048576, "SCOPE_PROBE_LIMIT")
            result = json.loads(body, object_pairs_hook=unique_object,
                parse_constant=lambda _v: (_ for _ in ()).throw(ValueError()))
            need(isinstance(result, dict) and result.get("success") is True, "SCOPE_PROBE_ENVELOPE")
            return result
        except Exception:
            raise ValueError("SCOPE_PROBE_UNKNOWN") from None

    def outbound(self, outbound, all_outbounds):
        result = self.form("testOutbound", {"outbound": json.dumps(outbound, separators=(",", ":")),
            "allOutbounds": json.dumps(all_outbounds, separators=(",", ":")), "mode": "real"})
        return extract_test_outbound(result)["success"] is True

    def route(self, inbound_tag, email):
        result = self.form("routeTest", {"domain": "example.com", "port": "443", "network": "tcp",
                                        "inboundTag": inbound_tag, "email": email})
        obj = result.get("obj")
        if isinstance(obj, str):
            obj = json.loads(obj, object_pairs_hook=unique_object)
        need(isinstance(obj, dict) and obj.get("matched") is True, "SCOPE_ROUTE_UNMATCHED")
        return obj


def collect_health(config, scope, current_engine, *, panel_factory=ScopeProbePanel):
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


def collect_health_stock(config, scope, session, *, panel_factory=ScopeProbePanel, receipt_sink=None):
    from stock_cold_start import StockColdSession
    from scoped_auto import verify_inventory_policy, binding
    need(isinstance(session, StockColdSession), "SCOPE_STOCK_SESSION")
    sample_start=datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z")
    effective=session.current()
    _,selectors=verify_inventory_policy(config,effective,scope)
    panel=panel_factory(config)
    successes=[]
    for tag in selectors:
        outbound=next(o for o in effective["outbounds"] if o.get("tag")==tag)
        successes.append(panel.outbound(outbound,effective["outbounds"]) is True)
    need(session.current()==effective,"SCOPE_STOCK_DRIFT")
    count=sum(successes)
    if receipt_sink is not None:
        from runtime_findings import digest
        from stock_cold_start import window_pin
        receipt_sink({"schema":"wm-stock-exit-probes/1","scope_sha256":digest(scope),"config_sha256":scope["config_sha256"],
            "window_sha256":window_pin(session.window),"exit_ids":list(scope["exit_ids"]),"results":successes,
            "sample_started_at":sample_start,
            "sample_completed_at":datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z")})
    return {"healthy_exits":count,"total_exits":2,"node_status":"healthy" if count==2 else "unhealthy"}
