"""One existing identity on one existing inbound; no panel or rights mutations.

Inputs are independently captured configuration/effective-Xray readbacks. The
caller owns the existing transaction and must qualify execution after applying
its candidate. A stored template alone cannot qualify actual user matching.
"""
from copy import deepcopy
import hashlib
import json
import re
import uuid
from urllib.parse import parse_qs, urlsplit

import xray_template
from auto_route import enabled_exit_tags
from native_subscription import placement_public_profiles
from runtime_state import outbound_payload
from prepared_channels import qualified_effective_config


class ScopeError(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise ScopeError(code)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                                     allow_nan=False).encode()).hexdigest()


def policy_digest(value):
    return digest({k: value.get(k) for k in ("routing", "outbounds", "observatory")})

def parse_scope(value):
    required = {"schema_version", "tenant_id", "node_id", "access_id", "route_id", "exit_ids",
                "node_version", "config_sha256", "public_name"}
    need(isinstance(value, dict) and set(value) == required and type(value["schema_version"]) is int
         and value["schema_version"] == 1, "SCOPE_FORMAT")
    for key in ("tenant_id", "node_id", "access_id", "route_id"):
        need(isinstance(value[key], str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}" if key == "route_id" else r"[A-Za-z0-9_-]{8,128}", value[key]), "SCOPE_ID")
    need(type(value["node_version"]) is int and 1 <= value["node_version"] <= 2147483647, "SCOPE_VERSION")
    need(isinstance(value["config_sha256"], str) and re.fullmatch(r"[a-f0-9]{64}", value["config_sha256"]), "SCOPE_PIN")
    exits = value["exit_ids"]
    need(isinstance(exits, list) and len(exits) == 2
         and all(isinstance(v, str) and re.fullmatch(r"[a-z0-9-]{1,48}", v) for v in exits)
         and len(set(exits)) == 2, "SCOPE_EXITS")
    name = value["public_name"]
    need(isinstance(name, str) and 1 <= len(name) <= 64
         and all(32 <= ord(c) != 127 for c in name), "SCOPE_NAME")
    return deepcopy(value)


def identity(effective, route, state):
    """Prove Xray's actual email, not an assumed panel-to-Xray conversion."""
    tag = route.get("entry", {}).get("inbound_tag")
    need(isinstance(tag, str) and tag.startswith("wm-route-"), "SCOPE_INBOUND")
    rows = [r for r in effective.get("inbounds", []) if r.get("tag") == tag]
    need(len(rows) == 1 and rows[0].get("protocol") == "vless", "SCOPE_EFFECTIVE_INBOUND")
    clients = rows[0].get("settings", {}).get("clients", [])
    email, identifier = state.get("panel_email"), state.get("client_uuid")
    need(isinstance(email, str) and re.fullmatch(r"[A-Za-z0-9_-]{3,128}", email), "SCOPE_EMAIL")
    try:
        need(str(uuid.UUID(identifier)) == identifier, "SCOPE_UUID")
    except (ValueError, TypeError, AttributeError):
        raise ScopeError("SCOPE_UUID") from None
    matching = [c for c in clients if str(c.get("email", "")).casefold() == email.casefold()
                or c.get("id") == identifier]
    need(len(matching) == 1 and matching[0].get("email") == email
         and matching[0].get("id") == identifier, "SCOPE_EFFECTIVE_IDENTITY")
    return tag, email


def binding(config, scope, *, allow_disabled=False):
    scope = parse_scope(scope)
    need(config.get("node", {}).get("role") == "entry", "SCOPE_ENTRY")
    # Never infer scope by route priority or by a different client's profile.
    routes = [r for r in config.get("routes", []) if r.get("id") == scope["route_id"]]
    need(len(routes) == 1 and routes[0].get("kind") == "cascade"
         and routes[0].get("enabled", True) is True, "SCOPE_ROUTE")
    chosen = [e for e in config.get("exits", []) if e.get("id") in scope["exit_ids"]]
    need(len(chosen) == 2 and {e["id"] for e in chosen} == set(scope["exit_ids"])
         and all(type(e.get("enabled", True)) is bool and (allow_disabled or e.get("enabled", True)) for e in chosen), "SCOPE_EXIT_INVENTORY")
    # Distinct IDs alone do not prove different destinations.
    countries = {str(e.get("country", "")).upper() for e in chosen}
    need(countries == {"DE", "DK"}, "SCOPE_EXIT_COUNTRIES")
    endpoints = [e.get("endpoint", {}) for e in chosen]
    need(all(isinstance(e.get("domain"), str) and e["domain"] for e in endpoints)
         and endpoints[0]["domain"].lower() != endpoints[1]["domain"].lower(), "SCOPE_EXIT_DESTINATIONS")
    enabled = deepcopy(config)
    for e in enabled.get("exits", []):
        if e.get("id") in scope["exit_ids"]:
            e["enabled"] = True
    selectors = enabled_exit_tags(enabled, scope["exit_ids"])
    need(len(selectors) == 2, "SCOPE_SELECTORS")
    return routes[0], selectors


def labels(scope):
    suffix = digest({k: scope[k] for k in ("tenant_id", "node_id", "access_id", "route_id")})[:32]
    return "wm-scoped-auto-" + suffix, "wm-balancer-scoped-" + suffix


def metadata(scope):
    return {"schema_version": 1,
            **{k: scope[k] for k in ("tenant_id", "node_id", "access_id", "route_id", "exit_ids", "public_name")}}


def prepare_inventory(config, template, scope):
    """Prepare two existing peers; no route, inbound, identity or URI is added.

    This is the stable pre-provision configuration. A dormant peer must have no
    route/balancer/prepared references. It is not enabled on any working node by
    this compiler. The existing transaction must separately admit any apply.
    """
    scope = parse_scope(scope)
    binding(config, scope, allow_disabled=True)
    need(not config.get("one_access_auto"), "SCOPE_ALREADY_PREPARED")
    xray_template.validate_eu_only(template, config)
    candidate, result = deepcopy(config), xray_template.copy_policy_safe_template(template)
    selectors = []
    for exit_id in scope["exit_ids"]:
        peer = next(e for e in candidate["exits"] if e["id"] == exit_id)
        tag = peer.get("xray", {}).get("outbound_tag")
        if peer.get("enabled", True) is False:
            need(not any(r.get("exit_id") == exit_id or any(p.get("exit_id") == exit_id
                 for p in r.get("prepared_plan", {}).get("paths", [])) for r in config.get("routes", []))
                 and not any(tag in b.get("selector", []) for b in config.get("balancers", []))
                 and not any(r.get("outboundTag") == tag for r in template.get("routing", {}).get("rules", []))
                 and not any(any(tag.startswith(v) for v in b.get("selector", []))
                             for b in template.get("routing", {}).get("balancers", [])), "SCOPE_DORMANT_REFERENCED")
            peer["enabled"] = True
        wanted = outbound_payload(peer, {"routing": {"outbound_tag": tag}})
        matches = [o for o in result.get("outbounds", []) if o.get("tag") == tag]
        need(not matches or matches == [wanted], "SCOPE_OUTBOUND_DRIFT")
        if not matches:
            result.setdefault("outbounds", []).append(wanted)
        selectors.append(tag)
    xray_template.validate_exit_selectors(result, selectors)
    observatory = result.setdefault("observatory", {})
    observatory.update({"subjectSelector": list(dict.fromkeys(observatory.get("subjectSelector", []) + selectors)),
        "probeURL": xray_template.AUTO_PROBE_URL, "probeInterval": xray_template.AUTO_PROBE_INTERVAL,
        "enableConcurrency": True})
    candidate["one_access_auto"] = metadata(scope)
    xray_template.validate_eu_only(result, candidate)
    return candidate, result


def verify_inventory(config, effective, scope, runtime_view):
    scope = parse_scope(scope)
    qualified_effective_config(effective, runtime_view)
    return verify_inventory_policy(config, effective, scope)


def verify_inventory_policy(config, effective, scope):
    scope = parse_scope(scope)
    need(digest(config) == scope["config_sha256"], "SCOPE_CONFIG_PIN")
    need(config.get("one_access_auto") == metadata(scope), "SCOPE_METADATA")
    route, selectors = binding(config, scope)
    for exit_id, tag in zip(scope["exit_ids"], selectors):
        peer = next(e for e in config["exits"] if e["id"] == exit_id)
        wanted = outbound_payload(peer, {"routing": {"outbound_tag": tag}})
        need([o for o in effective.get("outbounds", []) if o.get("tag") == tag] == [wanted], "SCOPE_OUTBOUND_DRIFT")
    xray_template.validate_eu_only(effective, config)
    need(set(selectors).issubset(effective.get("observatory", {}).get("subjectSelector", [])), "SCOPE_OBSERVATORY")
    return route, selectors


def completed(fence, state, scope):
    keys = ("tenant_id", "node_id", "access_id")
    need(all(fence.get(k) == scope[k] for k in keys) and fence.get("schema_version") in {2, 3}
         and fence.get("execution_complete") is True and state.get("access_id") == scope["access_id"]
         and state.get("desired_version") == fence.get("version"), "SCOPE_COMPLETED_FENCE")
    need(all(type(fence.get(k)) is int and fence[k] >= 1 for k in ("version", "generation", "entitlement_revision"))
         and isinstance(fence.get("command_id"), str) and re.fullmatch(r"[A-Za-z0-9_-]{8,128}", fence["command_id"])
         and isinstance(fence.get("placement_id"), str) and re.fullmatch(r"(?:legacy:)?[A-Za-z0-9_-]{1,128}", fence["placement_id"])
         and isinstance(fence.get("plan_hash"), str) and re.fullmatch(r"[a-f0-9]{64}", fence["plan_hash"]), "SCOPE_FENCE_BINDING")
    return {k: fence[k] for k in ("command_id", "placement_id", "generation", "entitlement_revision", "plan_hash")} | {"desired_version": fence["version"]}


def receipt_for(scope, fence, state, rule, balancer):
    return {"schema_version": 1, "scope_sha256": digest(scope), **completed(fence, state, scope),
            "client_identity_sha256": digest({k: state[k] for k in ("client_uuid", "panel_email", "sub_id")}),
            "rule_sha256": digest(rule), "balancer_sha256": digest(balancer)}


def prepare(config, template, effective, scope, state, fence, runtime_view):
    """Post-provision identity binding; stable config/node pin is unchanged."""
    qualified_effective_config(effective, runtime_view)
    return compile_stock_identity(config, template, effective, scope, state, fence)


def compile_stock_identity(config, template, generated_candidate, scope, state, fence):
    """Plan only: generated_candidate is NOT a claimed executing stock view."""
    effective = generated_candidate
    route, selectors = verify_inventory_policy(config, effective, scope)
    completed(fence, state, scope)
    inbound, email = identity(effective, route, state)
    xray_template.validate_eu_only(template, config)
    rule_tag, balancer_tag = labels(scope)
    need(not any(r.get("ruleTag") == rule_tag for r in template.get("routing", {}).get("rules", [])), "SCOPE_ALREADY_PREPARED")
    result = xray_template.copy_policy_safe_template(template)
    rule = {"type": "field", "inboundTag": [inbound], "user": [email], "balancerTag": balancer_tag, "ruleTag": rule_tag}
    balancer = {"tag": balancer_tag, "selector": selectors, "strategy": {"type": "leastPing"}, "fallbackTag": xray_template.BLOCK_TAG}
    result.setdefault("routing", {}).setdefault("rules", []).insert(0, rule)
    result["routing"].setdefault("balancers", []).append(balancer)
    xray_template.validate_eu_only(result, config)
    return result, receipt_for(scope, fence, state, rule, balancer)


def verify(config, effective, scope, state, fence, receipt, runtime_view):
    qualified_effective_config(effective, runtime_view)
    return verify_policy(config, effective, scope, state, fence, receipt)


def verify_policy(config, effective, scope, state, fence, receipt):
    route, selectors = verify_inventory_policy(config, effective, scope)
    inbound, email = identity(effective, route, state)
    tag, balance = labels(scope)
    rule = {"type": "field", "inboundTag": [inbound], "user": [email], "balancerTag": balance, "ruleTag": tag}
    balancer = {"tag": balance, "selector": selectors, "strategy": {"type": "leastPing"}, "fallbackTag": xray_template.BLOCK_TAG}
    need([r for r in effective["routing"].get("rules", []) if r.get("ruleTag") == tag] == [rule], "SCOPE_RULE")
    need([b for b in effective["routing"].get("balancers", []) if b.get("tag") == balance] == [balancer], "SCOPE_BALANCER")
    need(receipt == receipt_for(scope, fence, state, rule, balancer), "SCOPE_RECEIPT_BINDING")
    return route, selectors


def public_profile(config, effective, scope, state, native, fence, receipt, runtime_view):
    route, _ = verify(config, effective, scope, state, fence, receipt, runtime_view)
    return placement_public_profiles(config, state["client_uuid"], native,
        selected_route_id=route["id"], public_name=scope["public_name"])


def observation(config, effective, scope, probes, runtime_view):
    _, selectors = verify_inventory(config, effective, scope, runtime_view)
    need(isinstance(probes, list) and len(probes) == 2, "SCOPE_PROBE_COUNT")
    need({p.get("exit_id") for p in probes} == set(scope["exit_ids"]), "SCOPE_PROBE_IDENTITY")
    for row in probes:
        index = scope["exit_ids"].index(row["exit_id"])
        need(set(row) == {"exit_id", "outbound_tag", "config_sha256", "test_outbound"}
             and row["outbound_tag"] == selectors[index] and row["config_sha256"] == scope["config_sha256"]
             and type(row["test_outbound"]) is bool, "SCOPE_PROBE_BINDING")
    count = sum(p["test_outbound"] is True for p in probes)
    return {"healthy_exits": count, "total_exits": 2,
            "node_status": "healthy" if count == 2 else "unhealthy"}


def public_profile_stock(config, session, scope, state, native, fence, receipt):
    # The stock kernel/cold-start object is a different evidence contract.
    from stock_cold_start import StockColdSession
    need(isinstance(session, StockColdSession), "SCOPE_STOCK_SESSION")
    effective = session.current()
    route, _ = verify_policy(config, effective, scope, state, fence, receipt)
    result = placement_public_profiles(config, state["client_uuid"], native,
        selected_route_id=route["id"], public_name=scope["public_name"])
    need(session.current() == effective, "SCOPE_STOCK_DRIFT")
    return result
