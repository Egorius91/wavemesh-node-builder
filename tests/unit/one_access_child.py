"""Isolated test runtime. No network, configuration, customer data or credentials."""
from datetime import datetime
import hashlib
import json
from pathlib import Path
import sys


def produce(request, output, root):
    def sha(obj):
        return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()

    p = json.loads(request.read_text(encoding="utf-8"))
    assert p["operation"] == "access.update_entitlements" and p["enabled"] is False
    assert p["access_id"] == "access_fixture" and p["traffic_budget"] is None
    data = {k: p[k] for k in ("schema_version", "placement_id", "generation", "entitlement_revision",
                             "plan_hash", "command_id", "quota_protocol_version", "traffic_budget")}
    counters = [] if p["expected_version"] == 0 else [
        {"identity_hash": "e" * 64, "up_bytes": "300", "down_bytes": "400"}]
    material = dict(data, enabled=False, desired_version=p["desired_version"], client_exists=bool(counters),
                    disabled_identity_count=len(counters), quota_history_complete=True,
                    inventory_hash=sha(counters), traffic_counters=counters)
    binding = dict(data, access_id=p["access_id"], version=p["desired_version"], tenant_id=p["tenant_id"],
                   node_id=p["node_id"], expected_version=p["expected_version"])
    time = datetime.fromisoformat(p["expires_at"].replace("Z", "+00:00"))
    canonical = dict(binding, operation=p["operation"], enabled=False, device_limit=p["device_limit"],
                     expires_at_ms=int(time.timestamp() * 1000), quota_bytes=0)
    fence = dict(binding, execution_complete=True, quota_epochs={}, quota_counters=counters,
                 quota_history_complete=True, quota_material=material, quota_material_hash=sha(material),
                 placement_payload_hash=sha(canonical))
    (root / "access_fixture.fence").write_text(json.dumps(fence), encoding="utf-8")
    output.write_text(json.dumps(material), encoding="utf-8")


if __name__ == "__main__":
    produce(*(Path(path) for path in sys.argv[1:]))
