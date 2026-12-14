"""Only synthetic domains and paths. No live enrollment or subscriptions."""
import hashlib
from pathlib import Path
import sys
import unittest
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "agent"))
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import node_agent
import nginx_renderer


class SubscriptionEdgeTests(unittest.TestCase):
    def setUp(self):
        self.path = "/abcdefghij/abcdefghijklmnopqr/"
        self.node = {"node": {"role": "entry"}, "server": {"domain": "test.example"},
                     "panel": {"path": "/panel-test-only/"},
                     "network": {"subscription": {"edge_v1": True, "backend": "xui-native", "path": self.path}}}
        self.key = hashlib.sha256(("test.example" + self.path[:-1]).encode()).hexdigest()
        self.proof = hashlib.sha256(("ready/" + self.key).encode()).hexdigest().encode()

    def heartbeat(self):
        agent = Mock()
        agent.last_health_state = {"node_status": "healthy"}
        agent.config.command_mode = "observe"
        agent.config.auth_mode = "mtls"
        agent.config.observed_version = 1
        agent.last_mtls_status = {}
        agent.config.runtime_finding_mode = "disabled"
        agent.last_finding_status = {}
        with patch.object(node_agent, "read_json_file", return_value=self.node):
            return node_agent.NodeAgent.build_heartbeat_payload(agent)

    @patch.object(node_agent.http.client, "HTTPSConnection")
    def test_registration_retry_and_loss(self, connection):
        response = connection.return_value.getresponse.return_value
        response.status = 404
        first = self.heartbeat()
        self.assertEqual(first["status"], "degraded")
        self.assertEqual(first["capabilities"]["subscription_edge_v1"], self.key)
        self.assertNotIn(self.path, str(first))
        response.status = 200
        response.read.return_value = self.proof
        for _ in range(2):
            self.assertEqual(self.heartbeat()["status"], "active")
        connection.assert_called_with("wmsub.duckdns.org", timeout=8)
        connection.return_value.request.assert_called_with(
            "GET", "/n/" + self.key + self.path + "check", headers={"User-Agent": "WaveMesh-Check"})
        response.status = 302
        self.assertEqual(self.heartbeat()["status"], "degraded")
        response.status = 200
        response.read.return_value = b"wrong"
        self.assertEqual(self.heartbeat()["status"], "degraded")
        connection.return_value.request.side_effect = TimeoutError()
        self.assertEqual(self.heartbeat()["status"], "degraded")
        self.assertEqual(connection.return_value.close.call_count, 6)

    @patch.object(node_agent.http.client, "HTTPSConnection")
    def test_old_nodes_unchanged_and_invalid_blocked(self, connection):
        sub = self.node["network"]["subscription"]
        sub["path"] = "/wrong/"
        self.assertEqual(self.heartbeat()["status"], "degraded")
        sub.pop("edge_v1")
        self.assertEqual(self.heartbeat()["status"], "active")
        self.assertNotIn("subscription_edge_v1", self.heartbeat()["capabilities"])
        connection.assert_not_called()

    def test_nginx_proof_binding(self):
        rendered = nginx_renderer.render(self.node)
        self.assertIn("add_header X-WM-Route " + self.key + " always;", rendered)
        self.assertIn("access_log off;", rendered)
        self.assertIn("error_log /dev/null;", rendered)
        self.node["server"]["domain"] = "other.example"
        self.assertNotIn(self.key, nginx_renderer.render(self.node))
        del self.node["network"]["subscription"]["edge_v1"]
        self.assertNotIn("X-WM-Route", nginx_renderer.render(self.node))


if __name__ == "__main__":
    unittest.main()
