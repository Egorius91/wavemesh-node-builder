import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
from nginx_renderer import render


class ExitHardeningRendererTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((ROOT / "tests/fixtures/config-exit-v2.json").read_text())
        self.config["panel"]["public_ingress"] = False
        self.config["network"]["subscription"].update(
            backend="xui-native", path="/abcdefghij/abcdefghijklmnopqr/", local_port=2096
        )
        self.config["relay_peers"] = [{
            "id": "test", "enabled": True,
            "inbound": {"public_path": "/relay/abcdefghijklmnopqr/", "local_port": 12356},
            "allowed_entry_ips": ["192.0.2.10", "2001:db8::10"],
        }]

    def test_private_exit_keeps_only_configured_relay(self):
        output = render(self.config)
        self.assertIn("proxy_pass http://127.0.0.1:12356;", output)
        self.assertIn("allow 192.0.2.10;", output)
        self.assertIn("allow 2001:db8::10;", output)
        self.assertNotIn(":2096", output)
        self.assertNotIn("/var/www/wavemesh-sub", output)
        self.assertIn("access_log off;", output)
        self.assertIn("error_log /dev/null;", output)

    def test_private_exit_rejects_subscription_alias_or_port(self):
        for kwargs in ({"additional_native_path": "/unused-extra-123/"},
                       {"native_alias": ("/legacy-native-123/", "/private-native-123/")}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                render(self.config, **kwargs)
        self.config["relay_peers"][0]["inbound"]["local_port"] = 2096
        with self.assertRaises(ValueError):
            render(self.config)

    def test_private_exit_rejects_overlapping_panel_path(self):
        self.config["panel"]["path"] = "/relay/"
        with self.assertRaises(ValueError):
            render(self.config)

    def test_legacy_exit_and_entry_keep_existing_subscription(self):
        legacy = copy.deepcopy(self.config)
        del legacy["panel"]["public_ingress"]
        for role in ("exit", "entry"):
            with self.subTest(role=role):
                legacy["node"]["role"] = role
                self.assertIn("proxy_pass http://127.0.0.1:2096;", render(legacy))


if __name__ == "__main__":
    unittest.main()
