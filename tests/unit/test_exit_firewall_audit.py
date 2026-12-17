import subprocess
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts/lib"))
from exit_firewall import audit, public_ssh


class PrivateFirewallTests(unittest.TestCase):
    def setUp(self):
        self.rows = (
            "Status: active\n[ 1] 2222/tcp LIMIT IN 192.0.2.0/24\n"
            "[ 2] 2222/tcp (v6) ALLOW IN 2001:db8::/64\n"
        )
        self.public = (
            'tcp LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=10,fd=3))\n'
            'tcp LISTEN 0 128 [::]:2222 [::]:* users:(("sshd",pid=10,fd=4))'
        )
        self.session = "192.0.2.7 59001 192.0.2.11 2222"

    def test_scoped_acl_and_dual_stack_listeners(self):
        audit(self.rows, "before", 48901, self.public, (2222,), self.session)

    def test_scoped_acl_does_not_cover_other_family_or_current_source(self):
        with self.assertRaises(ValueError):
            audit(self.rows.split("[ 2]")[0], "before", 48901, self.public, (2222,), self.session)
        with self.assertRaises(ValueError):
            audit(self.rows, "before", 48901, self.public, (2222,), self.session.replace("192.0.2.7", "198.51.100.7"))

    def test_earlier_ssh_deny_is_not_overridden(self):
        rows = self.rows.replace("[ 1]", "[ 9] 2222/tcp DENY IN 192.0.2.0/24\n[ 1]")
        with self.assertRaises(ValueError):
            audit(rows, "before", 48901, self.public, (2222,), self.session)

    def test_refuses_unrelated_allows_even_when_expected_rules_exist(self):
        for line in ("9000/tcp ALLOW IN Anywhere", "Anywhere ALLOW FWD Anywhere",
                     "2222/tcp ALLOW IN 0.0.0.0/0", "48901/tcp (v6) ALLOW IN 2001:db8::/64"):
            with self.subTest(line=line), self.assertRaises(ValueError):
                audit(self.rows + "[ 3] " + line, "before", 48901, self.public, (2222,))

    def test_local_sshd_does_not_require_a_public_acl(self):
        local = 'tcp LISTEN 0 128 127.0.0.1:2222 0.0.0.0:* users:(("sshd",pid=10,fd=3))'
        audit("Status: active\n", "before", 48901, local, (2222,))
        self.assertEqual(public_ssh(local, {2222}), set())

    def test_unrelated_public_socket_is_refused(self):
        for line in ('tcp LISTEN 0 128 [::]:48901 [::]:* users:(("x-ui",pid=8,fd=3))',
                     'udp UNCONN 0 0 0.0.0.0:2222 0.0.0.0:*',
                     'tcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:* users:(("other",pid=8,fd=3))'):
            with self.subTest(line=line), self.assertRaises(ValueError):
                public_ssh(line, {2222})


@unittest.skipUnless(sys.platform == "linux", "requires Linux shell semantics")
class PrivateExitShellTests(unittest.TestCase):
    def test_synthetic_install_and_repair(self):
        script = Path(__file__).resolve().with_name("test_exit_hardening.sh")
        subprocess.run(["bash", str(script)], cwd=script.parents[2], check=True, timeout=60)


if __name__ == "__main__":
    unittest.main()
