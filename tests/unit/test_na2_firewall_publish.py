"""Private Entry publication guards, with real installer shell control flow."""

import ipaddress
from pathlib import Path
import shutil
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import exit_firewall as firewall

PRIVATE = "\n".join(("Status: active", "[ 1] 48920/tcp DENY IN Anywhere", "[ 2] 2096/tcp DENY IN Anywhere",
                     "[ 3] 48920/tcp (v6) DENY IN Anywhere (v6)", "[ 4] 2096/tcp (v6) DENY IN Anywhere (v6)"))
HTTP = "\n[ 5] 80/tcp ALLOW IN Anywhere\n[ 6] 80/tcp (v6) ALLOW IN Anywhere (v6)"
HTTPS = "\n[ 7] 198.51.100.10/32 443/tcp ALLOW IN Anywhere\n[ 8] 2001:db8::1 443/tcp ALLOW IN Anywhere (v6)"
LISTENERS = "\n".join(f'tcp LISTEN 0 128 {host}:{port} *:* users:(("nginx",pid=20,fd=5))'
                      for host in ("0.0.0.0", "[::]") for port in (80, 443))
PUBLISHED = "198.51.100.10\n2001:db8::1"


class NumberedRules(unittest.TestCase):
    def audit(self, acl, phase, published=PUBLISHED):
        firewall.audit_private_entry(acl, phase, 48920, LISTENERS, published=published)

    def test_exact_address_variants(self):
        for ipv6 in ("2001:db8::1 443/tcp ALLOW IN Anywhere (v6)",
                     "2001:db8::1/128 443/tcp (v6) ALLOW IN Anywhere ",
                     "2001:0db8:0:0:0:0:0:1 443/tcp ALLOW IN Anywhere"):
            with self.subTest(ipv6=ipv6):
                self.audit(PRIVATE + HTTP + HTTPS.split("\n[ 8]", 1)[0] + "\n[ 8] " + ipv6, "web443")
        self.audit(PRIVATE + HTTP + "\n[ 7] 198.51.100.10 443/tcp ALLOW IN Anywhere", "web443", "198.51.100.10")
        self.assertEqual(firewall.entry_owned_allows(PRIVATE + HTTP + HTTPS, 443, ipaddress.ip_address("2001:db8::1")), 1)

    def test_blocks_before_publication(self):
        rejected = (("pre80", HTTP), ("pre80", "\n[ 0] 80 ALLOW IN Anywhere"),
                    ("fenced", "\n[ 0] 443/tcp ALLOW IN Anywhere"),
                    ("pre443", HTTP + "\n[ 0] 198.51.100.0/24 443/tcp DENY IN Anywhere"),
                    ("pre443", HTTP + "\n[ 0] 80,443/tcp REJECT IN Anywhere"),
                    ("pre443", HTTP + "\n[ 0] 440:449/tcp REJECT IN Anywhere"))
        for phase, extra in rejected:
            with self.subTest(phase=phase, extra=extra):
                with self.assertRaises(ValueError):
                    self.audit(PRIVATE + extra, phase)

    def test_first_applicable_rule_is_required(self):
        for earlier in ("443/tcp REJECT IN Anywhere", "198.51.100.0/24 443/tcp DENY IN Anywhere",
                        "2001:db8::1/128 443/tcp DENY IN Anywhere (v6)", "80/tcp REJECT IN 192.0.2.77",
                        "Anywhere DENY IN 192.0.2.77"):
            with self.subTest(earlier=earlier), self.assertRaises(ValueError):
                self.audit(PRIVATE + "\n[ 0] " + earlier + HTTP + HTTPS, "web443")
        # A TCP destination block on a different IP, or an IPv6 UDP-only rule,
        # does not shadow a published TCP 443 destination.
        self.audit(PRIVATE + "\n[ 0] 198.51.100.20 443/tcp DENY IN Anywhere\n[ 1] 443/udp (v6) DENY IN Anywhere (v6)"
                   + HTTP + HTTPS, "web443")

    def test_never_claims_other_rules_for_rollback(self):
        acl = (PRIVATE + "\n[ 0] 198.51.100.0/24 443/tcp ALLOW IN Anywhere"
               "\n[ 1] 198.51.100.10 443/tcp ALLOW IN 192.0.2.1")
        self.assertEqual(firewall.entry_owned_allows(acl, 443, ipaddress.ip_address("198.51.100.10")), 0)
        with self.assertRaises(ValueError):
            firewall.entry_owned_allows(PRIVATE + HTTPS + HTTPS, 443, ipaddress.ip_address("198.51.100.10"))
        firewall.assert_entry_web_closed(PRIVATE + HTTP, 443)
        with self.assertRaises(ValueError):
            firewall.assert_entry_web_closed(acl, 443)

    def test_ipv4_ssh_acl_requires_an_ipv4_only_listener(self):
        sockets = "\n".join(f'tcp LISTEN 0 128 {host}:22 *:* users:(("sshd",pid=22,fd=5))'
                            for host in ("0.0.0.0", "[::]"))
        acl = PRIVATE + "\n[ 5] 22/tcp ALLOW IN 192.0.2.10"
        with self.assertRaisesRegex(ValueError, "source-restricted ACL"):
            firewall.audit_private_entry(acl, "fenced", 48920, sockets, (22,), published=PUBLISHED)


class InstallerShell(unittest.TestCase):
    def test_publish_and_reconcile(self):
        bash = shutil.which("bash") if sys.platform != "win32" else Path("C:/Program Files/Git/usr/bin/bash.exe")
        if not bash or not Path(bash).is_file():
            self.skipTest("requires Bash and stock Python")
        cases = (("phases", "disabled", "SHELL_WEB443_PASS"), ("phases", "deny", "SHELL_WEB443_PASS"),
                 ("apt-nginx-listening", "disabled", "SHELL_WEB443_PASS"),
                 ("forwarding-on", "disabled", "SHELL_BLOCKED_BEFORE_WRITES"),
                 ("forward-policy", "disabled", "SHELL_BLOCKED_BEFORE_WRITES"),
                 ("early80", "disabled", "SHELL_BLOCKED_EARLY_80"),
                 ("prepackage-early80", "disabled", "SHELL_BLOCKED_BEFORE_PACKAGES"),
                 ("denied443", "disabled", "SHELL_PRESERVED_EXISTING_REJECT"),
                 ("lost-reply", "disabled", "SHELL_ROLLBACK_HTTPS_ONLY"),
                 ("post-readback-failed", "disabled", "SHELL_ROLLBACK_HTTPS_ONLY"),
                 ("unknown-status", "disabled", "SHELL_STOPPED_UNKNOWN_WITHOUT_BLIND_DELETE"))
        for case, policy, output in cases:
            with self.subTest(case=case, policy=policy):
                result = subprocess.run([str(bash), "--noprofile", "--norc", "tests/fixtures/na2_firewall_publish.sh", case, policy],
                                        cwd=ROOT, capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(output, result.stdout)


if __name__ == "__main__":
    unittest.main()
