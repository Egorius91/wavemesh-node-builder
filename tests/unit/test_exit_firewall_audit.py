import json
import subprocess
import tempfile
import sys
import unittest
from ipaddress import ip_address
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts/lib"))
from exit_firewall import assigned_interface, audit, endpoint, networkd_socket, public_ssh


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



class DHCPClientTests(unittest.TestCase):
    def setUp(self):
        self.row = ('udp UNCONN 0 0 192.0.2.22%eth0:68 0.0.0.0:* '
                    'users:(("systemd-network",pid=657,fd=24)) uid:998 ino:11745 sk:3 cgroup:/system.slice/systemd-networkd.service <->')

    @patch("exit_firewall.networkd_socket", return_value=True)
    @patch("exit_firewall.assigned_interface", return_value=True)
    def test_scoped_ipv4_on_either_link_and_ipv6_link_local(self, interface, owner):
        for addr, link, port, peer in [("192.0.2.22", "eth0", 68, "0.0.0.0:*"),
                                       ("10.0.0.4", "eth1", 68, "0.0.0.0:*"),
                                       ("fe80::1", "eth2", 546, "[::]:*")]:
            host = f"{addr}%{link}" if port == 68 else f"[{addr}%{link}]"
            row = self.row.replace("192.0.2.22%eth0:68 0.0.0.0:*", f"{host}:{port} {peer}")
            with self.subTest(link=link):
                self.assertEqual(public_ssh(row, set()), set())
                interface.assert_called_with(ip_address(addr), link)
                owner.assert_called_with(657, 24, 11745)

    @patch("exit_firewall.networkd_socket", return_value=True)
    @patch("exit_firewall.assigned_interface", return_value=True)
    def test_ss_zone_after_bracket_with_v6only_metadata(self, interface, owner):
        row = ('udp UNCONN 0 0 [fe80::12]%ens7:546 [::]:* '
               'users:(("systemd-network",pid=1234,fd=29)) uid:998 ino:54321 '
               'sk:5 cgroup:/system.slice/systemd-networkd.service v6only:1 <->')
        self.assertEqual(public_ssh(row, set()), set())
        interface.assert_called_once_with(ip_address("fe80::12"), "ens7")
        owner.assert_called_once_with(1234, 29, 54321)
        owner.return_value = False
        with self.assertRaisesRegex(ValueError, "unverified DHCP"):
            public_ssh(row, set())

    @patch("exit_firewall.networkd_socket", return_value=True)
    @patch("exit_firewall.assigned_interface", return_value=True)
    def test_rejects_double_zone_and_malformed_brackets_before_owner_lookup(self, interface, owner):
        for host in ("[fe80::12%ens7]%ens7", "[fe80::12%ens7]%ens8",
                     "[fe80::12]%ens7%ens8", "[[fe80::12]]%ens7",
                     "[fe80::12%ens7", "fe80::12]%ens7", "[fe80::12]%",
                     "[fe80::12%]","fe80::12%ens7", "[192.0.2.22]%ens7",
                     "[::]%ens7"):
            row = self.row.replace("192.0.2.22%eth0:68 0.0.0.0:*", f"{host}:546 [::]:*")
            with self.subTest(host=host), self.assertRaises(ValueError):
                public_ssh(row, set())
        interface.assert_not_called()
        owner.assert_not_called()

    def test_general_endpoint_formats_remain_strict(self):
        for value, expected in {
            "*:443": (None, None, 443),
            "0.0.0.0:22": (ip_address("0.0.0.0"), None, 22),
            "[::]:22": (ip_address("::"), None, 22),
            "127.0.0.1:48901": (ip_address("127.0.0.1"), None, 48901),
            "[::1]:48901": (ip_address("::1"), None, 48901),
            "192.0.2.22%ens7:68": (ip_address("192.0.2.22"), "ens7", 68),
            "[fe80::12%ens7]:546": (ip_address("fe80::12"), "ens7", 546),
            "[fe80::12]%ens7:546": (ip_address("fe80::12"), "ens7", 546),
        }.items():
            with self.subTest(value=value):
                self.assertEqual(endpoint(value), expected)
        for value in ("[::1:22", "::1]:22", "*%ens7:443", "[::]:65536", "127.0.0.1:0"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                endpoint(value)

    @patch("exit_firewall.networkd_socket", return_value=True)
    @patch("exit_firewall.assigned_interface", return_value=True)
    def test_refuses_unscoped_wildcard_wrong_protocol_and_multiple_owners(self, interface, owner):
        variants = [
            ("192.0.2.22%eth0:68", "0.0.0.0%eth0:68"),
            ("192.0.2.22%eth0:68", "*:68"),
            ("192.0.2.22%eth0:68", "192.0.2.22:68"),
            ("192.0.2.22%eth0:68", "192.0.2.22%eth0:67"),
            ("192.0.2.22%eth0:68", "[2001:db8::1%eth0]:546"),
            ("192.0.2.22%eth0:68", "192.0.2.22%eth0:546"),
            ("UNCONN", "ESTAB"),
            ("0.0.0.0:*", "192.0.2.1:67"),
            ("ino:11745", "sk:11745"),
            ("systemd-network\",pid", "spoof\",pid"),
            ('fd=24))', 'fd=24),("other",pid=42,fd=9))'),
        ]
        for old, new in variants:
            with self.subTest(new=new), self.assertRaises(ValueError):
                public_ssh(self.row.replace(old, new), set())

    @patch("exit_firewall.networkd_socket", return_value=False)
    @patch("exit_firewall.assigned_interface", return_value=True)
    def test_same_process_name_without_verified_binary_service_and_fd_fails(self, interface, owner):
        with self.assertRaisesRegex(ValueError, "unverified DHCP"):
            public_ssh(self.row, set())
        owner.assert_called_once_with(657, 24, 11745)

    @patch("exit_firewall.networkd_socket", return_value=True)
    @patch("exit_firewall.assigned_interface", return_value=False)
    def test_wrong_interface_fails_even_with_real_owner(self, interface, owner):
        with self.assertRaisesRegex(ValueError, "unverified DHCP"):
            public_ssh(self.row, set())
        owner.assert_not_called()

    @patch("exit_firewall.socket.if_nametoindex", return_value=3)
    @patch("exit_firewall.subprocess.check_output")
    def test_interface_uses_kernel_index_and_exact_assigned_address(self, run, index):
        address = ip_address("192.0.2.22")
        row = {"ifindex": 3, "ifname": "eth0", "addr_info": [{"local": str(address), "scope": "global"}]}
        run.return_value = json.dumps([row]).encode()
        self.assertTrue(assigned_interface(address, "eth0"))
        self.assertEqual(run.call_args.args[0], ["/usr/sbin/ip", "-j", "-4", "address", "show", "dev", "eth0"])
        self.assertFalse(assigned_interface(ip_address("192.0.2.23"), "eth0"))
        run.return_value = json.dumps([{**row, "ifindex": 4}]).encode()
        self.assertFalse(assigned_interface(address, "eth0"))

    @unittest.skipUnless(sys.platform == "linux", "requires Linux procfs-shaped symlinks")
    def test_file_identity_service_and_socket_inode(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            process = root / "657"
            (process / "fd").mkdir(parents=True)
            fixed = Path("/usr/bin/true")  # root-owned executable used as a harmless identity fixture
            exe = process / "exe"
            exe.symlink_to(fixed)
            fd = process / "fd" / "24"
            fd.symlink_to("socket:[11745]")
            cgroup = process / "cgroup"
            cgroup.write_text("0::/system.slice/systemd-networkd.service\n", encoding="ascii")
            self.assertTrue(networkd_socket(657, 24, 11745, proc=root, networkd=fixed))
            self.assertFalse(networkd_socket(657, 24, 11746, proc=root, networkd=fixed))
            cgroup.write_text("0::/system.slice/unrelated.service\n", encoding="ascii")
            self.assertFalse(networkd_socket(657, 24, 11745, proc=root, networkd=fixed))
            cgroup.write_text("0::/system.slice/systemd-networkd.service\n", encoding="ascii")
            exe.unlink()
            exe.symlink_to("/usr/bin/false")
            self.assertFalse(networkd_socket(657, 24, 11745, proc=root, networkd=fixed))


class IPv4OnlyManagementTests(unittest.TestCase):
    def test_real_numbered_ufw_ssh_and_socket_activation_formats(self):
        rules = ("Status: active\n\n     To                         Action      From\n"
                 "     --                         ------      ----\n"
                 "[ 1] 22/tcp                     LIMIT IN    192.0.2.7                 # admin\n"
                 "[ 2] 80/tcp (v6)                ALLOW IN    Anywhere (v6)\n")
        v4 = 'tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=5,fd=3),("systemd",pid=1,fd=7)) ino:42'
        v6 = 'tcp LISTEN 0 4096 [::]:22 [::]:* users:(("systemd",pid=1,fd=8)) ino:43'
        session = "192.0.2.7 59001 192.0.2.11 22"
        audit(rules, "before", 48901, v4, (22,), session)
        with self.assertRaisesRegex(ValueError, "source-restricted ACL"):
            audit(rules, "before", 48901, v4+"\n"+v6, (22,), session)
        audit(rules+"[ 3] 22/tcp (v6) ALLOW IN 2001:db8::7/128\n", "before", 48901, v4+"\n"+v6, (22,), session)


@unittest.skipUnless(sys.platform == "linux", "requires Linux shell semantics")
class PrivateExitShellTests(unittest.TestCase):
    def test_synthetic_install_and_repair(self):
        script = Path(__file__).resolve().with_name("test_exit_hardening.sh")
        subprocess.run(["bash", str(script)], cwd=script.parents[2], check=True, timeout=60)


if __name__ == "__main__":
    unittest.main()
