import unittest
from pathlib import Path

from cisco_check import check, main, parse, port_names

SAMPLES = Path(__file__).parent / "samples"


def problems(text):
    return " | ".join(f"{p} @ {where}" for _, p, where, _ in check(parse(text)))


class Tests(unittest.TestCase):
    def test_weak_sample_triggers_every_check(self):
        found = problems((SAMPLES / "weak-switch.txt").read_text())
        for text in ("enable secret", "User accounts", "plain text", "Telnet", "needs no password", "Any IP address",
                     "never log out", "'public'", "(RW)", "web interface", "banner", "port security", "native VLAN",
                     "no fixed mode"):
            self.assertIn(text, found)

    def test_hardened_sample_is_clean(self):
        self.assertEqual(problems((SAMPLES / "hardened-switch.txt").read_text()), "")

    def test_port_names(self):
        self.assertEqual(port_names("range fa0/3 - 5, g0/1"), ["fa0/3", "fa0/4", "fa0/5", "gi0/1"])
        self.assertEqual(port_names("FastEthernet0/3"), ["fa0/3"])
        self.assertEqual(port_names("g0/1.10"), ["gi0/1.10"])

    def test_port_security_set_by_range_counts(self):
        found = problems("interface FastEthernet0/3\n switchport mode access\n"
                         "interface range fa0/3 - 4\n switchport port-security\n")
        self.assertNotIn("port security", found)

    def test_port_security_options_alone_do_not_enable_it(self):
        found = problems("interface fa0/3\n switchport mode access\n switchport port-security maximum 1\n")
        self.assertIn("port security accept any device @ fa0/3", found)

    def test_ssh_and_telnet_together_is_still_telnet(self):
        self.assertIn("Telnet", problems("line vty 0 4\n transport input ssh telnet\n"))

    def test_ssh_version_2_is_checked(self):
        self.assertIn("SSH version 2", problems("line vty 0 4\n transport input ssh\n"))

    def test_banner_text_is_not_read_as_commands(self):
        self.assertNotIn("web interface", problems("banner motd #\nip http server\n#\nhostname R1\n"))

    def test_router_ports_are_not_judged_as_switch_ports(self):
        self.assertNotIn("fixed mode", problems("interface g0/1\n no shutdown\n"))

    def test_exit_codes(self):
        self.assertEqual(main([str(SAMPLES / "hardened-switch.txt")]), 0)
        self.assertEqual(main([str(SAMPLES / "weak-switch.txt")]), 1)
        self.assertEqual(main(["no-such-file.txt"]), 2)


if __name__ == "__main__":
    unittest.main()
