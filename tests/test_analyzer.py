
import sys
import unittest
from pathlib import Path

# Add the project's src directory to Python's import path.
PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_DIR / "src"))

from analyzer import analyze_rule, analyze_nacl_entry


class TestSecurityGroupAnalysis(unittest.TestCase):

    def test_public_ssh(self):
        result = analyze_rule("6", 22, 22)
        self.assertEqual(result[0], "CRITICAL")

    def test_public_rdp(self):
        result = analyze_rule("6", 3389, 3389)
        self.assertEqual(result[0], "CRITICAL")

    def test_public_http(self):
        result = analyze_rule("6", 80, 80)
        self.assertEqual(result[0], "MEDIUM")

    def test_public_https(self):
        result = analyze_rule("6", 443, 443)
        self.assertEqual(result[0], "MEDIUM")

    def test_named_tcp_protocol(self):
        result = analyze_rule("tcp", 80, 80)
        self.assertEqual(result[0], "MEDIUM")

    def test_named_udp_protocol(self):
        result = analyze_rule("udp", 53, 53)
        self.assertEqual(result[0], "HIGH")

    def test_all_traffic(self):
        result = analyze_rule("-1", None, None)
        self.assertEqual(result[0], "CRITICAL")


class TestNetworkACLAnalysis(unittest.TestCase):

    def test_public_ssh_inbound(self):
        entry = {
            "RuleAction": "allow",
            "Protocol": "6",
            "CidrBlock": "0.0.0.0/0",
            "Egress": False,
            "PortRange": {"From": 22, "To": 22}
        }

        result = analyze_nacl_entry(entry, "Inbound")
        self.assertEqual(result["severity"], "CRITICAL")

    def test_public_rdp_inbound(self):
        entry = {
            "RuleAction": "allow",
            "Protocol": "6",
            "CidrBlock": "0.0.0.0/0",
            "Egress": False,
            "PortRange": {"From": 3389, "To": 3389}
        }

        result = analyze_nacl_entry(entry, "Inbound")
        self.assertEqual(result["severity"], "CRITICAL")

    def test_public_ephemeral_inbound(self):
        entry = {
            "RuleAction": "allow",
            "Protocol": "6",
            "CidrBlock": "0.0.0.0/0",
            "Egress": False,
            "PortRange": {"From": 1024, "To": 65535}
        }

        result = analyze_nacl_entry(entry, "Inbound")
        self.assertEqual(result["severity"], "HIGH")

    def test_public_ephemeral_outbound(self):
        entry = {
            "RuleAction": "allow",
            "Protocol": "6",
            "CidrBlock": "0.0.0.0/0",
            "Egress": True,
            "PortRange": {"From": 1024, "To": 65535}
        }

        result = analyze_nacl_entry(entry, "Outbound")
        self.assertEqual(result["severity"], "MEDIUM")

    def test_private_https(self):
        entry = {
            "RuleAction": "allow",
            "Protocol": "6",
            "CidrBlock": "10.0.0.0/16",
            "Egress": False,
            "PortRange": {"From": 443, "To": 443}
        }

        result = analyze_nacl_entry(entry, "Inbound")
        self.assertIsNone(result)

    def test_deny_rule_is_ignored(self):
        entry = {
            "RuleAction": "deny",
            "Protocol": "6",
            "CidrBlock": "0.0.0.0/0",
            "Egress": False,
            "PortRange": {"From": 22, "To": 22}
        }

        result = analyze_nacl_entry(entry, "Inbound")
        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main(verbosity=2)

