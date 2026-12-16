import configparser
import unittest

from backend.database import ROOT


def unit(name):
    values = configparser.ConfigParser(strict=False, interpolation=None)
    values.optionxform = str
    values.read(ROOT / "deploy" / name, encoding="utf-8")
    return values


class DeploymentConfigTest(unittest.TestCase):
    def test_service_isolated_limits_without_firewall_capability(self):
        service = unit("cyberguard.service")["Service"]
        self.assertEqual(service["MemoryMax"], "128M")
        self.assertEqual(service["CPUQuota"], "15%")
        self.assertEqual(service["Nice"], "10")
        self.assertEqual(service["User"], "cyberguard")
        self.assertEqual(service["ProtectSystem"], "strict")
        self.assertEqual(service["PrivateTmp"], "true")
        self.assertEqual(service["CapabilityBoundingSet"], "")
        self.assertEqual(service["ReadWritePaths"], "/opt/cyberguard/data")

    def test_firewall_socket_is_tied_to_dedicated_helper(self):
        sock = unit("cyberguard-firewall.socket")["Socket"]
        service = unit("cyberguard-firewall@.service")["Service"]
        self.assertEqual(sock["SocketGroup"], "cyberguard")
        self.assertEqual(sock["SocketMode"], "0660")
        self.assertEqual(sock["Accept"], "yes")
        self.assertEqual(service["CapabilityBoundingSet"], "CAP_NET_ADMIN")
        self.assertEqual(service["StandardInput"], "socket")
        self.assertEqual(service["InaccessiblePaths"], "/opt/cyberguard/data")
