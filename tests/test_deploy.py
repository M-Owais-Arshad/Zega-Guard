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
        service = unit("zega-guard.service")["Service"]
        self.assertEqual(service["MemoryMax"], "128M")
        self.assertEqual(service["CPUQuota"], "15%")
        self.assertEqual(service["Nice"], "10")
        self.assertEqual(service["User"], "zega-guard")
        self.assertEqual(service["ProtectSystem"], "strict")
        self.assertEqual(service["PrivateTmp"], "true")
        self.assertEqual(service["CapabilityBoundingSet"], "")
        self.assertEqual(service["ReadWritePaths"], "/opt/zega-guard/data")

    def test_firewall_socket_is_tied_to_dedicated_helper(self):
        sock = unit("zega-guard-firewall.socket")["Socket"]
        service = unit("zega-guard-firewall@.service")["Service"]
        self.assertEqual(sock["SocketGroup"], "zega-guard")
        self.assertEqual(sock["SocketMode"], "0660")
        self.assertEqual(sock["Accept"], "yes")
        self.assertEqual(service["CapabilityBoundingSet"], "CAP_NET_ADMIN")
        self.assertEqual(service["StandardInput"], "socket")
        self.assertEqual(service["InaccessiblePaths"], "/opt/zega-guard/data")
        self.assertEqual(service["Environment"], "PYTHONDONTWRITEBYTECODE=1")

    def test_ci_checks_cli_with_python_not_bash(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("python -m py_compile run.py backend/*.py tests/*.py bin/zega-cli", ci)
        self.assertIn("bash -n install.sh deploy/install.sh", ci)
        self.assertNotIn("bash -n install.sh deploy/install.sh bin/zega-cli", ci)

    def test_installer_has_no_contextmanager_crash_or_shell_injection(self):
        script = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
        self.assertNotIn("db.connect().execute", script)
        self.assertNotIn("ZEGA_P='$ZEGA_ADMIN_PASSWORD'", script)
        self.assertNotIn('python3 -c \'import json, sys; print(json.dumps({"u": sys.argv[1], "p": sys.argv[2]}))\'', script)
        self.assertIn('os.environ["ZEGA_P"]', script)
        self.assertIn('check_url_host="[${check_url_host}]"', script)
        self.assertIn('display_url_host="[${display_url_host}]"', script)
        self.assertNotIn("pip install --quiet --upgrade pip", script)
        self.assertIn("with db.connect() as conn:", script)
        self.assertIn("PYTHONPATH=\"$TARGET_DIR\"", script)
        self.assertIn('ZEGA_HOST="${ZEGA_HOST:-0.0.0.0}"', script)
        self.assertIn('ZEGA_OPEN_UFW="${ZEGA_OPEN_UFW:-1}"', script)
        self.assertIn("json.load(sys.stdin)", script)
        self.assertIn("sudo -u zega-guard zega-cli", script)
