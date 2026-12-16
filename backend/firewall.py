import ipaddress
import json
import logging
import os
import shlex
import shutil
import socket
import subprocess
import sys

CHAIN = "CYBERGUARD_LOCK"
MARKER = "cyberguard-managed"


class Firewall:
    """Manage a dedicated chain and its single marked INPUT jump per IP family."""

    def __init__(self, enabled=None, ports=None, runner=None, socket_path=None):
        self.enabled = (sys.platform.startswith("linux") and os.getenv("CYBERGUARD_ENFORCE") == "1"
                        if enabled is None else enabled)
        raw = ports if ports is not None else os.getenv("CYBERGUARD_PORTS", "2098").split(",")
        values = sorted({int(port) for port in raw})
        if not values or len(values) > 15 or min(values) < 1 or max(values) > 65535:
            raise ValueError("Configure between 1 and 15 valid protected TCP ports")
        self.ports = ",".join(map(str, values))
        self.runner = runner or self._run
        self.socket_path = socket_path

    @staticmethod
    def _run(command, data=None):
        program = shutil.which(command[0], path="/usr/sbin:/usr/bin:/sbin:/bin")
        if not program:
            raise RuntimeError("Required firewall utility is unavailable")
        try:
            result = subprocess.run([program, *command[1:]], input=data, text=True, capture_output=True,
                                    check=True, timeout=4)
        except (subprocess.SubprocessError, OSError) as exc:
            raise RuntimeError("Kernel firewall operation failed") from exc
        return result.stdout

    def _state(self, tool):
        rules = [shlex.split(line) for line in self.runner([tool, "-w", "2", "-S"]).splitlines() if line]
        exists = ["-N", CHAIN] in rules
        jumps = [line for line in rules if "-j" in line and line[line.index("-j") + 1:] == [CHAIN]]
        if any(line[:2] != ["-A", "INPUT"] or MARKER not in line for line in jumps):
            raise RuntimeError("CyberGuard chain has an unmanaged reference")
        entries = [line for line in rules if line[:2] == ["-A", CHAIN]]
        if exists and any(MARKER not in line for line in entries):
            raise RuntimeError("CyberGuard chain contains unmanaged rules")
        return exists, jumps, entries

    def _batch(self, state, jumps, entries, *, create):
        exists, current_jumps, _ = state
        commands = [shlex.join(["-D", *line[1:]]) for line in current_jumps]
        if exists:
            commands.append(f"-F {CHAIN}")
        if not create:
            if exists:
                commands.append(f"-X {CHAIN}")
        else:
            if not exists:
                commands.append(f"-N {CHAIN}")
            commands.extend(shlex.join(line) for line in entries)
            commands.extend(shlex.join(["-I", "INPUT", "1", *line[2:]]) for line in reversed(jumps))
        return "\n".join(["*filter", *commands, "COMMIT", ""]) if commands else None

    def _desired(self, policy, version):
        if not (policy["lockdown_enabled"] and policy["enforce_kernel"]):
            return [], []
        comment = ["-m", "comment", "--comment", MARKER]
        jump = ["-A", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", self.ports, *comment, "-j", CHAIN]
        entries = [["-A", CHAIN, "-i", "lo", *comment, "-j", "RETURN"]]
        for ip in (policy["whitelist_ip"], policy["backup_ip"]):
            if ip and ipaddress.ip_address(ip).version == version:
                entries.append(["-A", CHAIN, "-s", str(ipaddress.ip_address(ip)), *comment, "-j", "RETURN"])
        entries.append(["-A", CHAIN, *comment, "-j", "DROP"])
        return [jump], entries

    def apply(self, policy, before=None):
        if not self.enabled:
            raise RuntimeError("Kernel enforcement is disabled on this host")
        if self.socket_path:
            self._remote_apply(policy)
            return
        families = (("iptables", 4), ("ip6tables", 6))
        states = {tool: self._state(tool) for tool, _ in families}
        done = []
        try:
            for tool, version in families:
                jumps, entries = self._desired(policy, version)
                batch = self._batch(states[tool], jumps, entries, create=bool(jumps))
                if batch:
                    self.runner([f"{tool}-restore", "--wait", "2", "--noflush"], batch)
                    done.append(tool)
        except RuntimeError:
            for tool in reversed(done):
                exists, jumps, entries = states[tool]
                try:
                    batch = self._batch(self._state(tool), jumps, entries, create=exists)
                    if batch:
                        self.runner([f"{tool}-restore", "--wait", "2", "--noflush"], batch)
                except RuntimeError:
                    logging.getLogger(__name__).critical("Failed to restore the CyberGuard firewall chain for %s", tool)
            raise

    def _remote_apply(self, policy):
        fields = ("lockdown_enabled", "whitelist_ip", "backup_ip", "enforce_kernel")
        payload = json.dumps({key: policy[key] for key in fields}).encode() + b"\n"
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(35)
                conn.connect(self.socket_path)
                conn.sendall(payload)
                stream = conn.makefile("rb")
                with stream:
                    result = stream.readline(200)
        except OSError as exc:
            raise RuntimeError("CyberGuard firewall socket is unavailable") from exc
        if result != b"ok\n":
            raise RuntimeError("CyberGuard firewall helper refused the update")

    def reconcile(self, access):
        with access.db.connect(write=True) as conn:
            state = access._read(conn)
            if self.enabled or state["enforce_kernel"]:
                self.apply(state)


def serve():
    """Read a single policy from the systemd socket and apply only managed rules."""
    from .zero_trust import Access

    try:
        data = json.loads(sys.stdin.buffer.readline(512))
        if type(data["lockdown_enabled"]) is not int or data["lockdown_enabled"] not in (0, 1):
            raise ValueError("Invalid lockdown setting")
        if type(data["enforce_kernel"]) is not int or data["enforce_kernel"] not in (0, 1):
            raise ValueError("Invalid firewall setting")
        policy = Access.policy(data["lockdown_enabled"], data["whitelist_ip"], data["backup_ip"],
                               data["enforce_kernel"])
        Firewall().apply(policy)
    except (KeyError, TypeError, ValueError, RuntimeError, OSError):
        print("error", flush=True)
        return 1
    print("ok", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(serve())
