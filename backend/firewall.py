import ipaddress
import json
import logging
import os
import shlex
import shutil
import socket
import subprocess
import sys

CHAIN = "ZEGA_GUARD_LOCK"
MARKER = "zega-guard-managed"


class Firewall:
    """Manage a dedicated chain and its single marked INPUT jump per IP family."""

    def __init__(self, enabled=None, ports=None, runner=None, socket_path=None):
        self.enabled = (sys.platform.startswith("linux") and os.getenv("ZEGA_GUARD_ENFORCE") == "1"
                        if enabled is None else enabled)
        raw = ports if ports is not None else [p.strip() for p in os.getenv("ZEGA_GUARD_PORTS", "2098").split(",") if p.strip()]
        if not raw:
            raw = ["2098"]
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
            stderr = getattr(exc, "stderr", "")
            if stderr:
                logging.getLogger(__name__).warning("Firewall command stderr: %s", str(stderr).strip()[:300])
            raise RuntimeError("Kernel firewall operation failed") from exc
        return result.stdout

    def _state(self, tool):
        rules = []
        for line in self.runner([tool, "-w", "2", "-S"]).splitlines():
            if not line:
                continue
            try:
                rules.append(shlex.split(line))
            except ValueError:
                logging.getLogger(__name__).warning("Skipping unparseable %s rule line", tool)
        exists = ["-N", CHAIN] in rules
        jumps = []
        for line in rules:
            if "-j" in line:
                idx = line.index("-j")
                if line[idx + 1:] == [CHAIN]:
                    jumps.append(line)
        if any(line[:2] != ["-A", "INPUT"] or MARKER not in line for line in jumps):
            raise RuntimeError("Zega Guard chain has an unmanaged reference")
        entries = [line for line in rules if line[:2] == ["-A", CHAIN]]
        if exists and any(MARKER not in line for line in entries):
            raise RuntimeError("Zega Guard chain contains unmanaged rules")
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
        ports = policy.get("protected_ports") or self.ports
        comment = ["-m", "comment", "--comment", MARKER]
        if str(ports).strip().lower() == "all":
            jump = ["-A", "INPUT", *comment, "-j", CHAIN]
            entries = [
                ["-A", CHAIN, "-i", "lo", *comment, "-j", "RETURN"],
                ["-A", CHAIN, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", *comment, "-j", "RETURN"],
            ]
            if version == 6:
                entries.append(["-A", CHAIN, "-p", "ipv6-icmp", *comment, "-j", "RETURN"])
        else:
            jump = ["-A", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", ports, *comment, "-j", CHAIN]
            entries = [
                ["-A", CHAIN, "-i", "lo", *comment, "-j", "RETURN"],
                ["-A", CHAIN, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", *comment, "-j", "RETURN"],
            ]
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
                    logging.getLogger(__name__).critical("Failed to restore the Zega Guard firewall chain for %s", tool)
            raise

    def _remote_apply(self, policy):
        fields = ("lockdown_enabled", "whitelist_ip", "backup_ip", "enforce_kernel", "protected_ports")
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
            raise RuntimeError("Zega Guard firewall socket is unavailable") from exc
        if result != b"ok\n":
            raise RuntimeError("Zega Guard firewall helper refused the update")

    def reconcile(self, access):
        with access.db.connect() as conn:
            state = access._read(conn)
        if self.enabled or state["enforce_kernel"]:
            self.apply(state)


def _read_policy_line():
    """Read one JSON policy line, enforcing SO_PEERCRED and a 5s timeout on Unix sockets."""
    if sys.platform.startswith("linux"):
        try:
            sock = socket.fromfd(sys.stdin.fileno(), socket.AF_UNIX, socket.SOCK_STREAM)
        except OSError:
            return sys.stdin.buffer.readline(512)
        with sock:
            sock.settimeout(5)
            try:
                if hasattr(socket, "SO_PEERCRED"):
                    import grp
                    import pwd
                    import struct
                    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                    _, uid, gid = struct.unpack("3i", creds)
                    allowed_uids = {0}
                    allowed_gids = {0}
                    try:
                        allowed_uids.add(pwd.getpwnam("zega-guard").pw_uid)
                        allowed_gids.add(grp.getgrnam("zega-guard").gr_gid)
                    except KeyError:
                        pass
                    if uid not in allowed_uids and gid not in allowed_gids:
                        raise PermissionError("Unauthorized firewall socket peer")
                with sock.makefile("rb") as stream:
                    return stream.readline(512)
            finally:
                sock.settimeout(None)
    return sys.stdin.buffer.readline(512)


def serve():
    """Read a single policy from the systemd socket and apply only managed rules."""
    from .zero_trust import Access

    try:
        raw = _read_policy_line()
        data = json.loads(raw)
        if type(data["lockdown_enabled"]) is not int or data["lockdown_enabled"] not in (0, 1):
            raise ValueError("Invalid lockdown setting")
        if type(data["enforce_kernel"]) is not int or data["enforce_kernel"] not in (0, 1):
            raise ValueError("Invalid firewall setting")
        policy = Access.policy(data["lockdown_enabled"], data["whitelist_ip"], data["backup_ip"],
                               data["enforce_kernel"], data.get("protected_ports", ""))
        Firewall(enabled=True).apply(policy)
    except (KeyError, TypeError, ValueError, RuntimeError, OSError):
        print("error", flush=True)
        return 1
    print("ok", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(serve())
