"""Read bounded lab exports through the preferred mesh or the verified backup."""
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import selectors
import shlex
import signal
import subprocess
import sys
import time

MESH_ALIAS = "lab-linux-tailscale"
LEGACY_MESH_ALIAS = "lab-linux"
MAX_SNAPSHOT = 256 * 1024
TAILSCALE_RANGES = (ipaddress.ip_network("100.64.0.0/10"),
                    ipaddress.ip_network("fd7a:115c:a1e0::/48"))
# launchd does not inherit the interactive Homebrew PATH.
TAILSCALE_BINS = ("/usr/local/bin/tailscale", "/opt/homebrew/bin/tailscale",
                  "/Applications/Tailscale.app/Contents/MacOS/Tailscale")


def ssh_argv():
    """Return an SSH invocation only for the currently registered tailnet peer."""
    binary = next((path for path in TAILSCALE_BINS if os.access(path, os.X_OK)), None)
    if not binary:
        raise ValueError("tailscale_cli_missing")
    args = ["/usr/bin/ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=17",
            "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
            "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes",
            "-o", "ControlPath=none", "-o", "ControlMaster=no",
            "-o", "CanonicalizeHostname=no", "-o", "PermitLocalCommand=no", "-o", "RemoteCommand=none",
            "-o", "ProxyUseFdpass=no", "-o", f"ProxyCommand={shlex.quote(binary)} nc %h %p"]
    def read(command):
        return subprocess.check_output(command, stderr=subprocess.DEVNULL, timeout=3)

    def effective(alias):
        return dict(line.split(" ", 1) for line in
                    read(args + ["-G", alias]).decode().splitlines() if " " in line)

    alias = MESH_ALIAS
    config = effective(alias)
    # Before the role change the new name has no Host block. An explicitly
    # configured but unexpected target is a failure, never a route preference.
    if config.get("hostname") == alias and not config.get("hostkeyalias"):
        alias = LEGACY_MESH_ALIAS
        config = effective(alias)
    address = ipaddress.ip_address(config["hostname"])
    user, port = config.get("user", ""), config.get("port", "")
    if (not any(address in net for net in TAILSCALE_RANGES) or
            config.get("hostkeyalias") != "lab-root-verified" or user == "root" or
            not re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}", user) or
            not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535):
        raise ValueError("ssh_target_unverified")
    status = json.loads(read([binary, "status", "--json"]))
    if (status.get("BackendState") != "Running" or status.get("ExitNodeStatus") or
            not any(peer.get("HostName") == "lab-root" and
                    str(address) in (peer.get("TailscaleIPs") or ())
                    for peer in (status.get("Peer") or {}).values())):
        raise ValueError("tailnet_peer_unverified")
    # Pin the resolved values on the connection itself. A concurrent Include
    # change must not redirect the verified management session to the VPS.
    return args + ["-o", f"HostName={address}", "-o", "HostKeyAlias=lab-root-verified",
                   "-p", port, "-l", user, alias]


def verified_backup_argv():
    # The worker can be run standalone with python -I; load its installed sibling explicitly.
    registry = runpy.run_path(str(Path(__file__).with_name('vps_registry.py')))
    ssh_config = registry['current_backup_config']()
    return ['/usr/bin/ssh', '-F', ssh_config, '-T',
            '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no',
            '-o', 'ControlMaster=no', '-o', 'ControlPath=none', '-o', 'ConnectTimeout=10',
            '-o', 'PermitLocalCommand=no', '-o', 'RemoteCommand=none', 'lab-linux-backup']


def valid_test_id(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,32}", value) is not None


def export_worker(route, test_id):
    # All config checks and both hops belong to the parent's bounded process
    # group. exec preserves the identity of this worker across the SSH launch.
    if route == "tailscale":
        args = ssh_argv()
    elif route == "verified_backup":
        args = verified_backup_argv()
    else:
        return 1
    command = ('test "$(id -u)" -gt 0 && test "$(hostname -s)" = lab-root && '
               'exec /usr/bin/python3 -I -B "$HOME/.local/lib/rpn-patrol/patrol.py" export')
    if test_id is not None:
        if not valid_test_id(test_id):
            return 1
        command += " --test-id=" + test_id
    os.execv(args[0], args + [command])


def read_export(route, test_id, deadline):
    if time.monotonic() >= deadline:
        return None
    args = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), route]
    if test_id is not None:
        args.append(test_id)
    try:
        with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, start_new_session=True) as process:
            try:
                data = bytearray()
                with selectors.DefaultSelector() as ready:
                    ready.register(process.stdout, selectors.EVENT_READ)
                    while time.monotonic() < deadline:
                        if not ready.select(max(0, deadline - time.monotonic())):
                            return None
                        chunk = os.read(process.stdout.fileno(), 8192)
                        if not chunk:
                            if process.wait(timeout=max(0, deadline - time.monotonic())) != 0:
                                return None
                            record = json.loads(data)
                            if isinstance(record, dict) and time.monotonic() < deadline:
                                return record
                            return None
                        data.extend(chunk)
                        if len(data) > MAX_SNAPSHOT:
                            return None
            finally:
                # A two-hop ProxyCommand may still own a pipe if the leader
                # exited. The new process group belongs solely to this fetch.
                if process.returncode is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        pass
    return None


def fetch_with_route(test_id=None, deadline=None):
    """Return a snapshot and the path that actually delivered it, within one budget."""
    if test_id is not None and not valid_test_id(test_id):
        return None, "unavailable"
    start = time.monotonic()
    end = min(start + 36, deadline) if deadline is not None else start + 36
    if end <= start:
        return None, "unavailable"
    mesh_end = min(start + 20, start + (end - start) * 0.55)
    for route, limit in (("tailscale", mesh_end), ("verified_backup", end)):
        if time.monotonic() >= end:
            break
        snapshot = read_export(route, test_id, limit)
        if snapshot is not None:
            return snapshot, route
    return None, "unavailable"


def fetch(test_id=None):
    return fetch_with_route(test_id)[0]


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit(1)
    try:
        sys.exit(export_worker(sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else None))
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, RuntimeError):
        sys.exit(1)
