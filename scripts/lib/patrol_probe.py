"""One bounded HTTPS observation on the active network, with fixed result codes."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess

OBSERVERS = ("api.ipify.org", "checkip.amazonaws.com")
NETWORK_SERVICE = "linux-agent-network.service"
REFERENCE_FILE = Path(__file__).resolve().parents[1] / "linux-egress.json"
MAC_REFERENCE = REFERENCE_FILE.with_name("mac-egress.json")
COMMAND_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}


def run(args, timeout=3):
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=COMMAND_ENV, timeout=timeout)


def egress_digest(value):
    address = ipaddress.IPv4Address(value)
    return hashlib.sha256(str(address).encode("ascii")).hexdigest()


def linux_egress_reference():
    # The registry verifies its typed entry, protected files and SSH projection.
    # It exposes only metadata for the identity file and never opens it.
    from . import vps_registry
    entry, _ = vps_registry.load()
    return {"schema": 1, "egress_sha256": egress_digest(entry["endpoint"])}


def read_reference(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.getuid()}
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 256):
            raise ValueError("reference metadata")
        value = json.loads(stream.read(257))
    if not isinstance(value, dict) or type(value.get("schema")) is not int or value["schema"] != 1:
        raise ValueError("reference schema")
    return value


def reference_digest(value):
    if (set(value) != {"schema", "egress_sha256"} or not isinstance(value["egress_sha256"], str)
            or not re.fullmatch("[a-f0-9]{64}", value["egress_sha256"])):
        raise ValueError("reference digest")
    return value["egress_sha256"]


def linux_expected():
    return reference_digest(read_reference(REFERENCE_FILE))


def mac_expected():
    value = read_reference(MAC_REFERENCE)
    if value == {"schema": 1, "source": "management-registry"}:
        return linux_egress_reference()["egress_sha256"]
    return reference_digest(value)


def mac_path():
    services = run(["/usr/sbin/scutil", "--nc", "list"])
    if services.returncode:
        return None, ("unknown", "path_unverified")
    candidates = [line for line in services.stdout.splitlines()
                  if b"com.liguangming.Shadowrocket" in line]
    connected = [line for line in candidates if b"(Connected)" in line]
    if not connected and candidates and all(b"(Disconnected)" in line for line in candidates):
        return None, ("fail", "proxy_inactive")
    if len(connected) != 1:
        return None, ("unknown", "path_unverified")
    settings = run(["/usr/sbin/scutil", "--proxy"])
    fields = dict(re.findall(rb"^  (\w+) : (\S+)$", settings.stdout, re.M))
    if settings.returncode or fields.get(b"HTTPSEnable") != b"1":
        return None, ("unknown", "path_unverified")
    address = ipaddress.ip_address(fields[b"HTTPSProxy"].decode("ascii"))
    port = int(fields[b"HTTPSPort"])
    if not address.is_loopback or not 0 < port < 65536:
        return None, ("unknown", "path_unverified")
    host = f"[{address}]" if address.version == 6 else str(address)
    return ["--noproxy", "", "--proxy", f"http://{host}:{port}"], None


def linux_path(observer):
    service = run(["/usr/bin/systemctl", "is-active", NETWORK_SERVICE])
    if service.stdout.strip() in (b"inactive", b"failed"):
        # is-active also says inactive for a nonexistent unit.
        loaded = run(["/usr/bin/systemctl", "show", "-p", "LoadState", "--value", NETWORK_SERVICE])
        if loaded.returncode == 0 and loaded.stdout.strip() == b"loaded":
            return None, ("fail", "proxy_inactive")
    if service.returncode or service.stdout.strip() != b"active":
        return None, ("unknown", "path_unverified")
    try:
        resolved = run(["/usr/bin/getent", "ahostsv4", observer], timeout=4)
    except subprocess.TimeoutExpired:
        return None, ("fail", "proxy_https_failed")
    if resolved.returncode or not resolved.stdout.split():
        # The adopted proxy service is active, so a failed observer lookup is a
        # path failure rather than an unverified local precondition.
        return None, ("fail", "proxy_https_failed")
    target = str(ipaddress.IPv4Address(resolved.stdout.split()[0].decode("ascii")))
    route = run(["/usr/bin/ip", "-j", "-4", "route", "get", target])
    routes = json.loads(route.stdout) if route.returncode == 0 else []
    device = routes[0]["dev"] if len(routes) == 1 else ""
    if (not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", device) or device == "tailscale0"
            or not (Path("/sys/class/net") / device / "tun_flags").is_file()):
        return None, ("unknown", "path_unverified")
    # Pin the DNS answer whose normal user route we just inspected. No env proxies.
    return ["--noproxy", "*", "--resolve", f"{observer}:443:{target}"], None


def probe(host, retry=False):
    observer = OBSERVERS[int(bool(retry))]
    try:
        if host == "Mac":
            expected = mac_expected()
            path, status = mac_path()
        elif host == "lab-root":
            expected = linux_expected()
            path, status = linux_path(observer)
        else:
            return "unknown", "path_unverified"
        if status:
            return status
        # -q first disables ~/.curlrc; only the observed proxy/TUN path is eligible.
        # The unauthenticated observer is allowed to return one short IPv4 literal.
        args = ["/usr/bin/curl", "-q", "-4", "--silent", "--proto", "=https",
                "--max-time", "5", "--connect-timeout", "4", "--max-filesize", "64",
                "--write-out", "\n%{http_code}", *path, "https://" + observer + "/"]
        try:
            result = run(args, timeout=6)
        except subprocess.TimeoutExpired:
            return "fail", "proxy_https_failed"
        if result.returncode:
            if result.returncode in (5, 6, 7, 28, 35, 52, 55, 56, 60, 97):
                return "fail", "proxy_https_failed"
            return "unknown", "observer_invalid"
        body, _, code = result.stdout.rpartition(b"\n")
        if code != b"200" or len(body) > 64:
            return "unknown", "observer_invalid"
        try:
            observed = egress_digest(body.strip().decode("ascii"))
        except (UnicodeError, ValueError):
            return "unknown", "observer_invalid"
        return ("pass", "egress_match") if observed == expected else ("fail", "egress_mismatch")
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
        return "unknown", "path_unverified"
