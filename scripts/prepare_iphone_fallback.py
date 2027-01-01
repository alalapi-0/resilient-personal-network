#!/usr/bin/env python3
"""Check an inactive iPhone trial. No publication, VPN changes or client startup.

The default is local, in memory only. --check-vps uses the same authenticated
preflight as refresh_device_profiles. --stage requires this check to pass.
The preflight cannot validate the installed Apple core or its network behavior.
"""
import argparse
import contextlib
import copy
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

if __package__:
    from . import refresh_device_profiles as devices
    from .lib import vps_registry as registry
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import refresh_device_profiles as devices
    from lib import vps_registry as registry


TRIAL = {"network_strategy": "fallback", "fallback_delay": "1s"}
CONFLICTS = {"network_strategy", "network_type", "fallback_network_type", "fallback_delay",
             "bind_interface", "inet4_bind_address", "inet6_bind_address", "detour",
             "tcp_fast_open", "tcp_multi_path"}
NAME = "iphone-singbox-ipv4.json"
OUTPUT = "iphone-fallback.json"
DNS_OUTPUT = "iphone-dns30.json"
DNS_WINDOW = {"enabled": True, "timeout": "30s"}


def require(ok):
    if not ok:
        raise ValueError("trial precondition failed")


def targets(doc, endpoint):
    require(ipaddress.ip_address(endpoint).version == 4)
    route = doc["route"]
    require(route["auto_detect_interface"] is True)
    require(not {"default_interface", "default_network_strategy",
                 "default_network_type", "default_fallback_network_type",
                 "default_fallback_delay"}.intersection(route))
    require(sum(x["type"] == "tun" for x in doc["inbounds"]) == 1)
    proxy, = [x for x in doc["outbounds"] if x["type"] == "vless"]
    require(proxy["tag"] == route["final"] and proxy["server"] == endpoint)
    require(proxy["tls"]["enabled"] is True and proxy["tls"]["reality"]["enabled"] is True)
    servers = doc["dns"]["servers"]
    require(len(servers) == 2 and all(s["type"] == "https" for s in servers))
    direct, = [s for s in servers if "detour" not in s]
    proxied, = [s for s in servers if s.get("detour") == proxy["tag"]]
    require(proxied["tag"] == doc["dns"]["final"] and direct["tag"] != proxied["tag"])
    return proxy, direct


def candidate(original, endpoint):
    result = copy.deepcopy(original)
    for selected in targets(result, endpoint):
        require(not CONFLICTS.intersection(selected))
        selected.update(TRIAL)
    verify_delta(original, result, endpoint)
    return result


def verify_delta(original, trial, endpoint):
    restored = copy.deepcopy(trial)
    for selected in targets(restored, endpoint):
        for key, value in TRIAL.items():
            require(selected.pop(key) == value)
    require(devices.encode(restored) == devices.encode(original))


@contextlib.contextmanager
def read_lock(path):
    registry.check_file(path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        require(os.path.samestat(os.fstat(stream.fileno()), path.lstat()))
        fcntl.flock(stream.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
        yield


def read_private(path):
    registry.check_file(path, nonempty=True)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(os.path.samestat(info, registry.check_file(path).lstat()))
        require(0 < info.st_size <= 4 * 1024 * 1024)
        data = stream.read(info.st_size + 1)
        require(len(data) == info.st_size)
        return data


def read_source(directory):
    release = devices.current_release(directory)
    require(release is not None)
    allowed = {NAME, "iphone-singbox-ipv6.json", "client-reference.json",
               "vless-ipv4.txt", "vless-ipv6.txt"}
    require({p.name for p in release.iterdir()} == allowed)
    digest = hashlib.sha256()
    for name in sorted(allowed):
        raw = read_private(release / name)
        digest.update(name.encode() + b"\0" + hashlib.sha256(raw).digest())
        if name == NAME:
            phone = json.loads(raw)
    require(release.name == "release-" + digest.hexdigest())
    return release, phone


def check_core(root, baseline, trial):
    # No daemon, remote file, credentials export, or server configuration change.
    args = ["/usr/bin/ssh", "-F", str(root / registry.SSH_CONFIG), "-T",
            "-o", "ConnectTimeout=8", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "UpdateHostKeys=no", "-o", "ClearAllForwardings=yes", "rpn-vps"]
    result = subprocess.run(args + [devices.CORE + " version"], input=b"", capture_output=True,
                            timeout=15)
    require(result.returncode == 0 and result.stdout.splitlines()[:1] ==
            [("sing-box version " + devices.PHONE_VERSION).encode()])
    for data in (baseline, trial):
        result = subprocess.run(args + [devices.CORE + " check -c stdin"], input=data,
                                capture_output=True, timeout=20)
        require(result.returncode == 0)


def stage(directory, data, *, dns_window=False):
    # Publish a separate, immutable trial directory only. Never touch current.
    require(0 < len(data) <= 4 * 1024 * 1024)
    parent = directory / "trials"
    parent.mkdir(mode=0o700, exist_ok=True)
    registry.root_directory(parent)
    target = parent / ("trial-" + hashlib.sha256(data).hexdigest())
    name = DNS_OUTPUT if dns_window else OUTPUT
    if not os.path.lexists(target):
        with tempfile.TemporaryDirectory(dir=parent) as temp:
            new = Path(temp) / "candidate"
            new.mkdir(mode=0o700)
            devices.write_new(new / name, data)
            devices.sync_directory(new)
            new.rename(target)
            devices.sync_directory(parent)
    registry.root_directory(target)
    require({p.name for p in target.iterdir()} == {name})
    require(read_private(target / name) == data)


def dns_candidate(directory, fallback):
    # Require the exact previous trial, including its dial options, as a rollback point.
    raw = devices.encode(fallback)
    parent = registry.root_directory(directory / "trials" / ("trial-" + hashlib.sha256(raw).hexdigest()))
    require(read_private(parent / OUTPUT) == raw)
    dns = fallback["dns"]
    require("optimistic" not in dns and not dns.get("disable_cache") and not dns.get("disable_expire"))
    result = copy.deepcopy(fallback)
    result["dns"]["optimistic"] = DNS_WINDOW.copy()
    return result


def run(check_vps=False, save=False, *, dns_window=False):
    require(not save or check_vps)
    root = registry.root_directory(registry.default_root())
    directory = registry.root_directory(root / "device-profiles")
    # Same lock order as profile publication followed by registration re-check.
    with read_lock(directory / ".publish.lock"), read_lock(root / ".vps-registry.lock"):
        binding, fingerprint = registry._load(root)
        release, original = read_source(directory)
        trial = candidate(original, binding["endpoint"])
        result = dns_candidate(directory, trial) if dns_window else trial
        data = devices.encode(result)
        require(subprocess.run(["/usr/bin/jq", "empty"], input=data,
                               capture_output=True, timeout=10).returncode == 0)
        restored = json.loads(data)
        if dns_window:
            require(restored["dns"].pop("optimistic") == DNS_WINDOW)
            require(devices.encode(restored) == devices.encode(trial))
        verify_delta(original, restored, binding["endpoint"])
        print("registry, release, IPv4, TLS, DNS detour, JSON, permitted changes: PASS", flush=True)
        if check_vps:
            check_core(root, devices.encode(trial if dns_window else original), data)
            print("VPS preflight only", devices.CORE, devices.PHONE_VERSION,
                  "baseline and candidate: PASS")
            print("iPhone core and live behavior: NOT CHECKED")
        else:
            print("VPS preflight and iPhone core: NOT CHECKED")
        require(registry._load(root)[1] == fingerprint and read_source(directory) == (release, original))
        if dns_window:
            require(devices.encode(dns_candidate(directory, trial)) == data)
        if save:
            stage(directory, data, dns_window=dns_window)
        print("private trial staged" if save else "in memory only", "- not imported or active")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--check-vps", action="store_true", help="check both via the registered private core")
    parser.add_argument("--stage", action="store_true", help="write inactive local trial after --check-vps")
    parser.add_argument("--dns-window", action="store_true", help="derive a separate 30s DNS trial from the exact prior fallback")
    flags = parser.parse_args()
    try:
        run(flags.check_vps, flags.stage, dns_window=flags.dns_window)
    except Exception:
        print("iPhone trial: verification or staging failed. No activation.", file=sys.stderr)
        sys.exit(78)
