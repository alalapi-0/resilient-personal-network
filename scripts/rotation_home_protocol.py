#!/usr/bin/env python3
"""One ephemeral VLESS family test using the adopted home's named credential. No TUN or file secrets."""
import concurrent.futures
import ctypes
import ipaddress
import json
import os
from pathlib import Path
import pwd
import resource
import signal
import socket
import subprocess
import sys
import time
import types

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rotation_home_probe as home

CORE = Path("/usr/local/bin/sing-box")
ADAPTER = Path("/usr/local/lib/resilient-personal-network-linux/linux_node_runtime.py")
OUTCOMES = {"usable", "unusable", "unknown"}


def isolated_profile(config, address, proxy_port, device, listener):
    nodes = [out for out in config["outbounds"] if out.get("type") == "vless"]
    home.require(len(nodes) == 1)
    out = nodes[0]
    resolvers = [s for s in config["dns"]["servers"] if s.get("type") == "https"
                 and s.get("detour") in ("proxy", out["tag"])]
    home.require(len(resolvers) == 1)
    home.require(out.get("server") == str(address) and out.get("server_port") == proxy_port
                 and out.get("flow") == "xtls-rprx-vision" and not out.get("detour") and not out.get("bind_interface")
                 and out["tls"].get("enabled") is True and out["tls"]["reality"].get("enabled") is True
                 and out["tls"]["reality"].get("public_key") and out["tls"]["reality"].get("short_id"))
    dns = dict(resolvers[0], detour="proxy")
    home.require(ipaddress.ip_address(dns["server"]).is_global)
    return {"log": {"disabled": True},
            "dns": {"servers": [dns], "strategy": "ipv4_only", "final": dns["tag"]},
            "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": listener}],
            "outbounds": [dict(out, tag="proxy", bind_interface=device)],
            "route": {"final": "proxy", "default_domain_resolver": dns["tag"]}}


def child_bound_to_parent(expected_parent):
    if ctypes.CDLL(None).prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != expected_parent:
        os._exit(125)


def owned_listener(pid, port):
    v = home.command(["/usr/bin/ss", "-4", "-Hlntp", "sport", "=", ":" + str(port)], 2)
    lines = v.stdout.decode().splitlines()
    return (v.returncode == 0 and len(lines) == 1 and lines[0].split()[3] == f"127.0.0.1:{port}"
            and f"pid={pid}," in lines[0])


def physical_dial(pid, address, port, device, local):
    target = f"[{address}]" if address.version == 6 else str(address)
    p = home.command(["/usr/bin/ss", "-Hntp", "dst", target, "dport", "=", ":" + str(port)], 2)
    if p.returncode:
        return False
    for line in p.stdout.decode().splitlines():
        f = line.split()
        if len(f) < 6 or f[0] not in {"ESTAB", "SYN-SENT", "FIN-WAIT-1", "CLOSE-WAIT"} or f"pid={pid}," not in line:
            continue
        src, _, bound = f[3].rsplit(":", 1)[0].replace("[", "").replace("]", "").partition("%")
        if ipaddress.ip_address(src) in local and (bound == device or not bound and home.route(address) == device):
            return True
    return False


def fetch(observer, port, egress):
    host, path = (observer, "/") if egress else ("api.openai.com", "/v1/models")
    args = ["/usr/bin/curl", "-q", "--silent", "--proto", "=https", "--noproxy", "", "--proxy",
            f"socks5h://127.0.0.1:{port}", "--max-time", "5", "--connect-timeout", "4"]
    if egress:
        args += ["--max-filesize", "64"]
    else:
        args += ["--max-filesize", "16384", "-o", "/dev/null"]
    args += ["-w", "\n%{http_code} %{ssl_verify_result} %{time_appconnect}", "https://" + host + path]
    p = home.command(args, 7)
    if p.returncode in (7, 28, 35, 52, 55, 56, 97):
        return "transport_failed"
    if p.returncode:
        return "unknown"
    body, _, tail = p.stdout.rpartition(b"\n")
    meta = tail.split()
    if len(meta) != 3 or meta[1] != b"0" or float(meta[2]) <= 0:
        return "unknown"
    if egress:
        return "ok" if meta[0] == b"200" and body.strip() == egress.encode() else "unknown"
    return "ok" if meta[0] == b"401" else "unknown"


def assess(egress, openai, observed, tcp, listener_ok):
    if not listener_ok:
        return "unknown"
    if observed and egress == openai == "ok":
        return "usable"
    if (observed or tcp == "unreachable") and egress == openai == "transport_failed":
        return "unusable"
    return "unknown"


def diagnose(job):
    root = Path(pwd.getpwuid(os.getuid()).pw_dir)
    binding = home.check_binding(job["binding"], job["generation"])
    addresses, device = home.home_stage(root, binding["transaction"], job["generation"])
    family = job["family"]
    home.require(type(family) is int and family in (4, 6) and type(job["second"]) is bool
                 and job["tcp"] in home.VALID["entry4"] and home.approved_wifi(device))
    address = addresses[0 if family == 4 else 1]
    home.require(home.route(address) == device)
    plan = home.stage_plan(root, binding["transaction"])
    enrolled = json.loads(home.file_bytes(root/".local/lib/rpn-rotation/home-binding.json", 1024))
    home.require(home.check_binding(enrolled, job["generation"]) == binding)
    adapter_bytes = home.protected_root_bytes(ADAPTER)
    home.require(home.service_matches(root, binding, adapter=adapter_bytes))
    adapter = types.ModuleType("adopted_node_runtime")
    adapter.__file__ = str(ADAPTER)
    exec(compile(adapter_bytes, str(ADAPTER), "exec"), adapter.__dict__)
    registration = adapter.validate_registration(plan["profiles"]["ipv" + str(family)])
    home.require(registration["username"] == pwd.getpwuid(os.getuid()).pw_name)
    # Reading only this network project's named proxy credential goes through its registered API;
    # it checks the runtime, binary and source config digest and never writes its plaintext.
    config = json.loads(adapter.configuration(registration))
    local = home.addresses_on(device)
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    profile = isolated_profile(config, address, binding["proxy_port"], device, port)
    payload = json.dumps(profile).encode()
    check = subprocess.run([str(CORE), "check", "-c", "stdin"], env=home.ENV, input=payload,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
    home.require(check.returncode == 0)
    parent = os.getpid()
    proc = subprocess.Popen([str(CORE), "run", "-c", "stdin"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env=home.ENV, preexec_fn=lambda: child_bound_to_parent(parent))
    try:
        with proc.stdin:
            proc.stdin.write(payload)
        limit = time.monotonic() + 2
        while time.monotonic() < limit and proc.poll() is None and not owned_listener(proc.pid, port):
            time.sleep(.04)
        home.require(proc.poll() is None and owned_listener(proc.pid, port))
        observer = home.EGRESS[int(job["second"])]
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as runtime:
            a = runtime.submit(fetch, observer, port, str(addresses[0]))
            b = runtime.submit(fetch, observer, port, None)
            observed = False
            while not (a.done() and b.done()):
                if not observed:
                    observed = physical_dial(proc.pid, address, binding["proxy_port"], device, local)
                time.sleep(.035)
            return assess(a.result(), b.result(), observed, job["tcp"],
                          proc.poll() is None and owned_listener(proc.pid, port))
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(2)
            except subprocess.TimeoutExpired:
                proc.kill()  # Only this private, exact child may be cleaned up.
                proc.wait(1)


def main():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.alarm(19)
    try:
        home.require(sys.platform.startswith("linux") and os.getuid() != 0 and socket.gethostname().split(".")[0] == "lab-root")
        data = sys.stdin.buffer.read(2049)
        home.require(len(data) <= 2048)
        result = diagnose(json.loads(data))
    except Exception:
        result = "unknown"
    print(result)


if __name__ == "__main__":
    main()
