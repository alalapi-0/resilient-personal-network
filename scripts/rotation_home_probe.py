#!/usr/bin/env python3
"""Read-only home incident diagnosis. stdout contains only bounded, challenge-bound evidence."""
import concurrent.futures
import errno
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import signal
import socket
import stat
import subprocess
import sys
import time

SCHEMA = 1
RETRY_SECONDS = 30
MAX_DURATION = 90
MAX_AGE = 120
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
EGRESS = ("api.ipify.org", "checkip.amazonaws.com")
DOMESTIC = ("www.baidu.com", "www.qq.com")
SERVICE = "linux-agent-network.service"
# Program builds only. A boot maintenance change cannot enroll a new service,
# systemd unit, drop-in, network generation or transaction.
BOOT_BUILDS = {
    "aa998ecb8da65b32a715c80d8e5496c8db62d81a7f069ed476ac1f677088fdff":
        "dc04de1c7b9852c0620295c9b2fab09e63d5a5e47f9dcdf634e76b6d5211ce87",
    "ab4b8f2390a36776be97b2942ddce4293f9e463f52d3ce2258861ce5c6f57ea0":
        "e464f77959fdedb644c43eef98a46d024f74b69aa0cda0dcde3fd8da1e908931",
}
ROUND_KEYS = {"time", "home_wifi", "service", "direct_https", "proxy_egress", "openai", "entry4", "entry6", "family4", "family6"}
VALID = {
    "home_wifi": {"approved", "unknown"}, "service": {"adopted", "unknown"},
    "direct_https": {"ok", "failed", "unknown"},
    "proxy_egress": {"match", "transport_failed", "different", "unknown"},
    "openai": {"ok", "transport_failed", "unknown"},
    "entry4": {"up", "unreachable", "unknown"}, "entry6": {"up", "unreachable", "unknown"},
    "family4": {"usable", "unusable", "unknown", "not_tested"},
    "family6": {"usable", "unusable", "unknown", "not_tested"},
}


def require(condition):
    if not condition:
        raise ValueError("unverified home evidence")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_bytes(path, limit, mode=0o600):
    require(path.resolve(strict=True) == path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        meta = os.fstat(source.fileno())
        require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_uid == os.getuid()
                and stat.S_IMODE(meta.st_mode) == mode and meta.st_size <= limit)
        data = source.read(limit + 1)
        require(len(data) <= limit)
        return data


def command(args, timeout=3):
    return subprocess.run(args, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=timeout)


def request(value):
    require(isinstance(value, dict) and set(value) == {"schema", "nonce", "generation"}
            and type(value["schema"]) is int and value["schema"] == SCHEMA
            and isinstance(value["nonce"], str) and re.fullmatch("[0-9a-f]{32}", value["nonce"])
            and isinstance(value["generation"], str) and re.fullmatch("[0-9a-f]{64}", value["generation"]))
    return value


def round_result(r):
    if r["home_wifi"] != "approved" or r["service"] != "adopted":
        return "unknown"
    if r["proxy_egress"] == "match" and r["openai"] == "ok":
        return "healthy"
    if r["direct_https"] == "failed":
        return "local_network_failure"
    if (r["direct_https"] == "ok" and r["proxy_egress"] == r["openai"] == "transport_failed"
            and r["family4"] == r["family6"] == "unusable"):
        return "path_failure"
    return "unknown"


def verdict(rounds):
    if not rounds:
        return "unknown"
    result = round_result(rounds[-1])
    if result == "path_failure":
        if len(rounds) == 2 and round_result(rounds[0]) == "path_failure":
            return "confirmed_path_failure"
        return "unknown"
    return result


def validate_evidence(obj, nonce, generation, now=None):
    require(isinstance(obj, dict) and set(obj) == {"schema", "nonce", "generation", "host",
            "started_at", "completed_at", "rounds", "verdict"})
    request({key: obj[key] for key in ("schema", "nonce", "generation")})
    require(obj["nonce"] == nonce and obj["generation"] == generation and obj["host"] == "lab-root")
    start, stop = obj["started_at"], obj["completed_at"]
    now = int(time.time()) if now is None else now
    require(type(start) is int and type(stop) is int and 0 <= stop - start <= MAX_DURATION
            and now - MAX_AGE <= start <= stop <= now + 5)
    rounds = obj["rounds"]
    require(isinstance(rounds, list) and len(rounds) <= 2)
    for r in rounds:
        require(isinstance(r, dict) and set(r) == ROUND_KEYS and type(r["time"]) is int
                and start <= r["time"] <= stop)
        require(all(isinstance(r[k], str) and r[k] in allowed for k, allowed in VALID.items()))
    if len(rounds) == 2:
        require(rounds[1]["time"] - rounds[0]["time"] >= RETRY_SECONDS)
    result = verdict(rounds)
    require(obj["verdict"] == result)
    return result


def run_json(args):
    p = command(args)
    require(p.returncode == 0)
    return json.loads(p.stdout)


def active_service():
    p = command(["/usr/bin/systemctl", "show", SERVICE, "-p", "ActiveState,SubState,InvocationID,NeedDaemonReload"])
    props = dict(line.split("=", 1) for line in p.stdout.decode().splitlines() if "=" in line)
    require(p.returncode == 0 and props.get("ActiveState") == "active" and props.get("SubState") == "running"
            and props.get("NeedDaemonReload") == "no" and re.fullmatch("[a-f0-9]{32}", props["InvocationID"]))
    return props["InvocationID"]


def protected_root_bytes(path):
    require(path.resolve(strict=True) == path and stat.S_ISREG(path.stat().st_mode)
            and path.stat().st_size <= 2**20 and all(p.stat().st_uid == 0 and not p.stat().st_mode & 0o022
            for p in (path, *path.parents)))
    return path.read_bytes()


def service_components():
    args = ["/usr/bin/systemctl", "show", SERVICE, "-p", "MainPID,FragmentPath,DropInPaths,User"]
    result = command(args)
    values = dict(s.split("=", 1) for s in result.stdout.decode().splitlines() if "=" in s)
    require(result.returncode == 0 and values["User"] in ("", "root"))
    fragment = Path(values["FragmentPath"])
    require(fragment == Path("/etc/systemd/system")/SERVICE)
    dropins = list(map(Path, values["DropInPaths"].split()))
    local = Path("/usr/local/lib/resilient-personal-network-linux/linux_node_runtime.py")
    argv = [b"/usr/bin/python3", b"-I", b"-B", os.fsencode(local), b"run"]
    pid = int(values["MainPID"])
    require(pid > 1)
    proc = Path("/proc")/str(pid)
    require(proc.stat().st_uid == 0 and (proc/"cmdline").read_bytes() == b"\0".join(argv) + b"\0")
    require(all(p.is_absolute() and p.suffix == ".conf" for p in dropins))
    files = [fragment, *dropins, local]
    return [[str(f), digest(protected_root_bytes(f))] for f in files]


def service_digest(signed):
    # This identity survives an ordinary service restart. The kernel invocation ID below
    # is used only to detect concurrent replacement within a particular observation.
    return digest(json.dumps(signed, separators=(",", ":")).encode("ascii"))


def stage_plan(home, txn):
    require(isinstance(txn, str) and re.fullmatch("[0-9a-f]{64}", txn))
    raw = file_bytes(home/".local/state/rpn-home-node"/txn/"plan.json", 16384)
    require(digest(raw) == txn)
    return json.loads(raw)


def binding_options(generation, port, txn, original, components):
    """Derive both identities from one observation, changing only the program digest."""
    require(isinstance(original, str) and re.fullmatch("[0-9a-f]{64}", original))
    name, running = components[-1]
    reviewed = BOOT_BUILDS.get(original)
    require(running == original or reviewed is not None and running == reviewed)
    before = service_digest([*components[:-1], [name, original]])
    normal = check_binding(dict(schema=1, generation=generation, proxy_port=port,
                                transaction=txn, service_sha256=before), generation)
    successor = None
    if reviewed is not None:
        after = service_digest([*components[:-1], [name, reviewed]])
        successor = check_binding(dict(normal, schema=2, previous_service_sha256=before,
                                       service_sha256=after), generation)
    return (normal if running == original else successor), normal, successor


def service_matches(home, binding, *, adapter=None):
    plan = stage_plan(home, binding["transaction"])
    components = service_components()
    if adapter is not None:
        require(digest(adapter) == components[-1][1])
    expected, _, _ = binding_options(binding["generation"], binding["proxy_port"], binding["transaction"],
                                     plan["runtime_sha"], components)
    return binding == expected


def approved_wifi(device):
    # Match the actually associated access point against the user's prior enrollment.
    # NM's LastSeen is a scan timestamp and can be old on an associated, stationary host.
    if "rental_wifi" not in sys.modules:
        sys.path.insert(0, str(Path.home()/".local/lib/rpn-access-recovery"))
    import rental_wifi as wifi
    desktop = wifi.Desktop()
    for target in desktop.nm.GetDevices(timeout=3):
        props = desktop.props(target, wifi.NM + ".Device")
        if props["Interface"] != device or props["DeviceType"] != 2 or props["State"] != 100:
            continue
        selected = desktop.props(target, wifi.NM + ".Device.Wireless")["ActiveAccessPoint"]
        if str(selected) == "/":
            return False
        ap = desktop.props(selected, wifi.NM + ".AccessPoint")
        flags = int(ap["RsnFlags"])
        candidate = wifi.AP(bytes(ap["Ssid"]), str(ap["HwAddress"]).upper(),
                            "sae" if flags & 0x400 else "wpa-psk")
        return bool(ap["Mode"] == 2 and ap["Flags"] & 1 and flags & 0x500 and flags & 0x8
                    and not flags & ~0x5ff and wifi.valid_bssid(candidate.bssid)
                    and wifi.rental_ssid(candidate.ssid) and wifi.receipt(wifi.identity(candidate, desktop.user)))
    return False


def home_stage(home, txn, generation):
    plan = stage_plan(home, txn)
    folder = home/".local/state/rpn-home-node"/txn
    status = file_bytes(folder/"reply/status", 32)
    require(status in (b"confirmed-ipv4", b"confirmed-ipv6"))
    addresses = tuple(ipaddress.ip_address(a) for a in plan["addresses"])
    require(len(addresses) == 2 and [a.version for a in addresses] == [4, 6]
            and all(a.is_global and not a.is_multicast for a in addresses)
            and digest(str(addresses[0]).encode("ascii")) == generation)
    device = plan["management"]["device"]
    require(re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", device) and (Path("/sys/class/net")/device/"wireless").is_dir())
    patrol = json.loads(file_bytes(home/".local/lib/rpn-patrol/linux-egress.json", 256))
    require(patrol == {"schema": 1, "egress_sha256": generation})
    return addresses, device


def addresses_on(device):
    rows = run_json(["/usr/bin/ip", "-j", "addr", "show", "dev", device])
    require(len(rows) == 1 and rows[0]["ifname"] == device)
    return {ipaddress.ip_address(item["local"]) for item in rows[0]["addr_info"]}


def route(addr, device=None):
    args = ["/usr/bin/ip", "-j", "-" + str(addr.version), "route", "get", str(addr)]
    if device:
        args += ["oif", device]
    rows = run_json(args)
    require(len(rows) == 1)
    return rows[0]["dev"]


def resolve(host):
    p = command(["/usr/bin/getent", "ahostsv4", host], timeout=4)
    require(p.returncode == 0)
    return next(ipaddress.IPv4Address(line.split()[0].decode()) for line in p.stdout.splitlines()
                if len(line.split()) >= 2 and line.split()[1] == b"STREAM")


def https(host, path, ip, device=None, observer=False):
    args = ["/usr/bin/curl", "-q", "--silent", "-4", "--proto", "=https", "--noproxy", "*",
            "--connect-timeout", "4", "--max-time", "5", "--resolve", f"{host}:443:{ip}"]
    if device:
        args += ["--interface", "if!" + device]
    if observer:
        args += ["--max-filesize", "64"]
    elif device:
        args += ["--head", "--output", "/dev/null"]
    else:
        args += ["--max-filesize", "16384", "--output", "/dev/null"]
    args += ["--write-out", "\n%{http_code} %{ssl_verify_result} %{time_appconnect} %{local_ip} %{remote_ip}",
             "https://" + host + path]
    p = command(args, 7)
    if p.returncode in (7, 28, 35, 52, 55, 56):
        return "transport_failed", b""
    if p.returncode:
        return "unknown", b""
    body, _, tail = p.stdout.rpartition(b"\n")
    fields = tail.split()
    if len(fields) != 5 or fields[1] != b"0" or float(fields[2]) <= 0 or ipaddress.ip_address(fields[4].decode()) != ip:
        return "unknown", b""
    if device and ipaddress.ip_address(fields[3].decode()) not in addresses_on(device):
        return "unknown", b""
    if device:
        # Direct reachability only needs a completed HTTPS response. A 501 from
        # the second domestic check still proves the home network is usable.
        return ("ok" if fields[0].isdigit() and int(fields[0]) > 0 else "unknown"), b""
    if observer:
        return ("ok" if fields[0] == b"200" else "unknown"), body.strip()
    return ("ok" if fields[0] == b"401" else "unknown"), b""


def direct_check(device, host):
    ip = resolve(host)
    require(ip.is_global and not ip.is_multicast and route(ip, device) == device)
    status, _ = https(host, "/", ip, device=device)
    return "failed" if status == "transport_failed" else status


def proxy_check(host, path, generation=None, device=None):
    try:
        ip = resolve(host)
    except (ValueError, StopIteration, OSError, subprocess.TimeoutExpired):
        # A broken tunnel may also carry the system resolver. Retrieve only a public
        # A answer for this fixed test host using the existing Wi-Fi link resolver.
        require(device is not None)
        try:
            answer = command(["/usr/bin/resolvectl", "--interface", device, "--type=A", "--cache=no",
                              "--json=short", "query", host], 4)
        except (OSError, subprocess.TimeoutExpired):
            return "transport_failed"
        if answer.returncode or len(answer.stdout) > 8192:
            return "transport_failed"
        candidates = []
        for line in answer.stdout.splitlines():
            record = json.loads(line)
            addr = record.get("address")
            key = record.get("key")
            if (isinstance(key, dict) and key.get("class") == 1 and key.get("type") == 1
                    and isinstance(addr, list) and len(addr) == 4
                    and all(type(i) is int and 0 <= i <= 255 for i in addr)):
                resolved = ipaddress.IPv4Address(bytes(addr))
                if resolved.is_global and not resolved.is_multicast:
                    candidates.append(resolved)
        require(candidates)
        ip = candidates[0]
    dev = route(ip)
    require(re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", dev) and dev != "tailscale0"
            and (Path("/sys/class/net")/dev/"tun_flags").is_file())
    status, body = https(host, path, ip, observer=generation is not None)
    if generation and status == "ok":
        observed = ipaddress.IPv4Address(body.decode())
        return "match" if digest(str(observed).encode("ascii")) == generation else "different"
    return status


def entry(addr, port, device, local):
    require(route(addr) == device and any(a.version == addr.version and not a.is_link_local for a in local))
    with socket.socket(socket.AF_INET6 if addr.version == 6 else socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(4)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode() + b"\0")
        try:
            sock.connect((str(addr), port))
        except OSError as err:
            # Configuration errors, loss of the local route and socket permission errors are ambiguous.
            return "unreachable" if isinstance(err, TimeoutError) or err.errno in (errno.ETIMEDOUT, errno.ECONNREFUSED) else "unknown"
        return "up" if ipaddress.ip_address(sock.getsockname()[0]) in local else "unknown"


def safe(check, *args):
    try:
        return check(*args)
    except Exception:
        return "unknown"


def isolated_family(binding, generation, family, second, tcp):
    p = subprocess.run(["/usr/bin/python3", "-I", "-B", str(Path.home()/".local/lib/rpn-rotation/rotation_home_protocol.py")],
            input=json.dumps({"binding": binding, "generation": generation, "family": family, "second": second,
                              "tcp": tcp}).encode(), capture_output=True, env=ENV, timeout=20)
    result = p.stdout.strip().decode("ascii")
    return result if p.returncode == 0 and result in {"usable", "unusable"} else "unknown"


def sample(home, binding, generation, second):
    r = {k: "unknown" for k in VALID}
    r["time"] = int(time.time())
    addresses, device = home_stage(home, binding["transaction"], generation)
    if approved_wifi(device):
        r["home_wifi"] = "approved"
    invocation = active_service()
    if not service_matches(home, binding) or r["home_wifi"] != "approved":
        return r
    local = addresses_on(device)
    r["service"] = "adopted"
    r["family4"] = r["family6"] = "not_tested"
    jobs = {
        "direct_https": (direct_check, device, DOMESTIC[int(second)]),
        "proxy_egress": (proxy_check, EGRESS[int(second)], "/", generation, device),
        "openai": (proxy_check, "api.openai.com", "/v1/models", None, device),
        "entry4": (entry, addresses[0], binding["proxy_port"], device, local),
        "entry6": (entry, addresses[1], binding["proxy_port"], device, local),
    }
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        results = {k: pool.submit(safe, *args) for k, args in jobs.items()}
        r.update({k: value.result() for k, value in results.items()})
    if r["direct_https"] == "ok" and r["proxy_egress"] == r["openai"] == "transport_failed":
        # A reachable TCP port does not establish a usable VLESS/REALITY path; probe both
        # registered families with their original credentials and two independent TLS targets.
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as runtime:
            jobs = {f: runtime.submit(safe, isolated_family, binding, generation, f, second, r[f"entry{f}"])
                    for f in (4, 6)}
            for family, job in jobs.items():
                r[f"family{family}"] = job.result()
    # An association, production service or accepted transaction that changed during diagnosis
    # cannot corroborate a purchased replacement.
    if (not approved_wifi(device) or invocation != active_service()
            or not service_matches(home, binding)
            or (addresses, device) != home_stage(home, binding["transaction"], generation)):
        r["service"] = "unknown"
    return r


def check_binding(binding, generation):
    require(isinstance(binding, dict) and type(binding.get("schema")) is int and binding["schema"] in (1, 2))
    keys = {"schema", "transaction", "generation", "proxy_port", "service_sha256"}
    if binding["schema"] == 2:
        keys.add("previous_service_sha256")
        previous = binding.get("previous_service_sha256")
        require(isinstance(previous, str) and re.fullmatch("[0-9a-f]{64}", previous)
                and previous != binding.get("service_sha256"))
    require(set(binding) == keys and binding["generation"] == generation
            and isinstance(generation, str) and re.fullmatch("[0-9a-f]{64}", generation)
            and isinstance(binding["transaction"], str) and re.fullmatch("[0-9a-f]{64}", binding["transaction"])
            and type(binding["proxy_port"]) is int and 1 <= binding["proxy_port"] <= 65535
            and isinstance(binding["service_sha256"], str) and re.fullmatch("[0-9a-f]{64}", binding["service_sha256"]))
    return binding


def collect(challenge, home, binding=None):
    start = int(time.time())
    rounds = []
    try:
        if binding is None:
            binding = json.loads(file_bytes(home/".local/lib/rpn-rotation/home-binding.json", 1024))
        check_binding(binding, challenge["generation"])
        invocation = active_service()
        rounds.append(sample(home, binding, challenge["generation"], False))
        if round_result(rounds[0]) == "path_failure":
            time.sleep(RETRY_SECONDS)
            rounds.append(sample(home, binding, challenge["generation"], True))
        require(active_service() == invocation)
    except Exception:
        # Invalidate partial evidence when adoption, dependencies or host identity cannot be verified.
        rounds.clear()
    result = dict(challenge, host="lab-root", started_at=start, completed_at=int(time.time()),
                  rounds=rounds, verdict=verdict(rounds))
    validate_evidence(result, challenge["nonce"], challenge["generation"])
    return result


def trusted_binary(path):
    resolved = path.resolve(strict=True)
    require(resolved.is_file() and all(p.stat().st_uid == 0 and not p.stat().st_mode & 0o022
                                      for p in (resolved, *resolved.parents)))
    meta = resolved.stat()
    return (meta.st_dev, meta.st_ino)


def owner_process_state():
    """Identify the real packaged desktop. Neither enumerate CLI arguments nor signal a process."""
    uid = os.getuid()
    app = trusted_binary(Path("/usr/lib/chatgpt/ChatGPT"))
    server = trusted_binary(Path("/usr/lib/chatgpt/resources/codex"))
    launcher = trusted_binary(Path("/usr/bin/chatgpt"))
    require(Path("/usr/bin/chatgpt").resolve() == Path("/usr/lib/chatgpt/codex-launcher"))
    unknown = False
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            status = dict(line.split(":", 1) for line in (proc/"status").read_text().splitlines() if ":" in line)
            if int(status["Uid"].split()[0]) != uid or status["State"].strip().startswith("Z"):
                continue
            meta = (proc/"exe").stat()
            identity = (meta.st_dev, meta.st_ino)
            if identity == app or identity == launcher:
                return "owner_exit_required"
            if identity == server:
                with (proc/"cmdline").open("rb") as fp:
                    args = fp.read(32769)
                if len(args) >= 32769 or b"app-server" in args.split(b"\0"):
                    # Without a live verified desktop parent this could be an orphan or a standalone
                    # app-server using the package binary. Its ownership is insufficient to clear.
                    unknown = True
        except (FileNotFoundError, ProcessLookupError):
            continue
        except PermissionError:
            # Other session processes such as ssh-agent or the editor can deny
            # exe inspection. Only an unreadable Codex/ChatGPT process keeps the
            # owner gate unknown.
            try:
                comm = (proc/"comm").read_text().strip().lower()
            except OSError:
                unknown = True
                continue
            if "chatgpt" in comm or comm in {"codex", "codex-launcher"}:
                unknown = True
        except (KeyError, ValueError):
            unknown = True
    return "unknown" if unknown else "clear"


def owner_gate(mode, home):
    if mode != "owner-status":
        raw = sys.stdin.buffer.read(4097)
        require(len(raw) <= 4096)
        obj = json.loads(raw)
        binding = json.loads(file_bytes(home/".local/lib/rpn-rotation/home-binding.json", 1024))
        require(validate_evidence(obj, obj["nonce"], binding["generation"]) == "confirmed_path_failure")
        preflight_binding = check_binding(binding, obj["generation"])
        home_stage(home, preflight_binding["transaction"], binding["generation"])
        active_service()
        require(service_matches(home, preflight_binding))
    # On the actual registered Linux package the desktop entry has no exported quit action,
    # and no authenticated app menu or tray provider is available. Closing its window was
    # observed to leave the app-server running. Both paths therefore only inspect identity.
    first = owner_process_state()
    if first == "clear":
        time.sleep(0.1)
        first = owner_process_state()
    return first


def main():
    require(sys.platform.startswith("linux") and os.getuid() != 0 and socket.gethostname().split(".")[0] == "lab-root"
            and os.environ.get("SSH_CONNECTION"))
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    if len(sys.argv) == 2 and sys.argv[1] == "attest-service":
        signal.alarm(12)
        try:
            req = request(json.loads(sys.stdin.buffer.read(1025)))
            b = check_binding(json.loads(file_bytes(home/".local/lib/rpn-rotation/home-binding.json", 1024)), req["generation"])
            home_stage(home, b["transaction"], b["generation"])
            active_service()
            require(service_matches(home, b))
            status = "current"
        except Exception:
            status = "unknown"
        print(json.dumps({"attestation": status}, separators=(",", ":")))
        return
    if len(sys.argv) == 2 and sys.argv[1] in {"owner-preflight", "owner-normal-quit", "owner-status"}:
        signal.alarm(12)
        try:
            status = owner_gate(sys.argv[1], home)
        except Exception:
            status = "unknown"
        print(json.dumps({"owner": status}, separators=(",", ":")))
        return
    require(len(sys.argv) == 1)
    signal.alarm(MAX_DURATION)
    raw = sys.stdin.buffer.read(1025)
    require(len(raw) <= 1024)
    challenge = request(json.loads(raw))
    print(json.dumps(collect(challenge, home), separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("HOME_PROBE_UNVERIFIED", file=sys.stderr)
        sys.exit(1)
