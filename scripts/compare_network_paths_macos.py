#!/usr/bin/python3
"""Compare home Linux with its registered VPS. The Mac only manages the observations."""
import concurrent.futures
import argparse
import inspect
import hashlib
import ipaddress
import json
from pathlib import Path
import secrets
import shlex
import subprocess
import sys
import time

if __package__:
    from . import check_stability_macos as receiver, vps_stability_snapshot as snapshot
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import check_stability_macos as receiver
    import vps_stability_snapshot as snapshot

home = receiver.home
registry = home.vps_registry
require = receiver.require


def family_review(base, challenge, evidence):
    """Only invoked in the remote read-only worker. Do not return private inputs."""
    from concurrent.futures import ThreadPoolExecutor

    directory = base / ".local/lib/rpn-rotation"

    def read_state():
        if os.path.lexists(directory / "home-publication.json"):
            raise ValueError
        pins = json.loads(file_bytes(directory / "home-install.json", 1024))
        if set(pins) != {"rotation_home_probe.py", "rotation_home_protocol.py", "home-binding.json"}:
            raise ValueError
        for name in pins:
            if digest(file_bytes(directory / name, 65536)) != pins[name]:
                raise ValueError
        binding = check_binding(json.loads(file_bytes(directory / "home-binding.json", 1024)), challenge["generation"])
        plan = stage_plan(base, binding["transaction"])
        receipt = base / ".local/state/rpn-home-node" / binding["transaction"] / "reply/status"
        family = {b"confirmed-ipv4": "ipv4", b"confirmed-ipv6": "ipv6"}[file_bytes(receipt, 32)]
        manifest = "unreadable"
        try:
            actual = json.loads(protected_root_bytes(Path("/etc/resilient-personal-network/linux-node.json")))
            manifest = "match" if actual == plan["profiles"][family] else "mismatch"
        except PermissionError:
            pass
        return pins, binding, plan, family, manifest

    before = read_state()
    pins, binding, plan, family, manifest = before
    result = dict(enrolled=family, manifest=manifest, sockets="unknown", rounds=[], helper="unverified")
    if manifest == "mismatch":
        return result
    try:
        # Count only connections to the two registered endpoints. Other local flows
        # are never exported. Matching the destination alone does not prove PID ownership.
        cmd = subprocess.run(["/usr/bin/ss", "-Htn", "state", "established"],
                             stdin=subprocess.DEVNULL, capture_output=True, timeout=4, check=True)
        observed = set()
        for line in cmd.stdout.decode().splitlines():
            endpoint = line.split()[-1]
            host, _, port = endpoint.rpartition(":")
            if port != str(binding["proxy_port"]):
                continue
            ip = ipaddress.ip_address(host.strip("[]").split("%")[0])
            if ip.version == 6 and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            if str(ip) in plan["addresses"]:
                observed.add(ip.version)
        result["sockets"] = "both" if len(observed) == 2 else (
            "ipv4" if 4 in observed else "ipv6" if 6 in observed else "none")
    except (ValueError, IndexError, OSError, subprocess.SubprocessError):
        pass
    r = evidence["rounds"][-1]
    if (r["service"] != "adopted" or r["home_wifi"] != "approved"
            or any(pins[name] != value for name, value in REVIEWED.items())):
        return result
    result["helper"] = "verified"
    if r["family4"] != "not_tested" or r["family6"] != "not_tested":
        result["rounds"].append([r["family4"], r["family6"]])
    for index in range(len(result["rounds"]), 2):
        if index:
            time.sleep(15)
        if read_state() != before:
            raise ValueError
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(isolated_family, binding, challenge["generation"], version,
                                bool(index), r["entry" + str(version)]) for version in (4, 6)]
            result["rounds"].append([job.result() for job in jobs])
    if read_state() != before:
        raise ValueError
    return result


def home_worker():
    """Fixed read-only operations within one pinned session."""
    import json, os, pwd, subprocess, sys, time
    from pathlib import Path

    started = int(time.time())
    base = Path(pwd.getpwuid(os.getuid()).pw_dir)
    program = base / ".local/lib/rpn-rotation/rotation_home_probe.py"
    challenge = sys.stdin.buffer.read(1025)
    stage = "attest"

    def ask(args, timeout, data=b""):
        p = subprocess.run(["/usr/bin/python3", "-I", "-B", str(program), *args],
                           input=data, capture_output=True, timeout=timeout, check=True)
        if len(p.stdout) > 4096:
            raise ValueError
        return json.loads(p.stdout)

    def management():
        try:
            p = subprocess.run(["/usr/bin/systemctl", "--user", "show", "lab-ssh-backup.service",
                                "-p", "ActiveState,SubState,NRestarts,LoadState"],
                               stdin=subprocess.DEVNULL, capture_output=True, timeout=4, check=True)
            fields = dict(s.split("=", 1) for s in p.stdout.decode().splitlines() if "=" in s)
            if fields.get("LoadState") == "loaded":
                return {"running": fields["ActiveState"] == "active" and fields["SubState"] == "running",
                        "restarts": int(fields["NRestarts"])}
        except Exception:
            pass
        return None

    try:
        if ask(["attest-service"], 16, challenge) != {"attestation": "current"}:
            raise ValueError
        stage = "owner"
        owner = ask(["owner-status"], 16)
        if owner not in ({"owner": "clear"}, {"owner": "unknown"}, {"owner": "owner_exit_required"}):
            raise ValueError
        stage = "timings"
        timings = probe()
        stage = "business"
        evidence = ask([], 95, challenge)
        extra = {}
        if REVIEWED and evidence.get("rounds"):
            try:
                extra["families"] = family_review(base, json.loads(challenge), evidence)
            except Exception:
                extra["families"] = None
        stage = "recheck"
        if ask(["attest-service"], 16, challenge) != {"attestation": "current"}:
            raise ValueError
        print(json.dumps(dict(started=started, stage="observed", owner=owner, timings=timings,
                              management=management(), evidence=evidence, **extra)))
    except Exception:
        print(json.dumps(dict(started=started, stage=stage)))


def verify_home(row, challenge, sent):
    require(isinstance(row, dict) and type(row["started"]) is int)
    require(sent-5 <= row["started"] <= time.time()+5)
    if row["stage"] in ("attest", "owner", "timings", "business", "recheck"):
        require(set(row) == {"started", "stage"})
        return {"stage": row["stage"]}
    extra = {}
    if "families" in row:
        row = dict(row)
        review = row.pop("families")
        if review is not None:
            require(isinstance(review, dict) and set(review) == {"enrolled", "manifest", "sockets", "rounds", "helper"})
            require(review["enrolled"] in ("ipv4", "ipv6") and review["manifest"] in ("match", "mismatch", "unreadable"))
            require(review["sockets"] in ("none", "ipv4", "ipv6", "both", "unknown"))
            require(review["helper"] in ("verified", "unverified"))
            require(isinstance(review["rounds"], list) and len(review["rounds"]) <= 2)
            require(not review["rounds"] or (review["helper"] == "verified" and review["manifest"] != "mismatch"))
            for pair in review["rounds"]:
                require(type(pair) is list and len(pair) == 2 and
                        all(value in ("unknown", "usable", "unusable") for value in pair))
        extra["families"] = review
    require(row["stage"] == "observed" and
            set(row) == {"started", "stage", "owner", "management", "evidence", "timings"})
    mgmt = row["management"]
    if mgmt is not None:
        require(isinstance(mgmt, dict) and set(mgmt) == {"running", "restarts"}
                and type(mgmt["running"]) is bool and receiver.integer(mgmt["restarts"]))
    ev = row["evidence"]
    verdict = home.probe.validate_evidence(ev, challenge["nonce"], challenge["generation"])
    require(ev["started_at"] >= row["started"])
    data = {key: ev[key] for key in ("started_at", "completed_at", "rounds")}
    data.update(owner=home._owner_status(row["owner"]), verdict=verdict)
    return {"stage": "observed", "remote_start": row["started"], "management": mgmt,
            "timings": receiver.checked_probe(row["timings"]),
            "home": receiver.checked_home_report(data), **extra}


def worker_source(review=False):
    audit = receiver.audit
    # Share only the fixed TUN-bound timing functions. No log access or client configuration.
    code = ["import ipaddress,json,re,subprocess,time,os,stat,hashlib", "from pathlib import Path",
            "TARGETS=" + repr(audit.TARGETS)]
    pins = {}
    if review:
        for name in ("rotation_home_probe.py", "rotation_home_protocol.py"):
            pins[name] = hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
        p = home.probe
        code.extend(["ENV=" + repr(p.ENV), inspect.getsource(p.require), inspect.getsource(p.digest),
                     inspect.getsource(p.file_bytes), inspect.getsource(p.protected_root_bytes),
                     inspect.getsource(p.check_binding), inspect.getsource(p.stage_plan),
                     inspect.getsource(p.isolated_family), inspect.getsource(family_review)])
    code.append("REVIEWED=" + repr(pins))
    code.extend(inspect.getsource(fn) for fn in (audit.command, audit.service_state, audit.tun_device,
                                                audit.parse_https, audit.probe_target, audit.probe, home_worker))
    return "\n".join([*code, "home_worker()"])


HOME_PREFIX = 'test "$(id -u)" -gt 0 && test "$(hostname -s)" = lab-root && '
SHORT_LOGIN_SECONDS = 10  # Preserve the earlier observation window as a latency warning.


def ssh_failure(proc):
    """Never disclose raw stderr or retry after a trust error."""
    receiver.check_ssh_identity(proc.stderr)
    data = proc.stderr.lower()
    if (b"banner exchange" in data or b"waiting for identification" in data) and (
            b"timed out" in data or b"timeout" in data):
        return "banner_timeout"
    for key, markers in (("refused", (b"connection refused", b"connect failed: refused")),
                         ("dial_timeout", (b"timed out", b"timeout")),
                         ("auth", (b"permission denied", b"authentication failed")),
                         ("closed", (b"connection closed", b"connection reset", b"broken pipe"))):
        if any(marker in data for marker in markers):
            return key
    return "ssh_exit" if proc.returncode == 255 else "command_exit"


def inspect_management(generation, review=False):
    # Use each route once. No second login on an identity or authentication failure.
    def relay_login():
        args = relay_argv()
        limit = relay_login_limit(args)
        start = time.monotonic()
        p = subprocess.run(args + [HOME_PREFIX + "printf verified"], stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=limit)
        elapsed = time.monotonic() - start
        receiver.check_ssh_identity(p.stderr)
        if p.returncode:
            return {"stage": ssh_failure(p)}
        require(p.stdout == b"verified")
        return {"stage": "login_slow" if elapsed > SHORT_LOGIN_SECONDS else "login_verified"}

    mesh = bounded(linux_sample, generation, "mesh", review)
    mesh["route"] = "mesh"
    stage = mesh.get("result", {}).get("stage")
    if mesh["status"] != "received" or stage in ("auth", "ssh_exit", "command_exit"):
        return {"status": "skipped"}, mesh
    if stage in ("banner_timeout", "dial_timeout", "closed", "refused"):
        relay = bounded(linux_sample, generation, "relay", review)
        relay["route"] = "relay"
        return mesh, relay
    relay = bounded(relay_login)
    relay["route"] = "relay"
    return relay, mesh


def relay_argv():
    via = home.patrol_transport.verified_backup_argv()
    require(via[-1] == "lab-linux-backup" and "-F" in via and "StrictHostKeyChecking=yes" in via)
    # Patrol exports have their own short budget. Compare with the enrolled login instead.
    args = list(via[:-1])
    overrides = [i for i, v in enumerate(args) if v.lower().startswith("connecttimeout=")]
    if overrides:
        i, = overrides
        require(i > 0 and args[i-1] == "-o" and args[i] == f"ConnectTimeout={SHORT_LOGIN_SECONDS}")
        del args[i-1:i+1]
    return args + ["-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", via[-1]]


def relay_login_limit(args):
    """Read the effective pinned timeout without opening a network connection."""
    p = subprocess.run(args[:-1] + ["-G", args[-1]], stdin=subprocess.DEVNULL,
                       capture_output=True, timeout=4, check=True)
    opts = dict(line.split(" ", 1) for line in p.stdout.decode().splitlines() if " " in line)
    require(all(opts.get(key) in ("yes", "true") for key in (
        "batchmode", "stricthostkeychecking", "clearallforwardings")))
    require(all(opts.get(key) in ("no", "false") for key in (
        "forwardagent", "controlmaster", "updatehostkeys")))
    require(opts.get("controlpath", "none") == "none" and opts.get("connectionattempts") == "1")
    seconds = int(opts["connecttimeout"])
    require(1 <= seconds <= 120)
    return seconds + 15  # Allow a bounded login, identity check and disconnect after the handshake.


def linux_sample(generation, route="mesh", review=False):
    require(route in ("mesh", "relay"))
    if route == "mesh":
        args = home.patrol_transport.ssh_argv()
    else:
        args = relay_argv()
    command = HOME_PREFIX + 'exec /usr/bin/python3 -I -B -c ' + shlex.quote(worker_source(review))
    challenge = dict(schema=home.probe.SCHEMA, generation=generation, nonce=secrets.token_hex(16))
    sent = int(time.time())
    proc = subprocess.run(args + [command], input=registry.encode(challenge), capture_output=True, timeout=210)
    receiver.check_ssh_identity(proc.stderr)
    if proc.returncode:
        return {"stage": ssh_failure(proc)}
    require(0 < len(proc.stdout) <= 6144)
    row = json.loads(proc.stdout)
    return verify_home(row, challenge, sent)


def vps_sample(root):
    args = ["/usr/bin/ssh", "-T", "-F", str(root / registry.SSH_CONFIG), "rpn-vps",
            "exec /usr/bin/python3 -I -B -"]
    p = subprocess.run(args, input=Path(snapshot.__file__).read_bytes(), capture_output=True, timeout=42)
    receiver.check_ssh_identity(p.stderr)
    require(p.returncode == 0 and 0 < len(p.stdout) < 8192)
    return snapshot.validate(json.loads(p.stdout))


def bounded(fn, *args):
    start = time.monotonic()
    try:
        result = fn(*args)
    except receiver.HostKeyError:
        return {"status": "identity_unverified"}
    except (TimeoutError, subprocess.TimeoutExpired):
        return {"status": "timeout"}
    except Exception:
        return {"status": "unverified"}
    return {"status": "received", "duration_ms": round((time.monotonic()-start)*1000), "result": result}


def disposition(name, row):
    """Describe just the requested observations. Never infer model or rotation health."""
    if row.get("status") != "received":
        return row["status"] if row.get("status") in (
            "identity_unverified", "skipped", "timeout") else "unverified"
    result = row["result"]
    if name == "vps":
        if not all(result[k][field] is True for k in ("proxy", "ssh") for field in ("active", "listening")):
            return "service_unverified"
        if (result["openai"]["status"] != "response" or result["openai"]["http"] != 401
                or result["chatgpt"]["status"] != "response" or result["chatgpt"]["http"] not in range(200, 300)):
            return "https_unverified"
        return "probe_pass"
    if name == "mac":
        if result["path"] != "matched":
            return "egress_unverified"
        targets, phases = result["targets"], ("connect", "tls", "http")
    else:
        stage = result.get("stage")
        if stage in ("banner_timeout", "dial_timeout", "refused", "closed", "ssh_exit", "auth", "command_exit"):
            return stage
        if name == "other_login":
            if stage == "login_slow":
                return "login_slow"
            return "probe_pass" if stage == "login_verified" else "login_unverified"
        if name != "linux" or stage != "observed":
            return "observation_incomplete"
        evidence = result["home"]
        if any("transport_failed" in (r["proxy_egress"], r["openai"]) for r in evidence["rounds"]):
            return "transport_failure_observed"
        if evidence["verdict"] != "healthy" or evidence["rounds"][-1]["direct_https"] != "ok":
            return "home_unverified"
        if result["timings"]["service"] != "active":
            return "service_unverified"
        targets, phases = result["timings"]["targets"], receiver.PHASES
    if set(targets) != {"api", "chatgpt"} or not all(
            item.get(phase) == "pass" for item in targets.values() for phase in phases):
        return "https_unverified"
    return "probe_pass"


def summarize(data, review=False):
    # The office network can reach external sites without the VPN. Historical Mac
    # samples remain readable but cannot satisfy or veto either remote check.
    require(isinstance(data, dict) and set(data) <= {"vps", "linux", "other_login", "mac"})
    checks = {name: disposition(name, data.get(name, {})) for name in ("vps", "linux")}
    if "other_login" in data:
        checks["other_login"] = disposition("other_login", data["other_login"])
    # Keep optional review separate from production and never promote it into rotation evidence.
    if review:
        families = data.get("linux", {}).get("result", {}).get("families") or {}
        checks["isolated_families"] = "probe_pass" if (
            families.get("helper") == "verified" and families.get("rounds") == [["usable", "usable"]] * 2
        ) else "not_all_verified"
        checks["system_manifest"] = {"match": "probe_pass", "mismatch": "mismatch",
                                     "unreadable": "unreadable"}.get(families.get("manifest"), "unverified")
    for name, outcome in checks.items():
        print(name, outcome)
    if "mac" in data:
        try:
            local = disposition("mac", data["mac"])
        except (KeyError, TypeError, AttributeError):
            local = "unverified"
        print("legacy excluded: mac", local)
    return int(any(outcome != "probe_pass" for outcome in checks.values()))


def main():
    require(sys.platform == "darwin")
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--compare-management", action="store_true",
                        help="compare pinned management paths with one login per route at most")
    parser.add_argument("--review-families", action="store_true",
                        help="after a production failure, check enrollment and two isolated protocol samples")
    flags = parser.parse_args()
    root = registry.root_directory(registry.default_root())
    entry, revision = registry._load(root)
    generation = home.probe.digest(str(ipaddress.IPv4Address(entry["endpoint"])).encode("ascii"))
    start = int(time.time())
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        jobs = {"vps": pool.submit(bounded, vps_sample, root)}
        if flags.compare_management:
            other, linux = inspect_management(generation, flags.review_families)
        else:
            jobs["linux"] = pool.submit(bounded, linux_sample, generation, "mesh", flags.review_families)
        data = {name: job.result() for name, job in jobs.items()}
        if flags.compare_management:
            data.update(other_login=other, linux=linux)
    require(registry._load(root) == (entry, revision))
    receiver.save(dict(started=start, finished=int(time.time()), samples=data), comparison=True)
    print("Private observations saved under logs/. Results apply only to the probes shown.")
    return summarize(data, flags.review_families)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit("Comparison not verified. Private details suppressed.")
