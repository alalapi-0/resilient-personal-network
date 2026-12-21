#!/usr/bin/env python3
"""Bind the home diagnostic to the already accepted dual-stack proxy, without changing network state."""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import subprocess
import sys
import tempfile
from urllib.parse import parse_qs, urlsplit


def require(ok):
    if not ok:
        raise ValueError("home probe adoption not verified")


def verify_host():
    import socket
    require(sys.platform.startswith("linux") and os.getuid() != 0 and os.environ.get("SSH_CONNECTION")
            and socket.gethostname().split(".")[0] == "lab-root")


def write(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        staging = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            staging.unlink()
            raise
    try:
        os.replace(staging, path)
        sync_dir(path.parent)
    finally:
        staging.unlink(missing_ok=True)


def sync_dir(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


NAMES = {"rotation_home_probe.py", "rotation_home_protocol.py", "home-binding.json", "home-install.json"}


def recover(journal, reader):
    if not journal.exists() and not journal.is_symlink():
        return
    entries = json.loads(reader(journal, 400000))
    require(isinstance(entries, dict) and set(entries) == NAMES)
    originals = []
    for name, row in entries.items():
        path = journal.parent/name
        require(set(row) == {"original", "next"} and re.fullmatch("[a-f0-9]{64}", row["next"]))
        before = base64.b64decode(row["original"], validate=True) if row["original"] is not None else None
        require(before is None or len(before) <= 65536)
        present = reader(path, 65536) if path.exists() or path.is_symlink() else None
        require(present == before or present is not None and hashlib.sha256(present).hexdigest() == row["next"])
        if present != before:
            originals.append((path, before))
    for path, before in originals:
        if before is None:
            path.unlink()
        else:
            write(path, before)
    sync_dir(journal.parent)
    journal.unlink()
    sync_dir(journal.parent)


def bundle_expected(source, addresses):
    require(source.resolve(strict=True) == source and source.is_dir() and source.stat().st_uid == os.getuid()
            and stat.S_IMODE(source.stat().st_mode) == 0o700)
    result = []
    for addr, family in zip(addresses, (4, 6)):
        path = source/f"IPv{family}-node.txt"
        import rotation_home_probe as probe
        data = probe.file_bytes(path, 4096)
        lines = data.decode().splitlines()
        require(len(lines) == 1)
        uri = urlsplit(lines[0])
        q = parse_qs(uri.query)
        require(uri.scheme == "vless" and uri.username and not uri.password and not uri.path and uri.hostname
                and str(ipaddress.ip_address(uri.hostname)) == addr and q.get("type") == ["tcp"]
                and q.get("security") == ["reality"] and q.get("flow") == ["xtls-rprx-vision"]
                and uri.port and uri.fragment.endswith(f"-IPv{family}"))
        result.append((uri.port, uri.username, uri.query, uri.fragment[:-len(f"-IPv{family}")]))
    require(result[0] == result[1])
    return result[0][0]


def remote_install(packet):
    import signal
    import fcntl
    import pwd
    verify_host()
    signal.alarm(75)
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    os.umask(0o077)
    src = base64.b64decode(packet["probe"], validate=True)
    require(len(src) < 65536 and hashlib.sha256(src).hexdigest() == packet["probe_sha"])
    # The exact code shipped with this installer verifies the live reference before publication.
    import types
    probe = types.ModuleType("home_adoption_probe")
    exec(compile(src, "<installed-home-probe>", "exec"), probe.__dict__)
    protocol = base64.b64decode(packet["protocol"], validate=True)
    require(len(protocol) <= 65536 and hashlib.sha256(protocol).hexdigest() == packet["protocol_sha"])
    gen = packet["generation"]
    probe.request({"schema": 1, "nonce": packet["nonce"], "generation": gen})
    port = packet["port"]
    require(type(port) is int and 1 <= port <= 65535)
    stages = []
    for f in (home/".local/state/rpn-home-node").glob("*/plan.json"):
        if not re.fullmatch("[0-9a-f]{64}", f.parent.name):
            continue
        try:
            addresses, device = probe.home_stage(home, f.parent.name, gen)
        except (FileNotFoundError, ValueError):
            continue
        if [str(a) for a in addresses] == packet["addresses"]:
            stages.append(f.parent.name)
    require(len(stages) == 1)
    dest = home/".local/lib/rpn-rotation"
    require(dest.parent.resolve(strict=True) == dest.parent and dest.parent.is_dir() and dest.parent.stat().st_uid == os.getuid())
    dest.mkdir(mode=0o700, exist_ok=True)
    require(dest.resolve(strict=True) == dest and dest.stat().st_uid == os.getuid()
            and stat.S_IMODE(dest.stat().st_mode) == 0o700)
    fd = os.open(dest/"home-install.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "r+b") as lock:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1 and not info.st_mode & 0o077)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        journal = dest/"home-publication.json"
        recover(journal, probe.file_bytes)
        invocation = probe.active_service()
        binding = probe.check_binding({"schema": 1, "generation": gen, "proxy_port": port, "transaction": stages[0],
                                      "service_sha256": probe.service_identity()}, gen)
        challenge = {"schema": 1, "generation": gen, "nonce": packet["nonce"]}
        res = probe.collect(challenge, home, binding)
        require(probe.validate_evidence(res, packet["nonce"], gen) == "healthy")
        # At least the confirmed production address must accept the typed port on the approved Wi-Fi.
        active = probe.file_bytes(home/".local/state/rpn-home-node"/stages[0]/"reply/status", 32)
        require(res["rounds"][0]["entry" + active.decode()[-1]] == "up" and probe.active_service() == invocation)
        payload = (json.dumps(binding, sort_keys=True) + "\n").encode()
        code, metadata = dest/"rotation_home_probe.py", dest/"home-binding.json"
        helper = dest/"rotation_home_protocol.py"
        manifest = dest/"home-install.json"
        prior = {}
        if manifest.exists():
            prior = json.loads(probe.file_bytes(manifest, 1024))
            require(set(prior) in ({code.name, metadata.name}, {code.name, metadata.name, helper.name})
                    and (helper.name in prior or not helper.exists() and not helper.is_symlink()) and all(
                hashlib.sha256(probe.file_bytes(dest/name, 65536)).hexdigest() == sha for name, sha in prior.items()))
        else:
            require(not any(path.exists() or path.is_symlink() for path in (manifest, code, metadata, helper)))
        previous = {p: probe.file_bytes(p, 65536) for p in (code, metadata, helper, manifest) if p.exists()}
        hashes = {code.name: hashlib.sha256(src).hexdigest(), metadata.name: hashlib.sha256(payload).hexdigest(),
                  helper.name: hashlib.sha256(protocol).hexdigest()}
        manifest_data = json.dumps(hashes, sort_keys=True).encode()
        publication = {helper: protocol, code: src, metadata: payload, manifest: manifest_data}
        if any(previous.get(p) != data for p, data in publication.items()):
            entries = {p.name: {"original": base64.b64encode(previous[p]).decode() if p in previous else None,
                                "next": hashlib.sha256(data).hexdigest()} for p, data in publication.items()}
            write(journal, json.dumps(entries).encode())
        try:
            for p, content in ((helper, protocol), (code, src), (metadata, payload)):
                if previous.get(p) != content:
                    write(p, content)
                require(probe.file_bytes(p, 65536) == content)
            if hashes != prior:
                write(manifest, manifest_data)
            r = subprocess.run(["/usr/bin/python3", "-I", "-B", str(code)], input=json.dumps(challenge).encode(),
                               capture_output=True, timeout=40)
            require(r.returncode == 0 and len(r.stdout) <= 4096)
            actual = json.loads(r.stdout)
            require(probe.validate_evidence(actual, packet["nonce"], gen) == "healthy")
            # Exercise the exact two loopback clients on acceptance; never manufacture a failure.
            # An intermittent family does not undo the healthy production service or change routes.
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
                tests = [executor.submit(probe.isolated_family, binding, gen, family, False,
                                         actual["rounds"][0][f"entry{family}"]) for family in (4, 6)]
                results = [test.result() for test in tests]
            family = int(active.decode()[-1])
            require(family in (4, 6) and results[(4, 6).index(family)] == "usable"
                    and all(value in ("usable", "unusable", "unknown") for value in results))
        except BaseException:
            recover(journal, probe.file_bytes)
            raise
        if journal.exists():
            journal.unlink()
            sync_dir(dest)
    print("home_probe_installed_healthy")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--export-dir", type=Path, required=True)
    parser.add_argument("--via-managed-ssh", action="store_true", help="for installing only; diagnostics used for rotation require independent SSH")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    sys.path.insert(0, str(root))
    from check_home_candidate import candidate_addresses
    from lib import patrol_transport
    addresses = candidate_addresses(args.candidate)
    port = bundle_expected(args.export_dir, addresses)
    code = (root/"rotation_home_probe.py").read_bytes()
    require(len(code) < 65536)
    protocol = (root/"rotation_home_protocol.py").read_bytes()
    install = Path(__file__).read_bytes()
    packet = {"generation": hashlib.sha256(addresses[0].encode("ascii")).hexdigest(), "addresses": addresses,
              "port": port, "nonce": secrets.token_hex(16), "probe": base64.b64encode(code).decode(),
              "probe_sha": hashlib.sha256(code).hexdigest(), "protocol": base64.b64encode(protocol).decode(),
              "protocol_sha": hashlib.sha256(protocol).hexdigest(), "installer": base64.b64encode(install).decode()}
    bootstrap = ("import sys,json,base64;raw=sys.stdin.buffer.read(131073);assert len(raw)<=131072;"
                 "p=json.loads(raw);ns={'__name__':'home_installer'};"
                 "exec(compile(base64.b64decode(p.pop('installer'),validate=True),'<installer>','exec'),ns);"
                 "ns['remote_install'](p)")
    route = patrol_transport.verified_backup_argv if args.via_managed_ssh else patrol_transport.ssh_argv
    cmd = shlex.join(["/usr/bin/python3", "-I", "-B", "-c", bootstrap])
    r = subprocess.run([*route(), cmd], input=json.dumps(packet).encode(), capture_output=True, timeout=97)
    require(r.returncode == 0 and r.stdout.strip() == b"home_probe_installed_healthy")
    print("home_probe_installed_healthy")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("HOME_PROBE_INSTALL_UNVERIFIED", file=sys.stderr)
        sys.exit(1)
