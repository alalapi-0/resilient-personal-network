#!/usr/bin/env python3
"""Publish private, importable device profiles from the authenticated active VPS."""
import argparse
import copy
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit, urlunsplit

if __package__:
    from . import check_home_candidate
    from .lib import secure_client, vps_registry
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import check_home_candidate
    from lib import secure_client, vps_registry


ROOT = Path(__file__).resolve().parents[1]
CORE = "/usr/local/lib/resilient-personal-network/sing-box"
PHONE_VERSION = "1.14.4"


def require(condition):
    if not condition:
        raise ValueError("device profile verification failed")


def encode(data):
    return (json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def profile_source(path):
    vps_registry.check_file(path, nonempty=True)
    require(path.stat().st_size <= 4 * 1024 * 1024)
    return json.loads(path.read_bytes())


def render(node, addresses, phone):
    """Preserve the adopted phone's capture, DNS and routing behavior."""
    node = secure_client.validate_node(node)
    require(len(addresses) == 2 and tuple(ipaddress.ip_address(a).version for a in addresses) == (4, 6)
            and node["host"] == addresses[0])
    original = urlsplit(secure_client.derive_profiles(node)["profiles"]["vless-link"])
    files = {}
    for version, address in zip((4, 6), addresses):
        profile = copy.deepcopy(phone)
        outbounds = [x for x in profile["outbounds"] if x["type"] == "vless"]
        require(len(outbounds) == 1 and profile["route"]["final"] == outbounds[0]["tag"])
        require(all(x["type"] in {"vless", "direct", "block", "selector", "urltest"}
                    for x in profile["outbounds"]))
        outbound = outbounds[0]
        require(outbound["tls"]["enabled"] is True and outbound["tls"]["reality"]["enabled"] is True
                and outbound["tls"]["utls"]["enabled"] is True and outbound["flow"] == node["flow"])
        outbound.update(server=address, server_port=node["port"], uuid=node["uuid"], flow=node["flow"])
        outbound["tls"]["server_name"] = node["server_name"]
        outbound["tls"]["utls"]["fingerprint"] = "chrome"
        outbound["tls"]["reality"].update(public_key=node["public_key"], short_id=node["short_id"])
        files[f"iphone-singbox-ipv{version}.json"] = encode(profile)
        host = address if version == 4 else f"[{address}]"
        link = urlunsplit(original._replace(netloc=f'{node["uuid"]}@{host}:{node["port"]}',
                                           fragment=f'RPN-IPv{version}'))
        require(urlsplit(link).hostname == address and urlsplit(link).port == node["port"])
        files[f"vless-ipv{version}.txt"] = (link + "\n").encode()
    return files


def write_new(path, data):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def current_release(root):
    link = root / "current"
    if not os.path.lexists(link):
        return None
    require(link.is_symlink() and link.lstat().st_uid == os.getuid())
    target = os.readlink(link)
    require(re.fullmatch(r"release-[0-9a-f]{64}", target))
    return vps_registry.root_directory(root / target)


def publish(root, files):
    fingerprint = hashlib.sha256()
    for name, raw in sorted(files.items()):
        fingerprint.update(name.encode() + b"\0" + hashlib.sha256(raw).digest())
    release = root / ("release-" + fingerprint.hexdigest())
    with tempfile.TemporaryDirectory(dir=root) as temp:
        stage = Path(temp)
        if not release.exists():
            folder = stage / "release"
            folder.mkdir(mode=0o700)
            for name, raw in files.items():
                write_new(folder / name, raw)
            sync_directory(folder)
            folder.rename(release)
        vps_registry.root_directory(release)
        require(set(x.name for x in release.iterdir()) == set(files))
        for name, raw in files.items():
            path = vps_registry.check_file(release / name)
            require(path.read_bytes() == raw)
        if current_release(root) != release:
            pointer = stage / "next"
            pointer.symlink_to(release.name)
            os.replace(pointer, root / "current")
        sync_directory(root)


def selected_keychain_account():
    root = vps_registry.root_directory(vps_registry.default_root() / "device-profiles")
    release = current_release(root)
    require(release is not None)
    target = json.loads(vps_registry.read_public(release / "client-reference.json"))
    require(set(target) == {"schema", "account"} and target["schema"] == "rpn.client-reference.v1"
            and re.fullmatch("[A-Za-z0-9][A-Za-z0-9._-]{0,63}", target["account"]))
    return target["account"]


def store_client(node):
    store = secure_client.MacKeychain()
    try:
        secure_client.save_keychain(node, store)
    except secure_client.ExistingKeychainItem:
        pass
    require(secure_client.load_keychain(node["name"], store)["node"] == node)


def refresh(candidate_path, registration=None, initial_phone=None):
    root = vps_registry.root_directory(vps_registry.default_root()) / "device-profiles"
    root.mkdir(mode=0o700, exist_ok=True)
    vps_registry.root_directory(root)
    addresses = check_home_candidate.candidate_addresses(candidate_path)
    binding = (vps_registry.decode(vps_registry.read_public(registration))
               if registration else vps_registry.load()[0])
    require(binding["endpoint"] == addresses[0] and binding["username"] == "root")
    # The same lock serializes credential fetch, validation and publication.
    fd = os.open(root / ".publish.lock", os.O_NOFOLLOW | os.O_CREAT | os.O_RDWR, 0o600)
    with os.fdopen(fd, "r+b") as lock:
        vps_registry.check_file(root / ".publish.lock")
        fcntl.flock(lock, fcntl.LOCK_EX)
        previous = current_release(root)
        if previous:
            source = previous / "iphone-singbox-ipv4.json"
        else:
            require(initial_phone is not None)
            source = initial_phone
        phone = profile_source(source)
        with tempfile.TemporaryDirectory(dir=root) as temp:
            config = Path(temp) / "ssh.conf"
            write_new(config, vps_registry.render(binding))
            ssh = ["/usr/bin/ssh", "-F", str(config), "-T", "rpn-vps"]

            def checked(command, data=b""):
                proc = subprocess.run(ssh + [command], input=data, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, timeout=30)
                require(proc.returncode == 0)
                return proc.stdout

            require(checked(CORE + " version").splitlines()[0].decode() == "sing-box version " + PHONE_VERSION)
            raw = checked("/usr/bin/python3 -I -B - export-client",
                          (ROOT / "scripts/lib/secure_vps.py").read_bytes())
            require(0 < len(raw) <= secure_client.MAX_INPUT)
            node = secure_client.validate_node(json.loads(raw))
            files = render(node, addresses, phone)
            for name, data in files.items():
                if name.endswith(".json"):
                    checked(CORE + " check -c stdin", data)
            if not registration:
                require(vps_registry.load()[0] == binding)
            require(check_home_candidate.candidate_addresses(candidate_path) == addresses)
            store_client(node)
            files["client-reference.json"] = encode({"schema": "rpn.client-reference.v1",
                                                      "account": node["name"]})
            publish(root, files)
    return root / "current"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--registration", type=Path, help="approved typed registration before promotion")
    parser.add_argument("--phone-base", type=Path, help="existing private sing-box MT profile on first use")
    args = parser.parse_args()
    try:
        refresh(args.candidate, args.registration, args.phone_base)
    except (OSError, ValueError, KeyError, IndexError, TypeError, RuntimeError, secure_client.ClientError,
            vps_registry.RegistryError, subprocess.SubprocessError):
        print("device profiles: source, trust, core check or publication failed", file=sys.stderr)
        return 1
    print("device profiles: four import files ready; Keychain verified; both phone profiles passed sing-box " + PHONE_VERSION)
    return 0


if __name__ == "__main__":
    sys.exit(main())
