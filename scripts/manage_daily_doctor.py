#!/usr/bin/env python3
"""Preview, install or undo the daily doctor adapter without replacing the adopted SSH pins."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib import backup_mac_adoption as mac, vps_registry as reg

FILES = ('lib/__init__.py', 'lib/daily_doctor.py', 'lib/patrol_transport.py', 'lib/vps_registry.py', 'manage_daily_ssh.py')
MARK = '# RPN daily doctor adapter v1'
ORIGINAL = 'if __name__ == "__main__":\n    raise SystemExit(main())\n'
PIN = re.compile(rb"(?m)^BACKUP_V2_MANIFEST_SHA = '[a-f0-9]{64}'$")
OLD_ALIASES = '    for alias in (*ALIASES, "lab-linux-backup"):'
OLD_CLEAN = '        clean = {"status": choice(item.get("status"), FAILURE_STATUSES)}'
OLD_TCP = '    if primary.get("alias") != "lab-linux-backup" and tcp != "open":'


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def payload():
    base = Path(__file__).resolve().parent
    return {name: (b'' if name == 'lib/__init__.py' else (base / name).read_bytes()) for name in FILES}


def changes(data):
    checksums = {name: digest(raw) for name, raw in data.items()}
    version = digest(reg.encode(checksums))
    hook = f'''{MARK}
if __name__ == "__main__":
    import sys
    if "--backup" in sys.argv[1:]:
        raise SystemExit(main())
    bundle = ROOT / ".rpn-daily-doctor" / "{version}"
    try:
        for file, pin in {checksums!r}.items():
            reviewed_bytes(bundle / file, pin)
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(bundle))
        from lib.daily_doctor import main as daily_main
        raise SystemExit(daily_main(globals()))
    except (OSError, ValueError, ImportError, subprocess.SubprocessError):
        print('无法核对当前巡检入口。', file=sys.stderr)
        raise SystemExit(1)
'''
    additions = [
        (ORIGINAL, hook),
        (OLD_ALIASES, OLD_ALIASES.replace('"lab-linux-backup"', '"lab-linux-backup", "lab-linux-tailscale"')),
        (OLD_CLEAN, OLD_CLEAN + '''
        if item.get("transport") in ("vps_ssh", "tailscale"):
            clean["transport"] = item["transport"]
            if item.get("address_family") in (4, 6):
                clean["address_family"] = item["address_family"]
            if item.get("status") == "unverified_route":
                clean["status"] = "unverified_route"'''),
        (OLD_TCP, '    if primary.get("transport") not in ("vps_ssh", "tailscale") and '
                  'primary.get("alias") != "lab-linux-backup" and tcp != "open":')
    ]
    return version, [(a.encode(), b.encode()) for a, b in additions]


def transform(raw, edits):
    for old, new in edits:
        reg.require(raw.count(old) == 1, 'UNREVIEWED_DOCTOR_STRUCTURE')
        raw = raw.replace(old, new, 1)
    compile(raw, 'doctor.py', 'exec')
    return raw


def put(folder, name, data):
    path = folder / name
    if path.exists() or path.is_symlink():
        reg.require(mac._snapshot(path) == (data, 0o600), 'IMMUTABLE_FILE_CHANGED')
    else:
        reg.replace(folder, name, data)


def directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    return reg.root_directory(path)


def commit_token(raw, mode, bundle):
    return digest(reg.encode([digest(raw), mode, bundle]))


def install(action, expected, doctor, root, data):
    doc = doctor / 'doctor.py'
    before, mode = mac._snapshot(doc)
    bundle, edits = changes(data)
    manager = doctor / '.rpn-daily-doctor'
    installed = MARK.encode() in before
    if action == 'rollback':
        reg.require(isinstance(expected, str) and re.fullmatch(r'[a-f0-9]{64}', expected), 'RECEIPT_REQUIRED')
        preimage = reg.root_directory(root / 'daily-doctor' / expected)
        previous, _ = mac._snapshot(preimage / 'doctor.before')
        spec = json.loads(reg.read_public(preimage / 'receipt.json'))
        reg.require(isinstance(spec.get('bundle'), str) and re.fullmatch(r'[a-f0-9]{64}', spec['bundle']),
                    'INVALID_RECEIPT')
        folder = reg.root_directory(manager / spec['bundle'])
        recorded = {name: mac._snapshot(folder / name)[0] for name in FILES}
        original_version, old_edits = changes(recorded)
        reg.require(spec['bundle'] == original_version and commit_token(previous, mode, original_version) == expected,
                    'WRONG_PREIMAGE')
        recovered = transform(before, [(new, old) for old, new in old_edits]) if installed else before
        if recovered != previous:
            # Rotation can independently update exactly this pin. Check its currently adopted manifest.
            reg.require(len(PIN.findall(previous)) == len(PIN.findall(recovered)) == 1 and
                        PIN.sub(b'<pin>', previous) == PIN.sub(b'<pin>', recovered), 'UNRELATED_DOCTOR_CHANGE')
            reg.approved_backup(doctor)
        if installed:
            mac._swap(doc, (before, mode), recovered)
        return {'status': 'rolled_back'}

    if installed:
        location = reg.root_directory(manager / bundle)
        for name, value in data.items():
            reg.require(mac._snapshot(location / name) == (value, 0o600), 'INSTALLED_ADAPTER_DRIFT')
        recovered = transform(before, [(new, old) for old, new in edits])
        reg.require(transform(recovered, edits) == before, 'INSTALLED_ADAPTER_DRIFT')
        return {'status': 'current'}
    after = transform(before, edits)
    token = commit_token(before, mode, bundle)
    if action in ('preview', 'status'):
        return {'status': 'change_required', 'expected': token}
    reg.require(action == 'apply' and token == expected, 'PREIMAGE_CHANGED')
    folder = directory(directory(manager) / bundle)
    directory(folder / 'lib')
    for name, value in data.items():
        p = folder / name
        put(p.parent, p.name, value)
    receipt = directory(directory(root / 'daily-doctor') / token)
    put(receipt, 'doctor.before', before)
    put(receipt, 'receipt.json', reg.encode({'bundle': bundle}))
    mac._swap(doc, (before, mode), after)
    return {'status': 'adopted', 'receipt': token}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('preview', 'status', 'apply', 'rollback'))
    parser.add_argument('digest', nargs='?')
    args = parser.parse_args()
    try:
        root = reg.root_directory(reg.default_root())
        call = (args.action, args.digest, reg.backup_doctor_root(), root, payload())
        if args.action in ('preview', 'status'):
            result = install(*call)
        else:
            with reg.locked(directory(root / 'backup-rotation')):
                result = install(*call)
        print(json.dumps(result))
    except (OSError, ValueError, SyntaxError, KeyError) as exc:
        print(str(exc) if isinstance(exc, reg.RegistryError) else 'DOCTOR_ADOPTION_UNCONFIRMED', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
