"""Prepare and validate a local backup-SSH candidate using RPR's release generator."""
import base64
import ipaddress
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import uuid

from . import vps_registry as registry

POINTER = 'backup-ssh-candidate.json'
RELEASES = 'backup-ssh-releases'
MANIFEST = 'backup-adoption-v2.json'
GENERATION = 'generation.json'


def generator():
    # Same checkout layout as the approved maintenance tools; never take code from env/PYTHONPATH.
    source = Path(__file__).resolve().parents[3] / 'remote-project-review/native'
    for file in ('vps_transport_release.py', 'ssh_backup_doctor.py', '__init__.py'):
        path = registry.safe_path(source / file)
        info = path.lstat()
        registry.require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o022,
                         'UNSAFE_GENERATOR')
    package = '_rpn_reviewed_backup'
    if package not in sys.modules:
        spec = importlib.util.spec_from_file_location(package, source / '__init__.py',
                                                     submodule_search_locations=[str(source)])
        module = importlib.util.module_from_spec(spec)
        sys.modules[package] = module
        spec.loader.exec_module(module)
    from importlib import import_module
    return import_module(package + '.vps_transport_release')


def origin(folder, pin, sha):
    raw = json.loads(registry.read_public(folder / GENERATION))
    registry.require(isinstance(raw, dict) and set(raw) ==
                     {'schema', 'vps_registry_sha256', 'previous_manifest_sha256', 'manifest_sha256', 'adoption'}
                     and raw['schema'] == 1 and raw['adoption'] == 'not_performed'
                     and raw['manifest_sha256'] == pin and raw['vps_registry_sha256'] == sha
                     and re.fullmatch('[0-9a-f]{64}', raw['previous_manifest_sha256']), 'INVALID_BACKUP_GENERATION')
    return raw


def validated(folder, pin, entry, sha, approved, engine):
    _, predecessor, previous, old_config, old_assets = approved
    registry.root_directory(folder)
    record = origin(folder, pin, sha)
    registry.require(predecessor in (record['previous_manifest_sha256'], pin), 'PREVIOUS_ADOPTION_CHANGED')
    registry.require(re.fullmatch('[0-9a-f]{64}', pin) is not None, 'INVALID_MANIFEST_PIN')
    candidate = json.loads(engine.doctor.approved(folder / MANIFEST, pin))
    filenames = {'runtime': 'runtime.py', 'transport': 'transport.json', 'vps_known_hosts': 'vps_known_hosts',
                 'linux_known_hosts': 'linux_known_hosts', 'ssh_config': 'ssh.conf'}
    registry.require(set(candidate['assets']) == set(filenames) and
                     all(candidate['assets'][name]['path'] == str(folder / file)
                         for name, file in filenames.items()), 'CANDIDATE_ASSET_PATH_MISMATCH')
    # doctor.load executes the approved transport runtime. Establish its approved predecessor
    # provenance BEFORE calling it; the candidate's self-declared hash is insufficient.
    for retained in ('runtime', 'linux_known_hosts'):
        registry.require(candidate['assets'][retained]['sha256'] == registry.digest(old_assets[retained]),
                         'CANDIDATE_RETAINED_ASSET_CHANGED')
    expect_identity = dict(previous['identity'], file=entry['identity_file'],
                           linux_known_hosts=str(folder / filenames['linux_known_hosts']))
    registry.require(candidate['identity'] == expect_identity, 'CANDIDATE_IDENTITY_CHANGED')
    candidate, config, assets = engine.doctor.load(folder / MANIFEST, pin)
    expect_config = dict(old_config, endpoint=entry['endpoint'], ssh_port=entry['ssh_port'],
                         username=entry['username'], known_hosts=str(folder / filenames['vps_known_hosts']))
    registry.require(config == expect_config and registry.matches_backup(entry, candidate, config, assets),
                     'CANDIDATE_VPS_MISMATCH')
    return folder, record


def endpoint_keys(config, pins):
    endpoint, port = config['endpoint'], config['ssh_port']
    target = endpoint if port == 22 else f'[{endpoint}]:{port}'
    # OpenSSH handles bracketed/nonstandard ports and hashed host labels. Only its own public
    # fixture/approved key bytes cross stdin; no SSH connection or authentication is performed.
    query = subprocess.run(['/usr/bin/ssh-keygen', '-F', target, '-f', '/dev/stdin'], input=pins,
                           capture_output=True, timeout=3)
    keys = set()
    prefix = bytes.fromhex('0000000b') + b'ssh-ed25519' + bytes.fromhex('00000020')
    for line in query.stdout.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[0].startswith((b'@', b'#')) or parts[1] != b'ssh-ed25519':
            continue
        blob = base64.b64decode(parts[2], validate=True)
        registry.require(blob.startswith(prefix) and len(blob) == len(prefix) + 32, 'BACKUP_ENDPOINT_PIN_MISSING')
        keys.add(blob)
    registry.require(query.returncode == 0 and keys, 'BACKUP_ENDPOINT_PIN_MISSING')
    return keys



def candidate(root, entry, sha, approved, engine, *, create):
    previous, previous_pin, manifest, config, assets = approved
    path = root / POINTER
    record = None
    if path.exists() or path.is_symlink():
        pointer = json.loads(registry.read_public(path))
        registry.require(set(pointer) == {'schema', 'registry', 'previous', 'manifest', 'release'}
                         and pointer['schema'] == 1 and re.fullmatch('release-[0-9a-f]{32}', pointer['release'])
                         and all(re.fullmatch('[0-9a-f]{64}', pointer[x])
                                 for x in ('registry', 'previous', 'manifest')), 'INVALID_CANDIDATE_POINTER')
        if pointer['registry'] == sha and previous_pin in (pointer['previous'], pointer['manifest']):
            folder = root / RELEASES / pointer['release']
            folder, record = validated(folder, pointer['manifest'], entry, sha, approved, engine)
            registry.require(record['previous_manifest_sha256'] == pointer['previous'], 'INVALID_CANDIDATE_POINTER')
            return folder, record

    # A release adopted before this RPN wrapper can still be verified through the pinned doctor.
    folder = Path(manifest['assets']['ssh_config']['path']).parent
    if registry.matches_backup(entry, manifest, config, assets) and (folder / GENERATION).exists():
        legacy = json.loads(registry.read_public(folder / GENERATION))
        if legacy.get('vps_registry_sha256') == sha and legacy.get('manifest_sha256') == previous_pin:
            return validated(folder, previous_pin, entry, sha, approved, engine)
    if not create:
        return None

    try:
        ipaddress.IPv4Address(entry['endpoint'])
    except ipaddress.AddressValueError:
        raise registry.RegistryError('BACKUP_REQUIRES_IPV4') from None
    parent = root / RELEASES
    if not parent.exists():
        parent.mkdir(mode=0o700)
    registry.root_directory(parent)
    if entry['endpoint'] != config['endpoint']:
        old_keys = endpoint_keys(config, assets['vps_known_hosts'])
        new_keys = endpoint_keys(entry, registry.public_host_pins(entry))
        registry.require(old_keys.isdisjoint(new_keys), 'PREVIOUS_VPS_KEY_REUSED')
    folder = parent / ('release-' + uuid.uuid4().hex)
    # RPR manifests embed the final paths. Publish only after validation using an atomic pointer.
    # A killed preparation cannot replace or erase an earlier known-good release.
    result = engine.prepare(entry, sha, previous, previous_pin, folder)
    folder, record = validated(folder, result['manifest_sha256'], entry, sha, approved, engine)
    pointer = {'schema': 1, 'registry': sha, 'previous': previous_pin,
               'manifest': result['manifest_sha256'], 'release': folder.name}
    registry.replace(root, POINTER, registry.encode(pointer))
    return folder, record


def current_candidate(root=None):
    """Return only a candidate for the currently registered VPS and the actual Mac predecessor."""
    with registry.locked(registry.default_root() if root is None else root) as directory:
        entry, sha = registry._load(directory)
        value = candidate(directory, entry, sha, registry.approved_backup(), generator(), create=False)
        registry.require(value is not None, 'BACKUP_PREPARE_REQUIRED')
        return value


def inspect(*, prepare=False, expected=None, root=None):
    destination = registry.default_root() if root is None else root
    with registry.locked(destination) as directory:
        entry, sha = registry._load(directory)
        if expected is not None:
            registry.expected_hash(expected, sha)
        result = {'vps_registry_sha256': sha, 'candidate': 'not_prepared',
                  'mac_doctor': 'not_configured', 'mac_ssh_include': 'not_verified',
                  'linux_tunnel': 'not_verified', 'vps_account_listener': 'not_verified',
                  'fresh_two_hop_login': 'not_verified'}
        home = registry.backup_doctor_root()
        if not home.exists() and not home.is_symlink():
            registry.require(not (directory / POINTER).exists(), 'BACKUP_ADOPTION_SOURCE_MISSING')
            return result
        approved = registry.approved_backup(home)
        _, pin, manifest, config, assets = approved
        if registry.matches_backup(entry, manifest, config, assets):
            result['mac_doctor'] = 'current_material'
            generation = Path(manifest['assets']['ssh_config']['path']).parent / GENERATION
            if generation.exists() or generation.is_symlink():
                actual = json.loads(registry.read_public(generation))
                if actual.get('vps_registry_sha256') != sha or actual.get('manifest_sha256') != pin:
                    result['mac_doctor'] = 'stale_generation'
        else:
            result['mac_doctor'] = 'stale'
        packet = candidate(directory, entry, sha, approved, generator(), create=prepare)
        if packet:
            _, record = packet
            result.update(candidate='verified', manifest_sha256=record['manifest_sha256'])
            if record['manifest_sha256'] == pin:
                result['mac_doctor'] = 'candidate_adopted'
        return result
