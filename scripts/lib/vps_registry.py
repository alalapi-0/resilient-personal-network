"""Non-secret VPS registration and deterministic, fail-closed SSH projection."""
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import runpy
import stat
import tempfile

FIELDS = {'schema', 'endpoint', 'ssh_port', 'username', 'identity_file', 'known_hosts_file'}
REGISTRY = 'current-vps.json'
SSH_CONFIG = 'ssh-current-vps.conf'
MAX_BYTES = 8192


class RegistryError(ValueError):
    """Messages are fixed codes, never input values."""


def require(condition, code):
    if not condition:
        raise RegistryError(code)


def default_root():
    return Path(pwd.getpwuid(os.getuid()).pw_dir) / 'Library/Application Support/resilient-personal-network'


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def safe_path(path):
    require(isinstance(path, (str, Path)), 'INVALID_PATH')
    path = Path(path)
    require(path.is_absolute() and str(path) == os.path.normpath(path), 'INVALID_PATH')
    # SSH expands tokens/environment in these directives even inside quotes.
    require(not any(ord(c) < 32 or ord(c) == 127 or c in '%$~"\\' for c in str(path)), 'INVALID_PATH')
    for item in (path, *path.parents):
        info = item.lstat()
        require(not stat.S_ISLNK(info.st_mode), 'SYMLINK_REJECTED')
        if item != path:
            require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, os.getuid())
                    and (not info.st_mode & 0o022 or
                         (info.st_uid == 0 and info.st_mode & stat.S_ISVTX)), 'UNSAFE_PARENT')
    return path


def check_file(path, *, nonempty=False):
    path = safe_path(path)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1, 'UNSAFE_FILE')
    require(not nonempty or info.st_size > 0, 'EMPTY_REFERENCE')
    return path


def root_directory(root):
    root = safe_path(root)
    info = root.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700, 'UNSAFE_REGISTRY_DIRECTORY')
    return root


def decode(raw):
    require(isinstance(raw, bytes) and len(raw) <= MAX_BYTES, 'INPUT_TOO_LARGE')
    def unique(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, 'DUPLICATE_FIELD')
            value[key] = item
        return value
    try:
        value = json.loads(raw, object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise RegistryError('INVALID_JSON') from None
    require(type(value) is dict and set(value) == FIELDS, 'INVALID_FIELDS')
    require(type(value['schema']) is int and value['schema'] == 1, 'INVALID_SCHEMA')
    endpoint = value['endpoint']
    require(type(endpoint) is str and 1 <= len(endpoint) <= 253, 'INVALID_ENDPOINT')
    try:
        address = ipaddress.ip_address(endpoint)
        require('%' not in endpoint, 'INVALID_ENDPOINT')
        value['endpoint'] = str(address)
    except ValueError:
        # Numeric dotted strings must not fall through as DNS names.
        require(not re.fullmatch(r'[0-9.]+', endpoint), 'INVALID_ENDPOINT')
        require(all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
                    for label in endpoint.split('.')), 'INVALID_ENDPOINT')
        value['endpoint'] = endpoint.lower()
    require(type(value['ssh_port']) is int and 1 <= value['ssh_port'] <= 65535, 'INVALID_PORT')
    require(type(value['username']) is str and re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', value['username']), 'INVALID_USER')
    for field in ('identity_file', 'known_hosts_file'):
        require(type(value[field]) is str, 'INVALID_REFERENCE')
        check_file(value[field], nonempty=True)  # stat only; never read private identity.
    require(value['identity_file'] != value['known_hosts_file'], 'INVALID_REFERENCE')
    return value


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def render(value):
    options = [
        ('HostName', value['endpoint']), ('Port', str(value['ssh_port'])),
        ('User', value['username']), ('IdentityFile', '"' + value['identity_file'] + '"'),
        ('UserKnownHostsFile', '"' + value['known_hosts_file'] + '"'),
        ('StrictHostKeyChecking', 'yes'), ('IdentityAgent', 'none'),
        ('IdentitiesOnly', 'yes'), ('CertificateFile', 'none'),
        ('UseKeychain', 'yes'), ('AddKeysToAgent', 'no'),
        ('PreferredAuthentications', 'publickey'), ('BatchMode', 'yes'),
        ('GlobalKnownHostsFile', '/dev/null'), ('UpdateHostKeys', 'no'),
        ('HostKeyAlgorithms', 'ssh-ed25519'), ('ForwardAgent', 'no'),
        ('ForwardX11', 'no'), ('ControlMaster', 'no'), ('ControlPath', 'none'),
        ('ProxyCommand', 'none'), ('ProxyJump', 'none'),
        ('PermitLocalCommand', 'no'), ('ClearAllForwardings', 'yes'),
        ('ConnectionAttempts', '1'), ('ConnectTimeout', '15'),
        ('ServerAliveInterval', '15'), ('ServerAliveCountMax', '2'),
    ]
    # End the Host block so subsequent Include content does not inherit it.
    return ('Host rpn-vps\n' + ''.join('    ' + k + ' ' + v + '\n' for k, v in options)
            + 'Host *\n').encode()


def read_public(path):
    check_file(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(source.fileno())
        require(info.st_uid == os.getuid() and stat.S_ISREG(info.st_mode)
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                and info.st_size <= MAX_BYTES, 'UNSAFE_FILE')
        raw = source.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES, 'INPUT_TOO_LARGE')
    return raw


@contextlib.contextmanager
def locked(root):
    root = root_directory(root)
    lock = root / '.vps-registry.lock'
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1, 'UNSAFE_LOCK')
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield root
    finally:
        os.close(fd)


def replace(root, name, raw):
    target = root / name
    if target.exists() or target.is_symlink():
        check_file(target)
    fd, temporary = tempfile.mkstemp(prefix='.vps-registry-', dir=root)
    try:
        with os.fdopen(fd, 'wb') as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, target)
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _load(root):
    raw = read_public(root / REGISTRY)
    value = decode(raw)
    require(read_public(root / SSH_CONFIG) == render(value), 'PROJECTION_MISMATCH')
    return value, digest(raw)


def load(root=None):
    """Consumer entry: rejects missing, unsafe or inconsistent projection."""
    with locked(default_root() if root is None else root) as directory:
        return _load(directory)


def expected_hash(expected, actual):
    require(type(expected) is str and re.fullmatch(r'[0-9a-f]{64}', expected)
            and expected == actual, 'CAS_MISMATCH')


def register(raw, expected=None, root=None):
    value = decode(raw)
    with locked(default_root() if root is None else root) as directory:
        current = directory / REGISTRY
        if current.exists() or current.is_symlink():
            _, actual = _load(directory)
            expected_hash(expected, actual)
        else:
            require(expected is None and not (directory / SSH_CONFIG).exists()
                    and not (directory / SSH_CONFIG).is_symlink(), 'RECOVERY_REQUIRED')
        # Registry is the commit record. A crash between writes fails closed in load;
        # recover(expected registry hash) restores its projection, never invents state.
        replace(directory, REGISTRY, encode(value))
        replace(directory, SSH_CONFIG, render(value))
        return {'status': 'registered', 'schema': 1, 'sha256': digest(encode(value)), 'alias': 'rpn-vps'}


def recover(expected, root=None):
    with locked(default_root() if root is None else root) as directory:
        raw = read_public(directory / REGISTRY)
        expected_hash(expected, digest(raw))
        value = decode(raw)
        replace(directory, SSH_CONFIG, render(value))
        _load(directory)
        return {'status': 'recovered', 'schema': 1, 'sha256': digest(raw), 'alias': 'rpn-vps'}


def status(root=None):
    _, checksum = load(root)
    return {'status': 'consistent', 'schema': 1, 'sha256': checksum, 'alias': 'rpn-vps'}


def backup_doctor_root():
    return Path(pwd.getpwuid(os.getuid()).pw_dir) / '.local/share/lab-connection-doctor'


def approved_backup(doctor_root=None):
    """Load only the current doctor's pinned module, manifest and generated projection."""
    root = backup_doctor_root() if doctor_root is None else Path(doctor_root)
    main = safe_path(root / 'doctor.py')
    info = main.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and
            not info.st_mode & 0o022 and info.st_nlink == 1, 'UNSAFE_DOCTOR')
    current = runpy.run_path(str(main), run_name='adopted_lab_doctor')
    module = root / 'backup_doctor_v2.py'
    source = current['reviewed_bytes'](module, current['BACKUP_V2_MODULE_SHA'])
    namespace = {'__name__': 'approved_backup_doctor', '__file__': str(module)}
    exec(compile(source, str(module), 'exec'), namespace)
    path = root / 'backup-adoption-v2.json'
    pin = current['BACKUP_V2_MANIFEST_SHA']
    manifest, config, data = namespace['load'](path, pin)
    return path, pin, manifest, config, data


def matches_backup(entry, manifest, config, data):
    """Compare the approved route, identity reference and public host pin; never open identity_file."""
    if (any(config.get(key) != entry[key] for key in ('endpoint', 'ssh_port', 'username'))
            or manifest['identity']['file'] != entry['identity_file']):
        return False
    return data['vps_known_hosts'] == public_host_pins(entry)


def public_host_pins(entry):
    path = check_file(entry['known_hosts_file'], nonempty=True)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= 65536, 'UNSAFE_PUBLIC_PIN')
        return stream.read(65537)


def current_backup_config():
    """The patrol's network entry point. An old doctor pin alone cannot authorize a stale VPS."""
    with locked(default_root()) as directory:
        entry, sha = _load(directory)
        _, pin, manifest, config, data = approved_backup()
        require(matches_backup(entry, manifest, config, data), 'BACKUP_NOT_CURRENT')
        folder = Path(manifest['assets']['ssh_config']['path']).parent
        origin = folder / 'generation.json'
        if origin.exists() or origin.is_symlink():
            source = json.loads(read_public(origin))
            require(source.get('manifest_sha256') == pin and source.get('vps_registry_sha256') == sha,
                    'BACKUP_GENERATION_STALE')
        return manifest['assets']['ssh_config']['path']
