"""Boot-only provider for the reviewed Linux node program. No session or network calls."""
import os
from pathlib import Path
import stat
import time


# This module is included in the single pinned runtime. Its surrounding adapter
# defines validate_registration, Rejected, sha, canonical, MAX_INPUT, load_helper,
# parse_source, run and BINARY. The node manifest remains the only selector.
BOOT_SOURCE = 'systemd-host-tpm2-v1'
BOOT_VAULT = Path('/etc/resilient-personal-network/boot-profiles')
BOOT_LIMIT = 2 * 1024 * 1024


def boot_name(registration):
    return 'rpn-' + sha(canonical(validate_registration(registration)))


def boot_vault():
    if os.getuid()!=0 or os.geteuid()!=0:
        raise Rejected('ROOT_REQUIRED')
    vault = BOOT_VAULT
    if vault.resolve(strict=True)!=vault:
        raise Rejected('BOOT_VAULT_REDIRECTED')
    for parent in (vault,*vault.parents):
        st = parent.lstat()
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022
                or (parent==vault and stat.S_IMODE(st.st_mode)!=0o700)):
            raise Rejected('BOOT_VAULT_UNTRUSTED')
    return vault


def boot_read(registration):
    """Open just the encrypted artifact for this registration, never a caller path."""
    path = boot_vault() / (boot_name(registration)+'.cred')
    def stamp(st):
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1
                or stat.S_IMODE(st.st_mode)!=0o600 or not 0<st.st_size<=BOOT_LIMIT):
            raise Rejected('BOOT_FILE_UNTRUSTED')
        return (st.st_dev,st.st_ino,st.st_ctime_ns,st.st_mtime_ns,st.st_size)
    expected = stamp(path.lstat())
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        if stamp(os.fstat(f.fileno()))!=expected:
            raise Rejected('BOOT_FILE_CHANGED')
        raw = f.read(BOOT_LIMIT+1)
        if (len(raw)!=expected[-1] or stamp(os.fstat(f.fileno()))!=expected
                or stamp(path.lstat())!=expected):
            raise Rejected('BOOT_FILE_CHANGED')
    return raw


def boot_command(action,registration):
    if action not in ('encrypt','decrypt'):
        raise Rejected('BOOT_INPUT_INVALID')
    args = ['/usr/bin/systemd-creds','--no-ask-password','--name='+boot_name(registration)]
    if action=='encrypt':
        args += ['--with-key=host+tpm2']
    return args+[action,'-','-']


def boot_timeout(limit,deadline):
    if deadline is None:
        return limit
    left = deadline-time.monotonic()
    if left<=0:
        raise Rejected('BOOT_CHECK_TIMEOUT')
    return min(limit,left)


def boot_codec(action,registration,data,*,deadline=None):
    """Use a machine-local system credential. No literal data in argv, env or logs."""
    if os.getuid()!=0 or os.geteuid()!=0:
        raise Rejected('ROOT_REQUIRED')
    if (action not in ('encrypt','decrypt') or type(data) is not bytes
            or not 0<len(data)<=(MAX_INPUT if action=='encrypt' else BOOT_LIMIT)):
        raise Rejected('BOOT_INPUT_INVALID')
    response = run(boot_command(action,registration),data=data,env={'PATH':'/usr/bin:/bin','LANG':'C'},
                   timeout=boot_timeout(15,deadline))
    if response.returncode or not 0<len(response.stdout)<=(BOOT_LIMIT if action=='encrypt' else MAX_INPUT):
        raise Rejected('BOOT_CREDENTIAL_FAILED')
    return response.stdout


def boot_validate(registration,raw,*,deadline=None):
    """Derive fresh routes after login-independent input, using the original validator."""
    try:
        if canonical(json.loads(raw))!=raw:
            raise Rejected('BOOT_PROFILE_NONCANONICAL')
    except (ValueError,RecursionError):
        raise Rejected('BOOT_PROFILE_INVALID') from None
    helper = load_helper(registration)
    _, adapted = parse_source(raw,registration,helper)
    payload = canonical(adapted)
    if run([str(BINARY),'check','-c','stdin'],data=payload,timeout=boot_timeout(30,deadline)).returncode:
        raise Rejected('SING_BOX_CHECK_FAILED')
    return payload


def boot_seal(registration,source,*,expected=None,deadline=None):
    """Owner provisioning primitive for an independently supplied profile. No file writes."""
    if os.getuid()!=0 or os.geteuid()!=0:
        raise Rejected('ROOT_REQUIRED')
    validate_registration(registration)
    if type(source) is not bytes or not 0<len(source)<=MAX_INPUT or sha(source)!=registration['config_sha256']:
        raise Rejected('BOOT_PROFILE_MISMATCH')
    payload = boot_validate(registration,source,deadline=deadline)
    if expected is not None and sha(payload)!=expected:
        raise Rejected('BOOT_ROUTE_DRIFT')
    sealed = boot_codec('encrypt',registration,source,deadline=deadline)
    if boot_codec('decrypt',registration,sealed,deadline=deadline)!=source:
        raise Rejected('BOOT_ROUND_TRIP_FAILED')
    return sealed


def boot_check(registration,*,deadline=None,selected=False):
    """Missing or stale credentials stop this registration. No interactive fallback."""
    try:
        sealed = boot_read(registration)
    except (OSError,RuntimeError):
        raise Rejected('BOOT_UNAVAILABLE') from None
    body = boot_codec('decrypt',registration,sealed,deadline=deadline)
    if sha(body)!=registration['config_sha256']:
        raise Rejected('BOOT_PROFILE_MISMATCH')
    payload = boot_validate(registration,body,deadline=deadline)
    if selected and boot_read(registration) != sealed:
        raise Rejected('BOOT_SELECTION_CHANGED')
    return payload


def boot_selected(registration, *, deadline=None):
    """Use the same selected profile for a preflight and a real service start."""
    original = protected(MANIFEST)
    if validate_registration(json.loads(original)) != registration:
        raise Rejected('BOOT_SELECTION_CHANGED')
    payload = boot_check(registration,deadline=deadline,selected=True)
    if protected(MANIFEST) != original:
        raise Rejected('BOOT_SELECTION_CHANGED')
    boot_timeout(1,deadline)
    return payload


def boot_preflight():
    """Read only the approved installation. Do not invoke the proxy or the desktop."""
    try:
        if sys.platform != 'linux' or os.getuid()!=0 or os.geteuid()!=0:
            raise Rejected('ROOT_REQUIRED')
        deadline = time.monotonic()+45
        if sys.stdin.isatty():
            raise Rejected('BOOT_EXPECTATION_REQUIRED')
        expected = sys.stdin.buffer.read(65)
        if len(expected)!=64:
            raise Rejected('BOOT_EXPECTATION_REQUIRED')
        program = Path(__file__)
        image = protected(program)
        raw = protected(MANIFEST)
        registration = validate_registration(json.loads(raw))
        if sha(boot_selected(registration,deadline=deadline)).encode('ascii')!=expected:
            raise Rejected('BOOT_ROUTE_DRIFT')
        if protected(program)!=image or protected(MANIFEST)!=raw:
            raise Rejected('BOOT_SELECTION_CHANGED')
        boot_timeout(1,deadline)
    except Exception:
        print('NETWORK_ERROR:BOOT_PREFLIGHT_UNCONFIRMED',file=sys.stderr)
        return 78
    print(json.dumps(dict(check='boot_profile_verified',activation='not_performed',
                          headless_verified=False)))
    return 0
