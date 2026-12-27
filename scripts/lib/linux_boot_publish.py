"""Separate owner provisioning step. Never imported by the service or the patrol."""
import ctypes
import errno
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import time


class Unconfirmed(Exception):
    pass


class _Refused(Exception):
    pass


def _require(value, reason):
    if not value:
        raise _Refused(reason)


def _renameat(fd, source, target, flags):
    method = getattr(ctypes.CDLL(None, use_errno=True), 'renameat2', None)
    if method is None:
        raise OSError(errno.ENOSYS, 'renameat2 unavailable')
    method.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    method.restype = ctypes.c_int
    if method(fd, os.fsencode(source), fd, os.fsencode(target), flags):
        raise OSError(ctypes.get_errno(), 'rename failed')


def _rename(fd, source, target):
    _renameat(fd, source, target, 1)  # RENAME_NOREPLACE


def _exchange(fd, source, target):
    _renameat(fd, source, target, 2)  # RENAME_EXCHANGE


def _stat(fd, name):
    try:
        return os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _stamp(info, mode=0o600):
    _require(info is not None and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
             and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == mode,
             'BOOT_FILE_UNTRUSTED')
    return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size


def _publish(fd, name, sealed, guard):
    _write_exclusive(fd, name, sealed, guard, 0o600)


def _write_exclusive(fd, name, raw, guard, mode):
    """Only remove the originally opened temporary inode."""
    tmp = '.pending-' + secrets.token_hex(16)
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(tmp, flags, 0o600, dir_fd=fd), 'w+b') as stream:
        f = stream.fileno()
        opened = os.fstat(f)
        moved = False
        try:
            _require(stream.write(raw) == len(raw), 'BOOT_WRITE_INCOMPLETE')
            stream.flush()
            os.fchmod(f, mode)
            os.fsync(f)
            stream.seek(0)
            stamp = _stamp(os.fstat(f),mode)
            _require(stream.read(len(raw)+1) == raw, 'BOOT_WRITE_INCOMPLETE')
            guard()
            _require(stamp == _stamp(_stat(fd, tmp),mode) == _stamp(os.fstat(f),mode), 'BOOT_STAGE_CHANGED')
            _rename(fd, tmp, name)
            moved = True
            os.fsync(fd)
            _require(_stamp(_stat(fd, name),mode) == _stamp(os.fstat(f),mode), 'BOOT_FILE_CHANGED')
        finally:
            if not moved:
                leftover = _stat(fd, tmp)
                if leftover is not None and os.path.samestat(opened, leftover):
                    os.unlink(tmp, dir_fd=fd)


def _require_root():
    _require(os.getuid() == os.geteuid() == 0, 'ROOT_REQUIRED')


def _probe_binding(adapter, deadline, guard):
    """Prove a fresh, synthetic name-bound round trip before asking for an original."""
    probe = secrets.token_bytes(32)
    name = dict(schema='rpn.linux-node.v1', username='fixture', profile='boot-test',
                bootstrap_sha256='a'*64, binary_sha256='b'*64, config_sha256=adapter.sha(probe))
    other = dict(name, profile='boot-test-other')
    _require(adapter.boot_name(name) != adapter.boot_name(other), 'BOOT_BINDING_UNCONFIRMED')
    guard()
    sealed = adapter.boot_codec('encrypt', name, probe, deadline=deadline)
    _require(type(sealed) is bytes and 0 < len(sealed) <= adapter.BOOT_LIMIT and sealed != probe,
             'BOOT_BINDING_UNCONFIRMED')

    def read_back():
        guard()
        _require(adapter.boot_codec('decrypt', name, sealed, deadline=deadline) == probe,
                 'BOOT_BINDING_UNCONFIRMED')

    read_back()
    guard()
    # A signal, timeout or partial output is not proof of rejection.
    refused = adapter.run(adapter.boot_command('decrypt', other), data=sealed,
                          env={'PATH':'/usr/bin:/bin','LANG':'C'},
                          timeout=adapter.boot_timeout(15, deadline))
    _require(refused.returncode > 0 and refused.stdout == b'', 'BOOT_BINDING_UNCONFIRMED')
    read_back()
    guard()


def _session_bus(prefix):
    # session() has authenticated the account and the bus. Its path can be
    # reused across logins, so compare the socket itself around the lookup.
    key = 'DBUS_SESSION_BUS_ADDRESS=unix:path='
    paths = [item[len(key):] for item in prefix if item.startswith(key)]
    _require(len(paths) == 1 and re.fullmatch(r'/run/user/[1-9][0-9]*/bus', paths[0]),
             'BOOT_SOURCE_UNCONFIRMED')
    info = os.lstat(paths[0])
    _require(stat.S_ISSOCK(info.st_mode) and str(info.st_uid) == paths[0].split('/')[3],
             'BOOT_SOURCE_UNCONFIRMED')
    return info.st_dev, info.st_ino, info.st_ctime_ns


def _canonical_source(adapter, registration, raw):
    # The original store writes canonical JSON with a newline. The lookup may
    # omit the terminator or append one. Do not rewrite any other input bytes.
    _require(type(raw) is bytes and 0 < len(raw) <= adapter.MAX_INPUT + 1,
             'BOOT_SOURCE_UNCONFIRMED')
    if raw.endswith(b'\n\n'):
        raw = raw[:-1]
    elif not raw.endswith(b'\n'):
        raw += b'\n'
    _require(len(raw) <= adapter.MAX_INPUT and adapter.sha(raw) == registration['config_sha256'],
             'BOOT_SOURCE_UNCONFIRMED')
    return raw


def _seal_registered(adapter, registration, expected, deadline, guard):
    """Resolve only the validated role. No caller-supplied profile name or plaintext output."""
    _require_root()
    prefix = adapter.session(registration)
    bus = _session_bus(prefix)

    def available():
        guard()
        # The unchanged adapter bounds its one SearchItems call to 20 s.
        _require(adapter.boot_timeout(20, deadline) == 20, 'BOOT_CHECK_TIMEOUT')
        _require(adapter.keyring_status(prefix, registration) == 'one_unlocked',
                 'BOOT_SOURCE_UNCONFIRMED')
        guard()
        _require(_session_bus(prefix) == bus, 'BOOT_SOURCE_UNCONFIRMED')

    available()
    response = adapter.run(prefix + ['/usr/bin/secret-tool', 'lookup', *adapter.attributes(registration)],
                           timeout=adapter.boot_timeout(20, deadline))
    _require(response.returncode == 0, 'BOOT_SOURCE_UNCONFIRMED')
    raw = _canonical_source(adapter, registration, response.stdout)
    _require(adapter.session(registration) == prefix and _session_bus(prefix) == bus,
             'BOOT_SOURCE_UNCONFIRMED')
    available()
    return adapter.boot_seal(registration, raw, expected=expected, deadline=deadline)


def _prepare(adapter, manifest_sha, expected, seal, authorize, adoption, generation, read_plan, deadline=None):
    if deadline is None:
        deadline = time.monotonic() + 90
    _require_root()
    _require(adapter.BOOT_SOURCE == 'systemd-host-tpm2-v1', 'BOOT_PROVIDER_CHANGED')
    raw = adapter.protected(adapter.MANIFEST)
    _require(adapter.sha(raw) == manifest_sha, 'REGISTRATION_DRIFT')
    old = adapter.validate_registration(json.loads(raw))
    regs = {'previous': old}
    replacing = any(field is not None for field in (adoption, generation, read_plan))
    if replacing:
        _require(adoption is not None and adoption.MANIFEST == adapter.MANIFEST
                 and callable(read_plan) and isinstance(generation, str)
                 and re.fullmatch('[0-9a-f]{64}', generation), 'BOOT_SET_INVALID')
        plan_raw = read_plan(deadline)
        _require(type(plan_raw) is bytes and 0 < len(plan_raw) <= 65536
                 and adapter.sha(plan_raw) == generation, 'STAGE_DRIFT')
        plan = json.loads(plan_raw)
        _require(adoption.encode(plan) == plan_raw, 'STAGE_DRIFT')
        adoption.validate_plan(plan, old, adapter)
        for role in ('ipv6', 'ipv4'):
            regs[role] = dict(plan['profiles'][role])
    expected = dict(expected)
    _require(set(expected) == set(regs) and all(re.fullmatch('[0-9a-f]{64}', v) for v in expected.values())
             and len({reg['config_sha256'] for reg in regs.values()}) == len(regs)
             and len({reg['profile'] for reg in regs.values()}) == len(regs), 'BOOT_SET_INVALID')
    names = {role: adapter.boot_name(reg)+'.cred' for role, reg in regs.items()}
    _require(all(re.fullmatch(r'rpn-[0-9a-f]{64}\.cred', n) for n in names.values()), 'BOOT_NAME_INVALID')

    def approved():
        adapter.boot_timeout(1, deadline)
        _require(authorize(deadline) is True, 'BOOT_AUTHORITY_CHANGED')
        if replacing:
            _require(read_plan(deadline) == plan_raw, 'STAGE_DRIFT')
            adoption.validate_plan(plan, old, adapter)
        _require(adapter.protected(adapter.MANIFEST) == raw, 'REGISTRATION_DRIFT')
        adapter.boot_timeout(1, deadline)

    approved()
    fd = os.open(adapter.boot_vault(), os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        verified = {}

        def guard():
            approved()
            _require(os.path.samestat(os.fstat(fd), adapter.boot_vault().lstat()), 'BOOT_DIRECTORY_CHANGED')
            for role, stamp in verified.items():
                _require(_stamp(_stat(fd, names[role])) == stamp, 'BOOT_FILE_CHANGED')

        def verify(role):
            before = _stamp(_stat(fd, names[role]))
            payload = adapter.boot_check(regs[role], deadline=deadline)
            _require(adapter.sha(payload) == expected[role], 'BOOT_ROUTE_DRIFT')
            verified[role] = before
            guard()

        guard()
        # Check every existing file before asking the protected source for anything missing.
        for role, name in names.items():
            if _stat(fd, name) is not None:
                verify(role)
            elif role == 'previous' and replacing:
                raise _Refused('BOOT_ROLLBACK_MISSING')
        reused = len(verified)
        for role, name in names.items():
            if role in verified:
                continue
            guard()
            sealed = seal(role, regs[role], expected[role], deadline, guard)
            _require(type(sealed) is bytes and 0 < len(sealed) <= adapter.BOOT_LIMIT, 'BOOT_INPUT_INVALID')
            guard()
            _publish(fd, name, sealed, guard)
            verify(role)
        # A prior process may have stopped between rename and the directory sync.
        os.fsync(fd)
        guard()
        return dict(state='boot_profiles_verified', created=len(verified)-reused, reused=reused, activated=False)
    finally:
        os.close(fd)


def prepare(adapter, *, manifest_sha, expected, source_for, authorize,
            adoption=None, generation=None, read_plan=None):
    """Only an approved owner transaction may supply the adapter, guards and in-memory sources.

    Enroll the current registration alone first. For a replacement, require its existing
    rollback file and a frozen home plan with both families. The owner retains the
    transaction lock, supplies approved adapted digests and rechecks management in
    authorize(deadline). read_plan(deadline) reads only the original staged plan.
    """
    def seal(role, registration, digest, deadline, guard):
        body = source_for(role, deadline)
        guard()
        return adapter.boot_seal(registration, body, expected=digest, deadline=deadline)
    return _guarded(adapter, manifest_sha, expected, seal, authorize, adoption, generation, read_plan)


def _guarded(*args, operation=_prepare):
    try:
        return operation(*args)
    except _Refused as exc:
        raise Unconfirmed(str(exc)) from None
    except Exception:
        # Never propagate command output, paths, configuration fragments or source errors.
        raise Unconfirmed('BOOT_PREPARATION_UNCONFIRMED') from None


def prepare_registered(adapter, *, manifest_sha, expected, authorize,
                       adoption=None, generation=None, read_plan=None):
    """Owner maintenance only. Use the registered account for missing roles under the same lock."""
    return _guarded(adapter, manifest_sha, expected, _registered_sealer(adapter), authorize,
                    adoption, generation, read_plan)


def _registered_sealer(adapter):
    tested = False
    def seal(role, registration, digest, deadline, guard):
        nonlocal tested
        if not tested:
            _require_root()
            _probe_binding(adapter, deadline, guard)
            tested = True
        return _seal_registered(adapter, registration, digest, deadline, guard)
    return seal


def _lock_stamp(meta):
    _require(meta is not None and stat.S_ISREG(meta.st_mode) and meta.st_uid == 0
             and meta.st_nlink == 1 and not meta.st_mode & 0o022, 'BOOT_LOCK_UNTRUSTED')
    return meta.st_dev, meta.st_ino, meta.st_ctime_ns


def _transaction_directory(base):
    _require(base.is_absolute() and base.resolve(strict=True) == base, 'BOOT_LOCK_UNTRUSTED')
    for path in (base,*base.parents):
        st = path.lstat()
        _require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
                 'BOOT_LOCK_UNTRUSTED')
    return base.lstat()


def _check_service(adoption, adapter, invocation, deadline):
    raw = adoption.run(['/usr/bin/systemctl','show','--property=Id,ActiveState,LoadState,'
                        'NeedDaemonReload,InvocationID','--',adoption.UNIT],
                       timeout=adapter.boot_timeout(2,deadline))
    lines = raw.decode('ascii').splitlines()
    _require(len(lines)==5 and dict(row.split('=',1) for row in lines)==dict(
        Id=adoption.UNIT, ActiveState='active', LoadState='loaded',
        NeedDaemonReload='no', InvocationID=invocation), 'BOOT_SERVICE_CHANGED')


def _check_installed(adapter, adoption, original, expected, confirm, deadline):
    _require(adapter.BOOT_SOURCE=='systemd-host-tpm2-v1','BOOT_TRANSACTION_INVALID')
    _require(set(expected)=={'previous'} and re.fullmatch('[0-9a-f]{64}',expected['previous']),
             'BOOT_SET_INVALID')
    _require(adapter.protected(adapter.MANIFEST)==original,'REGISTRATION_DRIFT')
    command=['/usr/bin/python3','-I','-B',str(adoption.RUNTIME),'check-boot']
    reply=adoption.run(command,data=expected['previous'].encode('ascii'),timeout=adapter.boot_timeout(50,deadline))
    result=dict(check='boot_profile_verified',activation='not_performed',headless_verified=False)
    _require(reply==(json.dumps(result)+'\n').encode(),'BOOT_REPLY_UNCONFIRMED')
    confirm(deadline)
    _require(adapter.protected(adapter.MANIFEST)==original,'REGISTRATION_DRIFT')
    adapter.boot_timeout(1,deadline)
    return result


def _image(fd, name, raw, mode=0o644):
    """Pin both bytes and the open inode. Never follow a link or block on a special file."""
    info = _stat(fd,name)
    stamp = _stamp(info,mode)
    _require(info.st_size==len(raw) and info.st_gid==os.getegid(),'BOOT_IMAGE_CHANGED')
    flags = os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
    with os.fdopen(os.open(name,flags,dir_fd=fd),'rb') as handle:
        _require(_stamp(os.fstat(handle.fileno()),mode)==stamp and handle.read(len(raw)+1)==raw
                 and _stamp(os.fstat(handle.fileno()),mode)==stamp
                 and _stamp(_stat(fd,name),mode)==stamp,'BOOT_IMAGE_CHANGED')
    return stamp


def _ensure_vault(adapter, guard):
    vault = adapter.BOOT_VAULT
    _require(vault.parent==adapter.MANIFEST.parent and vault.name=='boot-profiles',
             'BOOT_DIRECTORY_CHANGED')
    parent = _transaction_directory(vault.parent)
    fd = os.open(vault.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        guard()
        _require(os.path.samestat(parent,os.fstat(fd)) and os.path.samestat(parent,vault.parent.lstat()),
                 'BOOT_DIRECTORY_CHANGED')
        if _stat(fd,vault.name) is None:
            os.mkdir(vault.name,0o700,dir_fd=fd)
        os.fsync(fd)
        _require(adapter.boot_vault()==vault and os.path.samestat(vault.lstat(),_stat(fd,vault.name)),
                 'BOOT_DIRECTORY_CHANGED')
    finally:
        os.close(fd)


def _rotation_idle(parent, adapter, end):
    """A crashed worker can release its lock while its restore timer is still armed."""
    for name in os.listdir(parent):
        if not re.fullmatch('[0-9a-f]{64}',name):
            continue
        adapter.boot_timeout(1,end)
        folder=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
        try:
            st=os.fstat(folder)
            _require(st.st_uid==os.geteuid() and not st.st_mode & 0o022,'BOOT_UNFINISHED_ROTATION')
            stamp=_stamp(_stat(folder,'status'))
            flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
            with os.fdopen(os.open('status',flags,dir_fd=folder),'rb') as handle:
                _require(_stamp(os.fstat(handle.fileno()))==stamp
                         and handle.read(32) in (b'confirmed-ipv4',b'confirmed-ipv6',b'restored')
                         and _stamp(_stat(folder,'status'))==stamp
                         and os.path.samestat(st,_stat(parent,name)),'BOOT_UNFINISHED_ROTATION')
        finally:
            os.close(folder)


def _install(adapter, adoption, manifest, images, invocation, expected, parent, confirm, deadline):
    """One owner transaction. The old process and its registration must remain unchanged."""
    old,new,action = images
    _require(action in ('install','restore','recheck'),'BOOT_TRANSACTION_INVALID')
    expected = dict(expected)
    _require(type(old) is bytes and type(new) is bytes and old!=new and 0<len(old)<=131072
             and 0<len(new)<=262144 and set(expected)=={'previous'}
             and re.fullmatch('[0-9a-f]{64}',expected['previous'])
             and adapter.BOOT_SOURCE=='systemd-host-tpm2-v1','BOOT_TRANSACTION_INVALID')
    pin = adapter.sha(adapter.canonical([adapter.sha(old),adapter.sha(new),adapter.sha(manifest),
                                        invocation,expected['previous']]))
    backup,slot = 'boot-'+pin+'.original','.boot-'+pin+'.swap'
    path = adoption.RUNTIME
    directory = _transaction_directory(path.parent)
    fd = os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        current = adapter.protected(path)
        _require(current in (old,new),'RUNTIME_DRIFT')
        resumed = current==new
        _require(action!='recheck' or resumed,'BOOT_SUCCESSOR_REQUIRED')
        live = _image(fd,path.name,current)
        def guard(end=deadline):
            confirm(end,adapter.sha(current))
            _rotation_idle(parent,adapter,end)
            _require(os.path.samestat(directory,os.fstat(fd)) and
                     os.path.samestat(directory,_transaction_directory(path.parent)) and
                     _image(fd,path.name,current)==live,'BOOT_IMAGE_CHANGED')
            return True
        guard()
        if resumed or action=='restore':
            other = _image(fd,slot,old if resumed else new)
        else:
            # A prior rollback or an interruption before exchange is ambiguous.
            _require(_stat(fd,slot) is None,'BOOT_EXCHANGE_PENDING')
            if _stat(parent,backup) is None:
                _publish(parent,backup,old,guard)
        os.fsync(parent)
        saved = _image(parent,backup,old,0o600)
        def ready(end=deadline):
            guard(end)
            _require(_image(parent,backup,old,0o600)==saved,'BOOT_BACKUP_CHANGED')
            return True
        def pair(end=deadline):
            ready(end)
            _require(_image(fd,slot,old if current==new else new)==other,'BOOT_SWAP_CHANGED')
            return True

        def swap(next_image):
            nonlocal current,live,other
            pair()
            _exchange(fd,path.name,slot)
            os.fsync(fd)
            actual = _image(fd,path.name,next_image)
            preserved = _image(fd,slot,current)
            # Exchange can change ctime. Both original inodes must trade places.
            _require(actual[:2]==other[:2] and preserved[:2]==live[:2],'BOOT_EXCHANGE_CHANGED')
            current,live,other = next_image,actual,preserved
            pair()

        if action=='restore':
            # Explicit inverse only before the first service restart. Never
            # regenerate credentials, reauthorize a switch or delete evidence.
            pair()
            if resumed:
                try:
                    swap(old)
                except Exception:
                    raise _Refused('BOOT_ROLLBACK_UNCONFIRMED') from None
            os.fsync(fd)
            pair()
            return dict(state='boot_original_verified',restored=resumed,
                        activation='not_performed',headless_verified=False)
        if not resumed:
            _ensure_vault(adapter,ready)
            _prepare(adapter,adapter.sha(manifest),expected,_registered_sealer(adapter),ready,
                     None,None,None,min(deadline-80,time.monotonic()+90))
            ready()
            _write_exclusive(fd,slot,new,ready,0o644)
            other = _image(fd,slot,new)
            _require(adapter.boot_timeout(70,deadline)>=70,'BOOT_CHECK_TIMEOUT')
            try:
                swap(new)
            except Exception:
                raise _Refused('BOOT_EXCHANGE_UNCONFIRMED') from None
        else:
            os.fsync(fd)
            pair()
        try:
            end=min(deadline-15,time.monotonic()+65)
            reg=adapter.validate_registration(json.loads(manifest))
            sealed=adapter.boot_read(reg)
            payload=adapter.boot_check(reg,deadline=end,selected=True)
            _require(adapter.sha(payload)==expected['previous'],'BOOT_ROUTE_DRIFT')
            pair(end)
            result=_check_installed(adapter,adoption,manifest,expected,pair,end)
            _require(adapter.boot_read(reg)==sealed,'BOOT_FILE_CHANGED')
            pair(end)
        except Exception:
            if resumed:
                raise _Refused('BOOT_PREVIOUS_SWITCH_UNCONFIRMED') from None
            try:
                swap(old)
            except Exception:
                raise _Refused('BOOT_ROLLBACK_UNCONFIRMED') from None
            raise _Refused('BOOT_CHECK_FAILED_ORIGINAL_RESTORED') from None
        return dict(result,state='boot_program_verified',resumed=resumed)
    finally:
        os.close(fd)


def _before_launch(adapter, adoption, manifest_sha, runtime_sha, invocation, expected,
                   authorize, generation, verify_only=False, images=None):
    _require_root()
    deadline = time.monotonic()+(180 if images is not None else 90)
    _require(adapter.MANIFEST == adoption.MANIFEST
             and re.fullmatch('[0-9a-f]{32}',invocation) and int(invocation,16)
             and (generation is None or re.fullmatch('[0-9a-f]{64}',generation)),
             'BOOT_TRANSACTION_INVALID')
    original = adapter.protected(adapter.MANIFEST)
    _require(adapter.sha(original) == manifest_sha, 'REGISTRATION_DRIFT')
    old = adapter.validate_registration(json.loads(original))
    account = pwd.getpwnam(old['username'])
    _require(account.pw_uid > 0 and account.pw_name == old['username'], 'BOOT_OWNER_CHANGED')
    base = adoption.BASE
    directory = _transaction_directory(base)
    parent = os.open(base,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        # Use the existing adoption lock, never create a second lock or transaction.
        fd = os.open('lock',os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        try:
            stamp = _lock_stamp(os.fstat(fd))
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)

            def confirm(end, selected=runtime_sha):
                adapter.boot_timeout(1,end)
                _require(authorize(end) is True,'BOOT_AUTHORITY_CHANGED')
                _require(os.path.samestat(directory,os.fstat(parent))
                         and os.path.samestat(directory,_transaction_directory(base))
                         and _lock_stamp(_stat(parent,'lock')) == stamp == _lock_stamp(os.fstat(fd)),
                         'BOOT_LOCK_CHANGED')
                if generation is not None:
                    _require(_stat(parent,generation) is None,'BOOT_ALREADY_SUBMITTED')
                _require(adapter.sha(adapter.protected(adoption.RUNTIME)) == selected,
                         'RUNTIME_DRIFT')
                _check_service(adoption,adapter,invocation,end)
                _require(adapter.protected(adapter.MANIFEST)==original,'REGISTRATION_DRIFT')
                adapter.boot_timeout(1,end)
                return True

            def read_plan(end):
                adapter.boot_timeout(1,end)
                folder = adoption.user_dir(Path(account.pw_dir))/generation
                return adoption.own_file(folder/'plan.json',account.pw_uid)

            if images is not None:
                _require(not verify_only and generation is None,'BOOT_TRANSACTION_INVALID')
                return _install(adapter,adoption,original,images,invocation,expected,
                                parent,confirm,deadline)
            confirm(deadline)
            if verify_only:
                _require(generation is None,'BOOT_TRANSACTION_INVALID')
                return _check_installed(adapter,adoption,original,expected,confirm,deadline)
            return _prepare(adapter,manifest_sha,expected,_registered_sealer(adapter),confirm,
                            adoption if generation is not None else None,generation,
                            read_plan if generation is not None else None,deadline)
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def prepare_before_launch(adapter, adoption, *, manifest_sha, runtime_sha, invocation, expected,
                          authorize, generation=None):
    """Reviewed owner maintenance only, before launch or arming the rollback timer.

    The trusted caller supplies reviewed modules, pins, adapted digests and a bounded
    check of the same approval, backup, idle period and independent management path.
    Never accept them from a staged plan or issue an activation from this preparation.
    """
    return _guarded(adapter,adoption,manifest_sha,runtime_sha,invocation,expected,
                    authorize,generation,operation=_before_launch)


def verify_before_restart(adapter, adoption, *, manifest_sha, runtime_sha, invocation, expected, authorize):
    """The approved replacement is on disk. Never prepare, switch or restart from this check."""
    return _guarded(adapter,adoption,manifest_sha,runtime_sha,invocation,dict(expected),
                    authorize,None,True,operation=_before_launch)


def install_before_restart(adapter, adoption, *, original, successor, manifest_sha,
                           invocation, expected, authorize):
    """Only call from the reviewed owner builder, using its two pinned program images."""
    return _guarded(adapter,adoption,manifest_sha,adapter.sha(original),invocation,expected,
                    authorize,None,False,(original,successor,'install'),operation=_before_launch)


def recheck_before_restart(adapter, adoption, *, original, successor, manifest_sha,
                           invocation, expected, authorize):
    """A lost acknowledgment permits verifying the retained pair, never a second install."""
    return _guarded(adapter,adoption,manifest_sha,adapter.sha(successor),invocation,expected,
                    authorize,None,False,(original,successor,'recheck'),operation=_before_launch)


def restore_before_restart(adapter, adoption, *, original, successor, manifest_sha,
                           invocation, expected, authorize):
    """A separately authorized inverse, restricted to the same running service."""
    return _guarded(adapter,adoption,manifest_sha,adapter.sha(original),invocation,expected,
                    authorize,None,False,(original,successor,'restore'),operation=_before_launch)
