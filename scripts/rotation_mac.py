#!/usr/bin/env python3
"""Apply one approved Mac proxy pair using Shadowrocket's native URL handler."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import fcntl
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import stat
import subprocess
import sys
import threading
import time
from urllib.parse import quote, urlsplit

if __package__:
    from . import check_home_candidate as candidate, export_candidate_shadowrocket as exporter
    from .lib import patrol_probe, secure_client, vps_registry as registry
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import check_home_candidate as candidate
    import export_candidate_shadowrocket as exporter
    from lib import patrol_probe, secure_client, vps_registry as registry

STATE = 'transaction.json'
BUNDLE = re.compile(r'Shadowrocket-[A-Za-z0-9_-]{4,64}')
NODE = re.compile(r'RPN-([0-9a-f]{8,64})-IPv([46])')
ENV = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C', 'HOME': str(Path.home())}
PREFS = (Path.home() / 'Library/Group Containers/group.com.liguangming.Shadowrocket'
         / 'Library/Preferences/group.com.liguangming.Shadowrocket.plist')
LIMIT = 150


class Unverified(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise Unverified(reason)


def private_bytes(path, limit=128*1024):
    registry.check_file(path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid()
             and stat.S_IMODE(st.st_mode) == 0o600 and 0 < st.st_size <= limit, 'unsafe_profile_file')
        out = f.read(limit+1)
        need(len(out) == st.st_size, 'profile_changed')
        return out


def selections():
    with os.fdopen(os.open(PREFS, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_size <= 8*1024*1024,
             'unsafe_app_preferences')
        pref = plistlib.loads(f.read(st.st_size+1))
    node = pref.get('group.com.liguangming.SelectedServerName')
    rule = pref.get('group.com.liguangming.CurrentRuleFileName')
    need(isinstance(node, str) and isinstance(rule, str) and Path(rule).name == rule,
         'app_selection_unavailable')
    return node, Path(rule).stem if Path(rule).suffix in ('.conf', '.db') else rule


class Profile:
    """Project-owned named export, with just the selected rules and link used by native operations."""
    def __init__(self, root, folder, family):
        need(isinstance(folder, str) and BUNDLE.fullmatch(folder) and family in ('IPv4', 'IPv6'),
             'invalid_export_reference')
        self.folder, self.family = folder, family
        self.directory = registry.root_directory(root / folder)
        self.links = {}
        raw = []
        for version in (4, 6):
            data = private_bytes(self.directory / f'IPv{version}-node.txt', 8192)
            lines = data.decode('ascii').splitlines()
            need(len(lines) == 1, 'invalid_export_link')
            u = urlsplit(lines[0])
            name = NODE.fullmatch(u.fragment)
            need(name and name[2] == str(version) and u.scheme == 'vless' and u.username
                 and u.password is None and not u.path and u.port and len(u.query) < 2048
                 and ipaddress.ip_address(u.hostname).version == version, 'invalid_export_identity')
            self.links[version] = u
            raw.append(data)
        v4, v6 = self.links[4], self.links[6]
        need(v4.username == v6.username and v4.fragment[:-1] == v6.fragment[:-1]
             and v4.port == v6.port and v4.query == v6.query, 'inconsistent_export')
        self.egress = v4.hostname
        self.name = self.links[int(family[-1])].fragment
        self.rule = self.name + '-rules'
        self.policy = private_bytes(self.directory/(self.rule+'.conf'))
        text = self.policy.decode('utf-8')
        sections = {v.lower() for v in re.findall(r'^\s*\[([^\]]+)\]\s*$', text, re.M)}
        need(sections == {'general', 'proxy group', 'rule'} and
             text.splitlines().count('proxy = select, '+self.name+', direct') == 1
             and text.rstrip().endswith('FINAL,PROXY') and 'vless://' not in text.lower()
             and v4.username.lower() not in text.lower(), 'unexpected_policy')
        self.signature = hashlib.sha256(b'\0'.join(raw + [self.policy])).hexdigest()

    @property
    def pair(self):
        return self.name, self.rule

    def description(self):
        return dict(folder=self.folder, family=self.family, sha256=self.signature)


def original(root, pair):
    node, rule = pair
    match = NODE.fullmatch(node)
    need(match and rule == node+'-rules', 'unrecognized_active_configuration')
    rows = list(root.glob('Shadowrocket-*/'+rule+'.conf'))
    need(len(rows) == 1, 'active_project_export_not_unique')
    profile = Profile(root, rows[0].parent.name, 'IPv'+match[2])
    need(profile.pair == pair, 'active_project_export_mismatch')
    return profile


def desired(root, node, path, old, existing_only=False):
    registry.safe_path(path)
    need(root in path.parents, 'candidate_outside_registry')
    addrs = candidate.candidate_addresses(path)
    node = secure_client.validate_node(node)
    management, _ = registry.load(root)
    previous = path.parent/'previous-vps.json'
    if previous.exists() or previous.is_symlink():
        management = registry.decode(registry.read_public(previous))
    # Reuse an adoption previously completed through the application's own UI.
    label = NODE.fullmatch(old.name)[1]
    files = exporter.render(node, addrs, management['endpoint'], label)
    if all(private_bytes(old.directory/f'IPv{v}-node.txt') == files[f'IPv{v}-node.txt'] for v in (4,6)):
        profile = Profile(root, old.folder, 'IPv4')
        need(profile.policy == files[profile.rule+'.conf'], 'active_policy_export_drift')
        return profile
    need(not existing_only, 'candidate_not_current')
    label = hashlib.sha256(registry.encode([addrs, node, management['endpoint']])).hexdigest()[:16]
    files = exporter.render(node, addrs, management['endpoint'], label)
    matches = list(root.glob('Shadowrocket-*/RPN-'+label+'-IPv4-rules.conf'))
    need(len(matches) <= 1, 'target_export_not_unique')
    directory = matches[0].parent if matches else exporter.write_private(root, files)
    need(all(private_bytes(directory/name) == value for name,value in files.items()), 'target_export_drift')
    return Profile(root, directory.name, 'IPv4')


def open_url(url):
    helper = Path(__file__).resolve().with_name('rotation_mac_open.swift')
    proc = subprocess.run(['/usr/bin/swift', str(helper)], input=url.encode('utf-8'), env=ENV,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    need(proc.returncode == 0, 'native_request_failed')


def install_policy(profile):
    # Only the credential-free profile is available, on an unguessable local path.
    route = '/'+secrets.token_urlsafe(24)+'/'+profile.rule+'.conf'
    done = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def reply(self, body):
            if self.path != route:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain; charset=utf-8')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(profile.policy)))
            self.end_headers()
            if body:
                self.wfile.write(profile.policy)
                done.set()

        def do_GET(self):
            self.reply(True)

        def do_HEAD(self):
            self.reply(False)

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(('127.0.0.1',0), Handler) as server:
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.1}, daemon=True)
        thread.start()
        try:
            open_url('shadowrocket://config/add/http://127.0.0.1:'+str(server.server_port)+route)
            need(done.wait(12), 'app_did_not_fetch_policy')
        finally:
            server.shutdown()
            thread.join(timeout=1)


def verify(profile):
    need(selections() == profile.pair, 'active_pair_mismatch')
    path, status = patrol_probe.mac_path()
    need(not status and path, 'system_proxy_not_connected')
    def fetch(spec):
        url, is_ip = spec
        args = ['/usr/bin/curl', '-q', '--silent', '--proto', '=https', '--max-time', '9',
                '--connect-timeout', '4', '--header', 'Cache-Control: no-cache', *path]
        if is_ip:
            args.extend(['--max-filesize','128'])
        else:
            args.extend(['--output','/dev/null'])
        args.extend(['--write-out','\n%{http_code} %{ssl_verify_result}',url+'?rpn='+secrets.token_hex(8)])
        r = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, env=ENV, timeout=11)
        body, _, code = r.stdout.rpartition(b'\n')
        need(r.returncode == 0, 'proxy_https_failed')
        if is_ip:
            need(code == b'200 0' and ipaddress.ip_address(body.strip().decode('ascii'))
                 == ipaddress.ip_address(profile.egress), 'egress_mismatch')
        else:
            need(code == b'401 0', 'openai_unreachable')
    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(fetch, [('https://ipinfo.io/ip',True), ('https://api.ipify.org',True),
                              ('https://api.openai.com/v1/models',False)]))
    need(selections() == profile.pair, 'configuration_changed_during_validation')


@contextmanager
def lock(path, nonblocking=False):
    fd = os.open(path, os.O_NOFOLLOW | os.O_CREAT | os.O_RDWR | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd,'r+b') as handle:
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
             and stat.S_IMODE(st.st_mode)==0o600, 'unsafe_lock')
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0))
        except BlockingIOError:
            raise Unverified('transaction_busy') from None
        yield


def read_state(state):
    file = state/STATE
    if not file.exists() and not file.is_symlink():
        return None
    record = json.loads(registry.read_public(file))
    need(record['schema'] == 1 and re.fullmatch('[0-9a-f]{32}', record['transaction'])
         and type(record['deadline']) is int and record['phase'] in
         ('pending','restoring','restored','verified','drift','restored_unverified','rollback_failed'), 'invalid_transaction')
    return record


def load_profile(root, ref):
    profile = Profile(root, ref['folder'], ref['family'])
    need(profile.signature == ref['sha256'], 'private_profile_changed')
    return profile


def write(state, record):
    registry.replace(state, STATE, registry.encode(record))


def schedule(record):
    tx = record['transaction']
    need(re.fullmatch('[0-9a-f]{32}',tx), 'invalid_transaction')
    label = 'org.resilient-personal-network.mac-rollback-'+tx
    path = registry.safe_path(Path.home()/'Library/LaunchAgents') / (label+'.plist')
    script = str(registry.safe_path(Path(record.get('worker',Path(__file__).resolve()))))
    need(Path(script).name == 'rotation_mac.py', 'watchdog_program_changed')
    plist = plistlib.dumps(dict(Label=label, ProgramArguments=['/usr/bin/python3','-I','-B',
                        script,'rollback-worker','--transaction',tx], RunAtLoad=True,
                        StartInterval=15, LimitLoadToSessionType='Aqua', Umask=0o077,
                        StandardOutPath='/dev/null', StandardErrorPath='/dev/null'))
    return path, 'gui/'+str(os.getuid())+'/'+label, plist


def launch(*args):
    return subprocess.run(['/bin/launchctl',*args], stdin=subprocess.DEVNULL, env=ENV,
                          capture_output=True, timeout=10)


def arm(record):
    path, service, plist = schedule(record)
    need(not path.exists() and not path.is_symlink() and launch('print',service).returncode,
         'watchdog_name_collision')
    with os.fdopen(os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600),'wb') as f:
        f.write(plist)
        f.flush()
        os.fsync(f.fileno())
    need(registry.read_public(path)==plist, 'watchdog_plist_changed')
    need(launch('bootstrap',service.rsplit('/',1)[0],str(path)).returncode==0
         and launch('print',service).returncode==0, 'watchdog_not_armed')


def disarm(record):
    path, service, plist = schedule(record)
    if path.exists() or path.is_symlink():
        need(registry.read_public(path)==plist, 'watchdog_plist_changed')
        path.unlink()
    found = launch('print',service)
    if not found.returncode:
        need(record['transaction'].encode() in found.stdout and plistlib.loads(plist)['ProgramArguments'][3].encode()
             in found.stdout, 'watchdog_job_changed')
        launch('bootout',service)


def local_state(root):
    state = root/'mac-node-rotation'
    state.mkdir(mode=0o700, exist_ok=True)
    return registry.root_directory(state)


def active_tx(state, tx, phase):
    row = read_state(state)
    need(row and row['transaction']==tx and row['phase']==phase, 'stale_transaction')
    return row


def permitted(pair, old, new):
    return (pair[0] in (old.name,new.name,new.links[6].fragment)
            and pair[1] in (old.rule,new.rule))


def guarded(state, record, old, new, operation, *, restoring=False):
    # Bound and serialize each native mutation with rollback, never a cloud/network probe.
    phase = 'restoring' if restoring else 'pending'
    with lock(state/'mutation.lock'):
        live = active_tx(state, record['transaction'], phase)
        need(restoring or time.time()+28 < live['deadline'], 'rollback_deadline')
        need(permitted(selections(),old,new), 'user_selection_changed')
        operation()


def await_pair(profile, seconds=7):
    end = time.monotonic()+seconds
    while selections()!=profile.pair:
        need(time.monotonic()<end, 'app_did_not_activate_pair')
        time.sleep(0.2)


def activate(profile, mutate):
    if selections()[1] != profile.rule:
        mutate(lambda: install_policy(profile))
    if selections()[0] != profile.name:
        mutate(lambda: open_url('shadowrocket://select?s='+quote(profile.name,safe='')))
    await_pair(profile)


def rollback(root, state, tx, force=False):
    with lock(state/'mutation.lock'):
        record = read_state(state)
        if not record or record['transaction'] != tx:
            return
        if record['phase'] not in ('pending','restoring'):
            # A previous worker may have exited after committing the outcome.
            disarm(record)
            return
        if not force and record['deadline']-LIMIT <= int(time.time()) < record['deadline']:
            return
        record['phase'] = 'restoring'
        write(state,record)
    # Only one restoration worker handles a generation, including immediate
    # foreground failure and the independently scheduled watchdog.
    with lock(state/'restore.lock',nonblocking=True):
        with lock(state/'mutation.lock'):
            record = read_state(state)
            if not record or record['transaction']!=tx or record['phase']!='restoring':
                return
            attempts = record.get('restore_attempts', 0)
            if attempts >= 3:
                record['phase'] = 'rollback_failed'
                write(state,record)
                disarm(record)
                return
            record['restore_attempts'] = attempts+1
            write(state,record)
        old = load_profile(root,record['before'])
        new = load_profile(root,record['after'])
        try:
            need(permitted(selections(),old,new), 'user_selection_changed')
            activate(old,lambda op:guarded(state,record,old,new,op,restoring=True))
            try:
                verify(old)
                phase = 'restored'
            except (OSError, ValueError, subprocess.SubprocessError):
                phase = 'restored_unverified'
        except Unverified as exc:
            if str(exc) != 'user_selection_changed':
                # Transient application failure can be retried by the watchdog.
                raise
            phase = 'drift'
        with lock(state/'mutation.lock'):
            current = active_tx(state,tx,'restoring')
            current['phase'] = phase
            write(state,current)
        disarm(record)


def import_once(state, record, old, new, version):
    # Preserve issued markers across a crash or retry. Use actual active members
    # and network checks as acceptance, never the URL delivery acknowledgment.
    marks = state/('import-'+new.signature+'.json')
    def add():
        issued = json.loads(registry.read_public(marks)) if marks.exists() or marks.is_symlink() else []
        need(isinstance(issued,list) and all(type(x) is int and x in (4,6) for x in issued),
             'invalid_import_record')
        if version not in issued:
            registry.replace(state,marks.name,registry.encode(issued+[version]))
            open_url(new.links[version].geturl())
    guarded(state,record,old,new,add)


def adopt(root, node, path, require_current=False):
    if require_current:
        old = original(root,selections())
        target = desired(root,node,path,old,existing_only=True)
        need(old.pair == target.pair, 'candidate_not_current')
        verify(target)
        return dict(status='verified',export_dir=str(target.directory))
    state = local_state(root)
    with lock(state/'adopt.lock',nonblocking=True):
        last = read_state(state)
        if last:
            if last['phase'] == 'rollback_failed':
                before = load_profile(root,last['before'])
                need(selections()==before.pair, 'rollback_requires_recovery')
                verify(before)
                with lock(state/'mutation.lock'):
                    current = active_tx(state,last['transaction'],'rollback_failed')
                    current['phase']='restored'
                    write(state,current)
                    last=current
            if last['phase'] in ('pending','restoring'):
                rollback(root,state,last['transaction'])
                last = read_state(state)
                need(last['phase'] not in ('pending','restoring'), 'previous_rollback_pending')
            need(last['phase'] != 'rollback_failed', 'rollback_requires_recovery')
            disarm(last)
        old = original(root,selections())
        new = desired(root,node,path,old)
        if old.pair == new.pair:
            verify(new)
            return dict(status='verified',export_dir=str(new.directory))
        need(not patrol_probe.mac_path()[1], 'original_connection_unavailable')
        tx = secrets.token_hex(16)
        record = dict(schema=1, transaction=tx, before=old.description(), after=new.description(),
                      deadline=int(time.time())+LIMIT, phase='pending', worker=str(Path(__file__).resolve()))
        with lock(state/'mutation.lock'):
            need(selections()==old.pair, 'active_pair_changed')
            write(state,record)
        try:
            arm(record)
            if old.folder != new.folder:
                for version in (6,4):
                    import_once(state,record,old,new,version)
            activate(new,lambda op:guarded(state,record,old,new,op))
            verify(new)
            with lock(state/'mutation.lock'):
                live = active_tx(state,tx,'pending')
                need(selections()==new.pair and time.time()<live['deadline'], 'commit_after_change')
                live['phase']='verified'
                write(state,live)
        except BaseException:
            rollback(root,state,tx,force=True)
            raise
        disarm(record)
        return dict(status='verified',export_dir=str(new.directory))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='action',required=True)
    adopt_parser=sub.add_parser('adopt')
    adopt_parser.add_argument('--candidate',type=Path,required=True)
    adopt_parser.add_argument('--require-current',action='store_true',help='verify only the already active generation')
    sub.add_parser('rollback-worker').add_argument('--transaction',required=True)
    opts=parser.parse_args()
    try:
        need(sys.platform=='darwin' and os.getuid()!=0, 'mac_user_required')
        root=registry.root_directory(registry.default_root())
        if opts.action=='adopt':
            need(not sys.stdin.isatty(), 'private_input_required')
            outcome=adopt(root,candidate.read_object(sys.stdin.buffer),opts.candidate,opts.require_current)
        else:
            rollback(root,local_state(root),opts.transaction)
            return 0
        print(json.dumps(outcome,separators=(',',':')))
        return 0
    except Unverified as exc:
        print('Mac proxy adoption: '+str(exc),file=sys.stderr)
    except (ValueError, OSError, KeyError, TypeError, plistlib.InvalidFileException,
            subprocess.SubprocessError, secure_client.ClientError):
        print('Mac proxy adoption could not be verified.',file=sys.stderr)
    return 1


if __name__=='__main__':
    sys.exit(main())
