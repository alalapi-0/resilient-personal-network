#!/usr/bin/env python3
"""Adopt and verify the Mac's daily SSH role names from existing trusted routes."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib import vps_registry as reg

PRIMARY = 'lab-linux'
CURSOR = 'lab-linux-cursor'
CURSOR_MARK = '# cursor client role\n'
FORWARD_MARK = '# preserve explicit client forwards\n'
FORWARD_KEYS = ('localforward','remoteforward','dynamicforward')
CURSOR_BLOCK = 'cursor-lab-linux-resilience-20261029'
CURSOR_OPTIONS = {'host', 'hostname', 'user', 'port', 'identityfile', 'identitiesonly', 'identityagent',
                  'usekeychain', 'pubkeyauthentication', 'passwordauthentication', 'kbdinteractiveauthentication',
                  'hostkeyalias', 'hostkeyalgorithms', 'userknownhostsfile', 'stricthostkeychecking',
                  'forwardagent','connecttimeout','serveraliveinterval','serveralivecountmax','compression',
                  'controlmaster','controlpath','controlpersist'}
CURSOR_OVERRIDES = {'clearallforwardings':'no','compression':'yes','connecttimeout':'30',
                    'serveraliveinterval':'15','serveralivecountmax':'4'}
BACKUP = 'lab-linux-backup'
MESH = 'lab-linux-tailscale'
START = '# BEGIN rpn-daily-ssh v1\n'
END = '# END rpn-daily-ssh v1\n'
DIGEST = r'[a-f0-9]{64}'
MESH_HOST = f'Host {BACKUP} {MESH}'
MESH_TIMEOUT = '    # rpn managed mesh handshake budget\n'
EXCLUDE = f'Host * !{BACKUP} !{MESH}'
check = reg.require


def state():
    return reg.default_root() / 'daily-ssh'


def guard_path(version):
    check(re.fullmatch(DIGEST, version), 'DAILY_INVALID_TOOL_VERSION')
    return state() / 'tools' / version / 'manage_daily_ssh.py'


def tool_sources():
    return Path(__file__).read_bytes(), Path(reg.__file__).read_bytes()


def tool_version(sources):
    return hashlib.sha256(''.join(reg.digest(s) for s in sources).encode()).hexdigest()


def install_guard(version):
    sources = tool_sources()
    check(tool_version(sources) == version, 'DAILY_TOOL_CHANGED')
    file = guard_path(version)
    for directory in [file.parent.parent, file.parent, file.parent / 'lib']:
        directory.mkdir(mode=0o700, exist_ok=True)
        reg.root_directory(directory)
    for target, source in zip([file, file.parent / 'lib/vps_registry.py'], sources):
        if not target.exists():
            reg.replace(target.parent, target.name, source)
    verify_guard(version)


def verify_guard(version):
    file = guard_path(version)
    parts = [reg.check_file(p).read_bytes() for p in [file, file.parent / 'lib/vps_registry.py']]
    check(tool_version(parts) == version, 'DAILY_INSTALLED_TOOL_DRIFT')


def effective(path, alias):
    r = subprocess.run(['/usr/bin/ssh', '-G', '-F', str(path), alias], stdin=subprocess.DEVNULL,
                       capture_output=True, timeout=6)
    check(r.returncode == 0, 'DAILY_SSH_EXPANSION_FAILED')
    values = {}
    for line in r.stdout.decode().splitlines():
        key, value = line.split(' ', 1)
        values.setdefault(key, []).append(value)
    return values


def single(d, key):
    check(len(d.get(key, [])) == 1, 'DAILY_AMBIGUOUS_OPTION')
    return d[key][0]


def backup_bytes(path):
    raw = reg.check_file(path).read_bytes()
    check(0 < len(raw) <= 65536, 'DAILY_INVALID_RELEASE')
    return raw


def unique_sub(text, pattern, replacement):
    replaced, count = re.subn(pattern, lambda m: replacement(m) if callable(replacement) else replacement, text,
                              flags=re.MULTILINE)
    check(count == 1, 'DAILY_UNEXPECTED_SSH_STRUCTURE')
    return replaced


def projection(src, version, cursor=False, forwards=False):
    lines = src.decode().splitlines()
    directives = [shlex.split(line, comments=True) for line in lines]
    selectors = [w for w in directives if w and w[0].lower() in ('match','host','include')]
    check(selectors == [['Host', BACKUP]], 'DAILY_UNSUPPORTED_RELEASE')
    header = 'Host '+PRIMARY
    if cursor:
        header = (CURSOR_MARK+'Host '+CURSOR+'\n'+''.join('    '+k+' '+v+'\n' for k,v in CURSOR_OVERRIDES.items())
                  +'Host '+PRIMARY+' '+CURSOR)
    if forwards:
        header = FORWARD_MARK+'Host '+PRIMARY+'\n    ClearAllForwardings no\n'+header
    source = unique_sub(src.decode(), '^Host '+BACKUP+'$', header)
    guard = shlex.join(['/usr/bin/python3','-I','-B',str(guard_path(version)),'proxy',reg.digest(src)])
    source = unique_sub(source,r'^([ \t]*)ProxyCommand[ \t]+.+$', lambda m:m[1]+'ProxyCommand '+guard)
    return START+'# guard '+version+'\n'+source.rstrip('\n')+'\n'+END


def managed(source):
    return START.encode() in source


def projected(source):
    text = source.decode()
    check(text.count(START) == text.count(END) == 1, 'DAILY_MANAGED_BLOCK_DRIFT')
    block = text[text.index(START):text.index(END)+len(END)]
    m = re.match(re.escape(START)+r'# guard ('+DIGEST+r')\n',block)
    check(m, 'DAILY_MANAGED_BLOCK_DRIFT')
    return block,m[1]


def mesh_timeout_projection(source, approved):
    """Give the mesh fallback the registered SSH budget while retaining its owner's original floor."""
    text = source.decode()
    match = re.search(r'^' + re.escape(MESH_HOST) + r'\n((?:[ \t]+[^\n]*\n)*)', text, re.MULTILINE)
    check(match and text.count(MESH_HOST + '\n') == 1, 'DAILY_MESH_BLOCK_DRIFT')
    body = match[1]
    check(text.count(MESH_TIMEOUT) == body.count(MESH_TIMEOUT) <= 1, 'DAILY_MESH_BUDGET_DRIFT')
    if MESH_TIMEOUT in body:
        prefix = re.match(re.escape(MESH_TIMEOUT) + r'    ConnectTimeout [1-9][0-9]*\n', body)
        check(prefix, 'DAILY_MESH_BUDGET_DRIFT')
        body = body[prefix.end():]
    previous = re.findall(r'^[ \t]*ConnectTimeout[ \t]+([^\s#]+)[ \t]*(?:#.*)?$', body, re.I | re.M)
    budget = single(effective(approved, BACKUP), 'connecttimeout')
    check(len(previous) <= 1, 'DAILY_MESH_BUDGET_DRIFT')
    if (previous and previous[0].isdigit() and budget.isdigit()
            and 0 < int(previous[0]) < int(budget)):
        body = MESH_TIMEOUT + '    ConnectTimeout ' + budget + '\n' + body
    return (text[:match.start(1)] + body + text[match.end(1):]).encode()


def rotate_projection(source, old_conf, new_conf):
    block,version = projected(source)
    verify_guard(version)
    check(block == projection(backup_bytes(old_conf),version,CURSOR_MARK in block,FORWARD_MARK in block),'DAILY_PRIMARY_DRIFT')
    if MESH_TIMEOUT.encode() in source:
        check(mesh_timeout_projection(source, old_conf) == source, 'DAILY_MESH_BUDGET_DRIFT')
    updated = source.replace(block.encode(),projection(backup_bytes(new_conf),version,CURSOR_MARK in block,FORWARD_MARK in block).encode(),1)
    return mesh_timeout_projection(updated, new_conf)


def mesh_pin(config):
    host = single(config,'hostkeyalias')
    pins = Path(single(config,'userknownhostsfile')).expanduser()
    reg.check_file(pins)
    r = subprocess.run(['/usr/bin/ssh-keygen','-F',host,'-f',str(pins)],capture_output=True,timeout=3)
    keys = {p[2] for p in (l.split() for l in r.stdout.splitlines()) if len(p)>=3 and p[1]==b'ssh-ed25519'}
    check(r.returncode==0 and len(keys)==1,'DAILY_LINUX_PIN_UNVERIFIED')
    return keys


def mesh_identity(config, primary):
    addr = ipaddress.ip_address(single(config,'hostname'))
    check(any(addr in ipaddress.ip_network(net) for net in ('100.64.0.0/10','fd7a:115c:a1e0::/48'))
          and single(config,'hostkeyalias') == 'lab-root-verified' and
          single(config,'user') == single(primary,'user') != 'root' and
          single(config,'hostkeyalgorithms') == 'ssh-ed25519' and single(config,'identitiesonly')=='yes'
          and single(config,'stricthostkeychecking')=='true' and len(config.get('identityfile',[]))==1
          and mesh_pin(config)==mesh_pin(primary), 'DAILY_MESH_IDENTITY_UNVERIFIED')


def mesh_binary():
    from lib.patrol_transport import TAILSCALE_BINS
    binary = next((p for p in TAILSCALE_BINS if os.access(p,os.X_OK)),None)
    check(binary is not None,'DAILY_MESH_CLIENT_MISSING')
    return binary


def verify_primary(path, approved, *, check_tool=True):
    source = Path(path).read_bytes()
    block,version = projected(source)
    if check_tool:
        verify_guard(version)
    check(block == projection(backup_bytes(approved),version,CURSOR_MARK in block,FORWARD_MARK in block),'DAILY_PRIMARY_DRIFT')
    expected = effective(approved,BACKUP)
    primary = effective(path,PRIMARY)
    mesh = effective(path,MESH)
    other = effective(path,BACKUP)
    proxy = shlex.split(single(primary,'proxycommand'))
    check(proxy == ['/usr/bin/python3','-I','-B',str(guard_path(version)),'proxy',reg.digest(backup_bytes(approved))],
          'DAILY_PRIMARY_GUARD_INEFFECTIVE')
    def same(a,b,skip):
        return {k:v for k,v in a.items() if k not in skip}=={k:v for k,v in b.items() if k not in skip}
    skip={'host','proxycommand'}
    if FORWARD_MARK in block:
        skip.add('clearallforwardings')
        check(primary.get('clearallforwardings')==['no'],'DAILY_EXPLICIT_FORWARDING_CHANGED')
    check(same(primary,expected,skip) and primary.get('forwardagent')==['no'] and
          not any(key in primary for key in FORWARD_KEYS), 'DAILY_PRIMARY_EFFECTIVE_DRIFT')
    check(same(mesh,other,{'host'}) and shlex.split(single(mesh,'proxycommand'))==
          [mesh_binary(),'nc','%h','%p'] and not mesh.get('proxyjump') and
          single(mesh,'globalknownhostsfile')=='/dev/null' and single(mesh,'updatehostkeys')=='false',
          'DAILY_MESH_EFFECTIVE_DRIFT')
    mesh_identity(mesh,expected)
    if MESH_TIMEOUT.encode() in source:
        check(mesh_timeout_projection(source, approved) == source
              and single(mesh, 'connecttimeout') == single(expected, 'connecttimeout'), 'DAILY_MESH_BUDGET_DRIFT')
    if CURSOR_MARK in block:
        cursor = effective(path,CURSOR)
        check(same(cursor,primary,{'host',*CURSOR_OVERRIDES}) and all(
              cursor.get(k)==[v] for k,v in CURSOR_OVERRIDES.items()),'DAILY_CURSOR_EFFECTIVE_DRIFT')
    else:
        no_cursor_route(path)


def no_cursor_route(path):
    # A named route in another Include would survive replacing the top-level block.
    existing=effective(path,CURSOR)
    default=effective(path,'rpn-daily-unconfigured.invalid')
    check(single(existing,'hostname')==CURSOR and {k:v for k,v in existing.items() if k not in ('host','hostname')}
          =={k:v for k,v in default.items() if k not in ('host','hostname')},'DAILY_UNOWNED_CURSOR_ALIAS')


def cursor_block(text):
    start='# BEGIN '+CURSOR_BLOCK+'\n'
    end='# END '+CURSOR_BLOCK+'\n'
    def count_host(body):
        return sum(1 for words in (shlex.split(line,comments=True) for line in body.splitlines())
                   if words and words[0].lower()=='host' and CURSOR in words[1:])
    if start not in text:
        check(not count_host(text) and end not in text,'DAILY_UNOWNED_CURSOR_ALIAS')
        return None
    check(text.count(start)==text.count(end)==1 and text.index(start)<text.index(end),'DAILY_CURSOR_BLOCK_DRIFT')
    block=text[text.index(start):text.index(end)+len(end)]
    rows=[words for words in (shlex.split(line,comments=True) for line in block.splitlines()) if words]
    names=[r[0].lower() for r in rows]
    check(rows[0]==['Host',CURSOR] and len(names)==len(set(names)) and set(names)==CURSOR_OPTIONS
          and count_host(text)==1,'DAILY_CURSOR_BLOCK_DRIFT')
    return block


def initial(source, approved, version, binary, forwards=False):
    text = source.decode()
    check(START not in text and END not in text, 'DAILY_ALREADY_MANAGED')
    check(not re.search(r'(?im)^\s*Host\s+[^\n#]*\b(?:lab-linux-backup|lab-linux-tailscale)\b',text),
          'DAILY_ALIAS_CONFLICT')
    cursor=cursor_block(text)
    if cursor:
        text=text.replace(cursor,'',1)
    pattern = r'^(# BEGIN ([\w.-]+ TAILSCALE)\n)(.*?)(^# END \2$)'
    def convert(m):
        raw = unique_sub(m[3],r'^Host lab-linux$', MESH_HOST+'\n    ProxyCommand '+shlex.quote(binary)+
                       ' nc %h %p\n    GlobalKnownHostsFile /dev/null\n    UpdateHostKeys no')
        return m[1]+raw+m[4]
    text = unique_sub(text, '(?s:'+pattern+')', convert)
    lines = text.splitlines(keepends=True)
    indices = [i for i,l in enumerate(lines) if shlex.split(l,comments=True) == ['Include',str(approved)]]
    check(len(indices)==1 and indices[0]>0 and lines[indices[0]-1].strip()=='Host *','DAILY_RELEASE_INCLUDE_DRIFT')
    i = indices[0]-1
    lines[i] = projection(backup_bytes(approved),version,bool(cursor),forwards)+EXCLUDE+'\n'
    return ''.join(lines).encode()


def proxy(expected):
    path = Path(reg.current_backup_config())
    src = backup_bytes(path)
    check(reg.digest(src)==expected,'DAILY_PRIMARY_GENERATION_STALE')
    cfg = effective(path,BACKUP)
    args = shlex.split(single(cfg,'proxycommand'))
    check(args[0]=='/usr/bin/ssh' and args.count('-W')==1 and
          args[args.index('-W')+1]=='%h:%p' and sum('%' in arg for arg in args)==1, 'DAILY_UNSUPPORTED_PROXY')
    args[args.index('-W')+1] = single(cfg,'hostname')+':'+single(cfg,'port')
    os.execv(args[0],args)


def preflight():
    from lib import backup_mac_adoption as mac
    path=mac._paths()['ssh']
    before,mode=mac._snapshot(path)
    approved=Path(reg.current_backup_config())
    if managed(before):
        verify_primary(path,approved)
        after = mesh_timeout_projection(before, approved)
        if after != before:
            with tempfile.TemporaryDirectory(dir=path.parent) as folder:
                candidate = Path(folder) / 'config'
                reg.replace(candidate.parent, candidate.name, after)
                verify_primary(candidate, approved)
        return path,before,mode,after,None,approved
    version=tool_version(tool_sources())
    old=effective(path,PRIMARY)
    ref=effective(approved,BACKUP)
    mesh_identity(old,ref)
    check(effective(path,BACKUP)==ref,'DAILY_PREVIOUS_VPS_ALIAS_DRIFT')
    binary=mesh_binary()
    status=subprocess.run([binary,'status','--json'],capture_output=True,timeout=5)
    check(status.returncode==0,'DAILY_MESH_STATUS_UNAVAILABLE')
    tail=json.loads(status.stdout)
    check(tail.get('BackendState')=='Running' and not tail.get('ExitNodeStatus') and
          any(p.get('HostName')=='lab-root' and single(old,'hostname') in (p.get('TailscaleIPs') or [])
              for p in (tail.get('Peer') or {}).values()), 'DAILY_MESH_PEER_UNVERIFIED')
    if cursor_block(before.decode()):
        cursor=effective(path,CURSOR)
        overrides={**CURSOR_OVERRIDES,'controlmaster':'auto','controlpersist':'1800'}
        check(all(cursor.get(k)==[v] for k,v in overrides.items()) and bool(single(cursor,'controlpath')),
              'DAILY_CURSOR_POLICY_CHANGED')
        skip={'host','controlpath',*overrides}
        check({k:v for k,v in old.items() if k not in skip}=={k:v for k,v in cursor.items() if k not in skip},
              'DAILY_CURSOR_IDENTITY_CHANGED')
    else:
        no_cursor_route(path)
    check(not any(key in old for key in FORWARD_KEYS) and old.get('forwardagent')==['no'],
          'DAILY_LEGACY_FORWARDING_REQUIRES_REVIEW')
    after=mesh_timeout_projection(initial(before,approved,version,binary,old.get('clearallforwardings')==['no']), approved)
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        candidate=Path(directory)/'config'
        reg.replace(candidate.parent,candidate.name,after)
        verify_primary(candidate,approved,check_tool=False)
        new_mesh=effective(candidate,MESH)
        skip={'host','proxycommand','globalknownhostsfile','updatehostkeys'}
        if MESH_TIMEOUT.encode() in after:
            skip.add('connecttimeout')
        check({k:v for k,v in old.items() if k not in skip}=={k:v for k,v in new_mesh.items() if k not in skip},
              'DAILY_PREVIOUS_MESH_DRIFT')
        for alias in ('lab-root-lan','rpn-vps'):
            check(effective(path,alias)==effective(candidate,alias),'DAILY_UNRELATED_ALIAS_CHANGED')
    return path,before,mode,after,version,approved


def signature(before,after,mode):
    return reg.digest(reg.encode([reg.digest(before),reg.digest(after),mode]))


def operate(action,expected=None):
    from lib import backup_mac_adoption as mac
    if action=='preview':
        _,before,mode,after,_,_=preflight()
        return {'status':'current' if before==after else 'ready','expected':signature(before,after,mode)}
    journal=state()
    journal.mkdir(mode=0o700,exist_ok=True)
    with reg.locked(journal):
        if action=='rollback':
            check(re.fullmatch(DIGEST,expected or ''),'DAILY_INVALID_RECEIPT')
            folder=reg.root_directory(journal/expected)
            original=reg.check_file(folder/'config').read_bytes()
            rec=json.loads(reg.read_public(folder/'record.json'))
            path=mac._paths()['ssh']
            now,mode=mac._snapshot(path)
            check(reg.digest(original)==rec['before'] and reg.digest(reg.encode([rec['before'],rec['after'],mode]))==expected
                  and reg.digest(now) in (rec['before'],rec['after']),'DAILY_ROLLBACK_DRIFT')
            with reg.locked(reg.default_root()):
                check(mac.pending() is None,'PENDING_MAC_ROLLBACK')
                if original!=now:
                    mac._swap(path,(now,mode),original)
                else:
                    check(mac._snapshot(path)==(original,mode),'DAILY_ROLLBACK_DRIFT')
            return {'status':'rolled_back'}
        path,before,mode,after,version,approved=preflight()
        receipt=signature(before,after,mode)
        reg.expected_hash(expected,receipt)
        if before==after:
            return {'status':'current'}
        if version is not None:
            install_guard(version)
        folder=journal/receipt
        folder.mkdir(mode=0o700,exist_ok=True)
        reg.root_directory(folder)
        for name,raw in [('config',before),('record.json',reg.encode({'before':reg.digest(before),'after':reg.digest(after)}))]:
            if not (folder/name).exists():
                reg.replace(folder,name,raw)
            check(reg.check_file(folder/name).read_bytes()==raw,'DAILY_PREIMAGE_UNVERIFIED')
        with reg.locked(reg.default_root()) as root:
            check(mac.pending() is None,'PENDING_MAC_ROLLBACK')
            entry,registry_sha=reg._load(root)
            _,pin,manifest,config,data=reg.approved_backup()
            origin=approved.parent/'generation.json'
            if origin.exists() or origin.is_symlink():
                generation=json.loads(reg.read_public(origin))
                check(generation.get('manifest_sha256')==pin and generation.get('vps_registry_sha256')==registry_sha,
                      'DAILY_VPS_CHANGED')
            check(Path(manifest['assets']['ssh_config']['path'])==approved and reg.matches_backup(entry,manifest,config,data),
                  'DAILY_VPS_CHANGED')
            mac._swap(path,(before,mode),after)
            try:
                verify_primary(path,approved)
            except BaseException:
                mac._swap(path,(after,mode),before)
                raise
        return {'status':'adopted','receipt':receipt}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('preview','apply','rollback','proxy'))
    parser.add_argument('digest',nargs='?')
    args=parser.parse_args()
    try:
        if args.action=='proxy':
            proxy(args.digest)
        else:
            print(json.dumps(operate(args.action,args.digest),sort_keys=True))
    except (OSError,ValueError,IndexError,KeyError,subprocess.SubprocessError) as error:
        print(str(error) if isinstance(error,reg.RegistryError) else 'DAILY_OPERATION_UNCONFIRMED',file=sys.stderr)
        return 1
    return 0


if __name__=='__main__':
    sys.exit(main())
