"""One bounded, non-root hardware exercise. Only synthetic profiles leave this test process for systemd-creds."""
import base64
import copy
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
from types import ModuleType
import zlib


def need(value):
    if not value:
        raise ValueError('TEST_INCOMPLETE')


def exercise(a,adopt,publisher):
    """Never call the production vault, session, binary or system-mode credential entry point."""
    need(sys.platform=='linux' and os.getuid()==os.geteuid()!=0)
    items={}
    for key,address in [('previous','192.0.2.10'),('ipv6','2001:db8::20'),('ipv4','192.0.2.20')]:
        raw=a.canonical({'inbounds':[{'type':'tun','route_exclude_address':['100.64.0.0/10','fd7a:115c:a1e0::/48']}],
                         'outbounds':[{'type':'vless','server':address}]})
        items[key]=(dict(schema='rpn.linux-node.v1',username='fixture',profile='home-'+a.sha(raw)[:24],
                         bootstrap_sha256='a'*64,binary_sha256='b'*64,config_sha256=a.sha(raw)),raw)
    class Helper:
        def adapt_config(self,source,mode):
            need(mode=='auto')
            data=copy.deepcopy(source)
            data['inbounds'][0]['route_exclude_address'].append('192.0.2.0/24')
            return data
    def reject(*args,**kwargs):
        raise RuntimeError('UNEXPECTED_PATH')
    negatives=[]
    def simulated_check(args,data,timeout,env=None):
        if args[0]=='/usr/bin/systemd-creds':
            need(args[:2]==['/usr/bin/systemd-creds','--no-ask-password'] and
                 args[2].startswith('--name=rpn-') and args[3:]==['decrypt','-','-'])
            need(os.getuid()==os.geteuid()!=0 and 0<timeout<=15 and not negatives)
            negatives.append(True)
            return subprocess.run(args[:1]+['--user']+args[1:],input=data,capture_output=True,
                                  timeout=timeout)
        need(args==[str(a.BINARY),'check','-c','stdin'] and timeout>0)
        return subprocess.CompletedProcess(args,0)
    def run(action,reg,data,deadline=None):
        args=a.boot_command(action,reg)
        flags=['--with-key=host+tpm2'] if action=='encrypt' else []
        need(args==['/usr/bin/systemd-creds','--no-ask-password','--name='+a.boot_name(reg),
                    *flags,action,'-','-'])
        return subprocess.run(args[:1]+['--user']+args[1:],input=data,capture_output=True,
                              timeout=a.boot_timeout(12,deadline))
    def codec(action,reg,data,*,deadline=None):
        res=run(action,reg,data,deadline)
        need(res.returncode==0 and 0<len(res.stdout)<=a.BOOT_LIMIT)
        return res.stdout
    a.boot_codec=codec
    a.load_helper=lambda r:Helper()
    a.session=a.keyring_status=reject
    a.run=simulated_check
    deadline=time.monotonic()+30
    publisher._probe_binding(a,deadline,lambda:need(time.monotonic()<deadline))
    need(negatives==[True])
    regs={k:items[k][0] for k in ('ipv6','ipv4')}
    old=items['previous'][0]
    def expected(role):
        return a.canonical(Helper().adapt_config(json.loads(items[role][1]),'auto'))
    checked={k:a.sha(expected(k)) for k in regs}
    with tempfile.TemporaryDirectory() as directory:
        vault=Path(directory)
        def filename(reg):
            return a.boot_name(reg)+'.cred'
        def guard():
            need(vault.lstat().st_uid==os.getuid() and stat.S_IMODE(vault.lstat().st_mode)==0o700)
        a.boot_read=lambda r:(vault/filename(r)).read_bytes()
        fd=os.open(vault,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            for role,(reg,raw) in items.items():
                output={'previous':raw[:-1],'ipv6':raw,'ipv4':raw+b'\n'}[role]
                original=publisher._canonical_source(a,reg,output)
                need(original==raw and a.boot_validate(reg,original)==expected(role))
                try:
                    publisher._canonical_source(a,reg,expected(role))
                except publisher._Refused:
                    pass
                else:
                    need(False)
                publisher._publish(fd,filename(reg),codec('encrypt',reg,original),guard)
            try:
                publisher._publish(fd,filename(old),a.boot_read(regs['ipv6']),guard)
            except FileExistsError:
                pass
            else:
                need(False)
        finally:
            os.close(fd)
        need(len(list(vault.iterdir()))==3)
        need(adopt.check_boot_set(a,old,regs,checked) is True)
        # Only synthetic registrations are available to the service path here.
        def read_selected(path):
            need(path==a.MANIFEST)
            return selected
        a.protected=read_selected
        for role in ('previous','ipv6','ipv4','previous'):
            reg=items[role][0]
            selected=a.canonical(reg)
            need(a.boot_selected(reg,deadline=deadline)==expected(role))
        try:
            a.boot_selected(regs['ipv6'],deadline=deadline)
        except a.Rejected as error:
            need(str(error)=='BOOT_SELECTION_CHANGED')
        else:
            need(False)
        wrong=run('decrypt',regs['ipv4'],a.boot_read(regs['ipv6']))
        need(wrong.returncode>0 and not wrong.stdout)
        # Exclude a generic decryption failure after the negative control.
        need(codec('decrypt',regs['ipv6'],a.boot_read(regs['ipv6']))==items['ipv6'][1])
    need(not vault.exists())
    return True


def live_source():
    # No profile or installation paths supplied by the caller. Never execute these bytes.
    path=Path('/usr/local/lib/resilient-personal-network-linux/linux_node_runtime.py')
    need(path.resolve(strict=True)==path)
    for p in (path,*path.parents):
        info=p.lstat()
        need(info.st_uid==0 and not info.st_mode&0o022)
    def stamp(st):
        need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<st.st_size<=131072)
        return st.st_dev,st.st_ino,st.st_size,st.st_ctime_ns,st.st_mtime_ns
    first=stamp(path.lstat())
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),'rb') as f:
        need(stamp(os.fstat(f.fileno()))==first)
        raw=f.read(131073)
        need(len(raw)==first[2] and stamp(os.fstat(f.fileno()))==first and stamp(path.lstat())==first)
    return raw


def preview_binding(probe, publication, home, original, successor):
    """Read the real enrollment twice. Simulate only the program digest in between."""
    dest=home/'.local/lib/rpn-rotation'
    def snapshot():
        journal=dest/'home-publication.json'
        need(not journal.exists() and not journal.is_symlink())
        need(probe.file_bytes(dest/'home-install.lock',32)==b'')
        invocation=probe.active_service()
        hashes,files=publication.verified_publication(dest,probe.file_bytes)
        need(set(hashes)==publication.NAMES-{'home-install.json'})
        raw=files[dest/'home-binding.json']
        binding=json.loads(raw)
        probe.check_binding(binding,binding['generation'])
        txn=binding['transaction']
        stage=probe.home_stage(home,txn,binding['generation'])
        need(binding['schema']==1 and probe.stage_plan(home,txn)['runtime_sha']==original)
        components=probe.service_components()
        need(components[-1][1]==original and probe.BOOT_BUILDS.get(original)==successor)
        need(invocation==probe.active_service())
        return invocation,hashes,raw,stage,components
    before=snapshot()
    _,_,raw,_,components=before
    current=json.loads(raw)
    args=(probe,current['generation'],current['proxy_port'],current['transaction'])
    unchanged=dict(generation=current['generation'],boot_binding='restored')
    need(publication.publication_target(probe,home,unchanged,raw)==current)
    target=[*components[:-1],[components[-1][0],successor]]
    after=publication.publication_binding(*args,raw,original,target)
    need(after['schema']==2 and after['previous_service_sha256']==current['service_sha256'])
    updated=json.dumps(after,sort_keys=True).encode()
    need(publication.publication_binding(*args,updated,original,target)==after)
    need(publication.publication_binding(*args,updated,original,components)==current)
    need(snapshot()==before)


def worker(packet):
    need(sys.platform=='linux' and os.getuid()==os.geteuid()!=0)
    def module(name,code):
        m=ModuleType(name)
        m.__file__='<fixture>'
        exec(compile(code,m.__file__,'exec'),vars(m))
        return m
    b=module('fixture_assembler',packet['prepare_linux_boot.py'])
    adopt=module('fixture_adoption',packet['adopt_home_linux_node.py'])
    source=packet['lib/linux_node_runtime.py'].encode()
    provider=packet['lib/linux_boot_credential.py'].encode()
    # The installed source is compiled only. This checks compatibility, never authorizes activation.
    installed=live_source()
    compiled=b.assemble(installed,b.sha(installed),source,provider)
    entry = b"    if (sys.argv[1:] if argv is None else argv) == ['check-boot']:\n        return boot_preflight()\n"
    need(compiled.count(entry)==1)
    base=compiled.replace(provider+b'\n\n',b'').replace(entry,b'')
    need(base.replace(b'payload = boot_selected(',b'payload = check(')==installed)
    probe=module('fixture_probe',packet['rotation_home_probe.py'])
    publication=module('fixture_publication',packet['rotation_home_install.py'])
    publication.verify_host()
    import pwd
    preview_binding(probe,publication,Path(pwd.getpwuid(os.getuid()).pw_dir),b.sha(installed),b.sha(compiled))
    adapter=module('fixture_adapter',b.assemble(source,b.sha(source),source,provider))
    publisher=module('fixture_publisher',packet['lib/linux_boot_publish.py'])
    need(exercise(adapter,adopt,publisher))
    need(installed==live_source())
    print('BOOT_USER_REBIND_PREVIEW_OK',b.sha(installed),b.sha(compiled))


def payload():
    root=Path(__file__).resolve().parents[1]/'scripts'
    names=('prepare_linux_boot.py','adopt_home_linux_node.py','lib/linux_node_runtime.py',
           'lib/linux_boot_credential.py','lib/linux_boot_publish.py',
           'rotation_home_probe.py','rotation_home_install.py')
    packet={k:(root/k).read_text() for k in names}
    source=Path(__file__).read_text()
    script="__name__='test_only'\n"+source+'\nworker('+repr(packet)+')\n'
    need(len(script.encode())<=256*1024)
    packed=base64.b64encode(zlib.compress(script.encode(),9))
    return b'import zlib,base64\nexec(compile(zlib.decompress(base64.b64decode('+repr(packed).encode()+b')), "<fixture>", "exec"))\n'


def run_remote(ssh):
    need(ssh[-1]=='lab-linux-backup' and 'StrictHostKeyChecking=yes' in ssh and 'BatchMode=yes' in ssh)
    args=ssh[:-1]+['-o','ForwardAgent=no','-o','ClearAllForwardings=yes','-o','ConnectionAttempts=1',
                   ssh[-1],'/usr/bin/python3 -ISB -']
    result=subprocess.run(args,input=payload(),capture_output=True,timeout=90)
    match=re.fullmatch(rb'BOOT_USER_REBIND_PREVIEW_OK ([a-f0-9]{64}) ([a-f0-9]{64})\n',result.stdout)
    need(result.returncode==0 and match and match[1]!=match[2])
    return dict(program_sha256=match[1].decode(),candidate_sha256=match[2].decode())


if __name__=='__main__':
    if sys.argv[1:]!=['--via-registered-backup']:
        raise SystemExit('Usage: python3 -B tests/linux_boot_fixture.py --via-registered-backup')
    try:
        sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
        from lib import patrol_transport
        images=run_remote(patrol_transport.verified_backup_argv())
    except Exception:
        raise SystemExit('BOOT_USER_FIXTURE_UNCONFIRMED') from None
    print(json.dumps(dict(compiled_only=True,user_fixture=True,names=3,wrong_name_rejected=True,
                          source_variants=3,adapted_as_source_rejected=True,
                          user_binding_verified=True,system_binding_verified=False,
                          original_reread=True,overwrite_refused=True,temporary_vault_removed=True,
                          selected_reads=4,other_registration_rejected=True,
                          binding_preview=True,binding_updated=False,
                          production_credential_checked=False,service_started=False,**images)))
