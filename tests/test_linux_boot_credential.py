"""Only disposable fixtures. No installed adapter, service, keyring or network calls."""
from contextlib import ExitStack, redirect_stdout, redirect_stderr
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from test_linux_node_runtime import module, fixture, registration, result, Helper
import linux_boot_fixture

builder = module('builder', 'scripts/prepare_linux_boot.py')
adopt = module('adopt', 'scripts/adopt_home_linux_node.py')


def assembled():
    source=builder.ADAPTER.read_bytes()
    adapter=ModuleType('candidate')
    exec(compile(builder.candidate(source,builder.sha(source)),'<fixture>','exec'),vars(adapter))
    return adapter


def profiles(adapter):
    out={}
    for key,address in [('previous','192.0.2.10'),('ipv6','2001:db8::20'),('ipv4','192.0.2.20')]:
        config=fixture()
        config['outbounds'][0]['server']=address
        reg=registration(config)
        reg['profile']='home-'+reg['config_sha256'][:24]
        out[key]=(reg,adapter.canonical(config))
    return out


class BuilderTests(unittest.TestCase):
    def test_unchanged_except_provider_and_service_source(self):
        raw=builder.ADAPTER.read_bytes()
        changed=raw.replace(b'    return source, adapted',b'    return source, dict(adapted)')
        self.assertNotEqual(raw,changed)
        out=builder.candidate(changed,builder.sha(changed))
        replacement=out.replace(builder.PROVIDER.read_bytes()+b'\n\n',b'')
        extra = b"    if (sys.argv[1:] if argv is None else argv) == ['check-boot']:\n        return boot_preflight()\n"
        self.assertEqual(replacement.count(extra),1)
        self.assertEqual(replacement.replace(extra,b'').replace(b'payload = boot_selected(',b'payload = check('),changed)
        with self.assertRaisesRegex(ValueError,'SOURCE_CHANGED'):
            builder.candidate(changed,builder.sha(raw))

    def test_unsupported_change_or_reapplication_blocked(self):
        raw=builder.ADAPTER.read_bytes()
        for changed in (raw.replace(b'payload = check(',b'payload = configuration('),
                        raw.replace(b'payload = check(',b'payload  = check('),
                        raw+b'\nother = True\n',builder.candidate(raw,builder.sha(raw))):
            with self.assertRaises(ValueError):
                builder.candidate(changed,builder.sha(changed))


class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.a=a=assembled()
        self.items=profiles(a)
        self.reg,self.raw=self.items['previous']
        self.box={}
        # Patch only isolated module bindings. No external command or real privileged operation.
        a.os=Mock(wraps=os)
        a.os.O_RDONLY,a.os.O_NOFOLLOW,a.os.O_NONBLOCK=os.O_RDONLY,os.O_NOFOLLOW,os.O_NONBLOCK
        a.os.getuid.return_value=a.os.geteuid.return_value=0
        a.load_helper=Mock(return_value=Helper())
        a.session=a.keyring_status=Mock(side_effect=AssertionError('interactive path'))
        a.run=Mock(side_effect=self.run_command)

    def run_command(self,args,data,env=None,timeout=None):
        self.assertGreater(timeout,0)
        if args[0]==str(self.a.BINARY):
            self.assertEqual(args[1:],['check','-c','stdin'])
            self.assertIn('192.0.2.0/24',json.loads(data)['inbounds'][0]['route_exclude_address'])
            return result()
        self.assertEqual(env,{'PATH':'/usr/bin:/bin','LANG':'C'})
        self.assertEqual(args[:2],['/usr/bin/systemd-creds','--no-ask-password'])
        self.assertRegex(args[2],r'^--name=rpn-[a-f0-9]{64}$')
        self.assertEqual(args[-2:],['-','-'])
        if args[-3]=='encrypt':
            self.assertEqual(args[3:-3],['--with-key=host+tpm2'])
            sealed=b'fixture-'+str(len(self.box)).encode()
            self.box[(args[2],sealed)]=data
            return result(sealed)
        self.assertEqual(args[3:-2],['decrypt'])
        body=self.box.get((args[2],data))
        return result(body) if body else result(code=1)

    def test_three_distinct_names_and_rollback_without_session(self):
        a=self.a
        records={a.boot_name(r):a.boot_seal(r,body) for r,body in self.items.values()}
        self.assertEqual(len(records),3)
        a.boot_read=lambda r: records[a.boot_name(r)]
        for key in ('previous','ipv6','ipv4','previous'):
            reg,raw=self.items[key]
            expected=Helper().adapt_config(json.loads(raw),'auto')
            self.assertEqual(a.boot_check(reg),a.canonical(expected))
        a.session.assert_not_called()

    def preflight(self):
        a=self.a
        a.__file__='/fixture/runtime.py'
        a.sys=SimpleNamespace(platform='linux',argv=['runtime.py','check-boot'],stderr=io.StringIO())
        self.expected=a.sha(a.canonical(Helper().adapt_config(json.loads(self.raw),'auto'))).encode()
        a.sys.stdin=SimpleNamespace(isatty=lambda:False,buffer=io.BytesIO(self.expected))
        a.resource=Mock()
        a.subprocess=Mock()
        a.protected=Mock(side_effect=lambda path:self.files[path])
        self.files={a.MANIFEST:a.canonical(self.reg),Path(a.__file__):b'fixture-candidate'}
        a.boot_read=Mock(return_value=a.boot_seal(self.reg,self.raw))
        a.run.reset_mock()
        a.check=a.configuration=a.store=Mock(side_effect=AssertionError('desktop or write path'))
        return a

    def test_only_selected_boot_input_no_service_or_session(self):
        a=self.preflight()
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(a.main(),0)
        self.assertEqual(json.loads(out.getvalue()),dict(check='boot_profile_verified',
                         activation='not_performed',headless_verified=False))
        self.assertFalse(a.sys.stderr.getvalue())
        self.assertEqual(a.boot_read.call_count,2)
        self.assertEqual([c.args[0][-3] for c in a.run.call_args_list],['decrypt','check'])
        a.resource.setrlimit.assert_called_once()
        a.session.assert_not_called()
        a.configuration.assert_not_called()
        a.subprocess.Popen.assert_not_called()
        with redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
            a.main(['check-boot','--manifest','/fixture/other'])
        self.assertEqual(a.boot_read.call_count,2)

    def test_boot_preflight_rejects_wrong_adapted_result_or_missing_expectation(self):
        a=self.preflight()
        for data in (b'',self.expected+b'x',b'0'*64,self.expected):
            a.sys.stderr=io.StringIO()
            a.sys.stdin.buffer=io.BytesIO(data)
            if data==self.expected:
                a.boot_selected=Mock(return_value=b'other valid selected route')
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(a.main(),78)
            self.assertEqual(out.getvalue(),'')
            self.assertEqual(a.sys.stderr.getvalue(),'NETWORK_ERROR:BOOT_PREFLIGHT_UNCONFIRMED\n')
        a.boot_selected.assert_called_once()
        a.session.assert_not_called()
        a.subprocess.Popen.assert_not_called()

    def test_change_during_preflight_stops_without_disclosing_or_starting(self):
        a=self.preflight()
        first=a.boot_read.return_value
        original=self.files.copy()
        for change in ('manifest','program','sealed','missing','unavailable','clock','not_root'):
            with self.subTest(change=change),ExitStack() as stack:
                self.files=original.copy()
                a.sys.stderr=io.StringIO()
                a.sys.stdin.buffer=io.BytesIO(self.expected)
                a.boot_read.side_effect=None
                a.os.geteuid.return_value=501 if change=='not_root' else 0
                if change in ('program','manifest'):
                    def read(reg):
                        key=Path(a.__file__) if change=='program' else a.MANIFEST
                        self.files[key]=b'private'
                        return first
                    a.boot_read.side_effect=read
                elif change=='sealed':
                    a.boot_read.side_effect=[first,b'other']
                elif change=='missing':
                    a.boot_read.side_effect=FileNotFoundError('private')
                elif change=='unavailable':
                    stack.enter_context(patch.object(a,'boot_codec',side_effect=a.Rejected('private')))
                elif change=='clock':
                    stack.enter_context(patch.object(a,'time',SimpleNamespace(monotonic=Mock(side_effect=[10,80]))))
                with redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(a.main(['check-boot']),78)
                self.assertEqual(a.sys.stderr.getvalue(),'NETWORK_ERROR:BOOT_PREFLIGHT_UNCONFIRMED\n')
                self.assertFalse(out.getvalue())
                a.session.assert_not_called()
                a.configuration.assert_not_called()
                a.subprocess.Popen.assert_not_called()

    def test_service_rechecks_selection_before_start(self):
        a=self.preflight()
        a.protected.side_effect=[a.canonical(self.reg),a.canonical(self.items['ipv6'][0])]
        with self.assertRaisesRegex(a.Rejected,'BOOT_SELECTION_CHANGED'):
            a.serve(self.reg)
        a.protected.side_effect=[a.canonical(self.items['ipv6'][0])]
        a.boot_read.reset_mock()
        with self.assertRaisesRegex(a.Rejected,'BOOT_SELECTION_CHANGED'):
            a.serve(self.reg)
        a.boot_read.assert_not_called()
        a.session.assert_not_called()
        a.subprocess.Popen.assert_not_called()

    def test_name_binds_entire_registration(self):
        a=self.a
        for key,value in [('username','other'),('profile','changed'),('binary_sha256','c'*64),
                          ('bootstrap_sha256','c'*64),('config_sha256','c'*64)]:
            self.assertNotEqual(a.boot_name(self.reg),a.boot_name(dict(self.reg,**{key:value})))
        with self.assertRaises(a.Rejected):
            a.boot_name(dict(self.reg,profile='../invalid'))

    def test_unavailable_wrong_name_or_wrong_body_no_fallback(self):
        a=self.a
        other,other_raw=self.items['ipv6']
        wrong=a.boot_seal(other,other_raw)
        forged=a.boot_codec('encrypt',self.reg,other_raw)
        for key,value in [('BOOT_UNAVAILABLE',FileNotFoundError()),('BOOT_CREDENTIAL_FAILED',wrong),
                          ('BOOT_CREDENTIAL_FAILED',b'corrupt'),('BOOT_PROFILE_MISMATCH',forged)]:
            a.boot_read=Mock(side_effect=[value])
            with self.assertRaisesRegex(a.Rejected,key):
                a.boot_check(self.reg)
        a.session.assert_not_called()

    def test_digest_canonical_size_and_policy_before_sealing(self):
        a=self.a
        for raw,code in [(b'corrupt','BOOT_PROFILE_INVALID'),(self.raw+b' ','BOOT_PROFILE_NONCANONICAL'),
                         (b'X'*(a.MAX_INPUT+1),'BOOT_PROFILE_MISMATCH')]:
            with self.assertRaisesRegex(a.Rejected,code):
                a.boot_seal(dict(self.reg,config_sha256=a.sha(raw)),raw)
        with self.assertRaisesRegex(a.Rejected,'BOOT_PROFILE_MISMATCH'):
            a.boot_seal(self.reg,b'{}')
        a.run.assert_not_called()
        a.run.side_effect=None
        a.run.return_value=result(code=1)
        with self.assertRaisesRegex(a.Rejected,'SING_BOX_CHECK_FAILED'):
            a.boot_seal(self.reg,self.raw)
        self.assertEqual(a.run.call_count,1)

    def test_round_trip_and_deadline_required(self):
        a=self.a
        with patch.object(a,'boot_codec',side_effect=[b'sealed',b'different']):
            with self.assertRaisesRegex(a.Rejected,'BOOT_ROUND_TRIP_FAILED'):
                a.boot_seal(self.reg,self.raw)
        a.run.reset_mock()
        a.boot_read=lambda reg: b'sealed'
        with self.assertRaisesRegex(a.Rejected,'BOOT_CHECK_TIMEOUT'):
            a.boot_check(self.reg,deadline=0)
        a.run.assert_not_called()

    def test_unprivileged_user_never_opens_vault_or_calls_codec(self):
        a=self.a
        for uid,euid in [(0,501),(501,0),(501,501)]:
            a.os.getuid.return_value=uid
            a.os.geteuid.return_value=euid
            for fn,args in [(a.boot_read,(self.reg,)),(a.boot_codec,('decrypt',self.reg,b'sealed')),
                            (a.boot_seal,(self.reg,self.raw))]:
                with self.assertRaisesRegex(a.Rejected,'ROOT_REQUIRED'):
                    fn(*args)
        a.os.open.assert_not_called()
        a.run.assert_not_called()

    def test_encrypted_artifact_permissions_links_and_replacement(self):
        a=self.a
        # Supply only virtual metadata to the reader. No files in /etc are touched.
        def info(mode,uid=0,links=1,ino=1):
            return SimpleNamespace(st_mode=mode,st_uid=uid,st_dev=1,st_ino=ino,st_nlink=links,
                                   st_ctime_ns=2,st_mtime_ns=2,st_size=6)
        folder=info(stat.S_IFDIR|0o700)
        regular=info(stat.S_IFREG|0o600)
        vault=Mock(parents=())
        vault.resolve.return_value=vault
        vault.lstat.return_value=folder
        file=Mock()
        vault.__truediv__=Mock(return_value=file)
        a.BOOT_VAULT=vault
        with tempfile.TemporaryFile() as sample:
            sample.write(b'sealed')
            sample.seek(0)
            a.os.open.side_effect=lambda *args: os.dup(sample.fileno())
            a.os.fstat.return_value=regular
            file.lstat.return_value=regular
            self.assertEqual(a.boot_read(self.reg),b'sealed')
            self.assertTrue(a.os.open.call_args.args[1]&os.O_NOFOLLOW)
            file.lstat.side_effect=[regular,info(stat.S_IFREG|0o600,ino=2)]
            sample.seek(0)
            with self.assertRaisesRegex(a.Rejected,'BOOT_FILE_CHANGED'):
                a.boot_read(self.reg)
            file.lstat.side_effect=None
            for bad in (info(stat.S_IFLNK|0o600),info(stat.S_IFREG|0o640),
                        info(stat.S_IFREG|0o600,uid=501),info(stat.S_IFREG|0o600,links=2)):
                file.lstat.return_value=bad
                with self.assertRaisesRegex(a.Rejected,'BOOT_FILE_UNTRUSTED'):
                    a.boot_read(self.reg)
            vault.lstat.return_value=info(stat.S_IFDIR|0o755)
            with self.assertRaisesRegex(a.Rejected,'BOOT_VAULT_UNTRUSTED'):
                a.boot_read(self.reg)


class SwitchTests(unittest.TestCase):
    def setUp(self):
        self.a=a=assembled()
        self.items=profiles(a)
        self.old=self.items['previous'][0]
        self.regs={k:self.items[k][0] for k in ('ipv4','ipv6')}
        self.checked={k:a.sha(self.items[k][1]) for k in self.regs}
        self.payload=lambda r,**kw:next(raw for reg,raw in self.items.values() if reg==r)
        a.boot_check=Mock(side_effect=self.payload)

    def invoke(self):
        return adopt.check_boot_set(self.a,self.old,self.regs,self.checked)

    def test_old_first_then_new_both_with_one_deadline(self):
        self.assertTrue(self.invoke())
        calls=self.a.boot_check.call_args_list
        self.assertEqual([c.args[0] for c in calls],[self.old,self.regs['ipv6'],self.regs['ipv4']])
        self.assertEqual(len(set(c.kwargs['deadline'] for c in calls)),1)
        self.assertFalse(adopt.check_boot_set(SimpleNamespace(),self.old,self.regs,self.checked))

    def test_no_silent_downgrade_or_timeout(self):
        a=self.a
        for kwargs in ({'boot_check':a.boot_check},{'BOOT_SOURCE':a.BOOT_SOURCE},
                       {'BOOT_SOURCE':'other','boot_check':a.boot_check}):
            with self.assertRaisesRegex(adopt.Refused,'HOME_BOOT_ADAPTER_CHANGED'):
                adopt.check_boot_set(SimpleNamespace(**kwargs),self.old,self.regs,self.checked)
        with patch.object(adopt.time,'monotonic',side_effect=[0,26]):
            with self.assertRaisesRegex(adopt.Refused,'HOME_BOOT_CHECK_TIMEOUT'):
                self.invoke()
        self.a.boot_check.side_effect=lambda *args,**kwargs:b'other'
        with self.assertRaisesRegex(adopt.Refused,'HOME_BOOT_ROUTE_DRIFT'):
            self.invoke()

    def test_missing_each_or_concurrent_drift_never_arms_or_restarts(self):
        for cause in ('previous','ipv6','ipv4','manifest','adapter','management'):
            with self.subTest(cause=cause), ExitStack() as stack:
                a=self.a
                old=a.canonical(self.old)
                a.protected=Mock(side_effect=[old,b'changed' if cause=='manifest' else old])
                def check(reg,**kw):
                    if cause in self.items and reg==self.items[cause][0]:
                        raise a.Rejected('missing')
                    return self.payload(reg)
                a.boot_check=check
                plan=dict(schema=1,profiles=self.regs,runtime_sha=a.sha(b'fixture'),source='fixture',
                          addresses=['192.0.2.20','2001:db8::20'],management={})
                target=Mock()
                target.read_bytes.side_effect=[b'fixture',b'changed' if cause=='adapter' else b'fixture']
                run=Mock()
                write=Mock()
                for name,value in [('runtime',lambda:a),('RUNTIME',target),('run',run),('write',write),
                                   ('service_owner',Mock(side_effect=[b'{}',b'null' if cause=='management' else b'{}'])),
                                   ('check_profile',Mock(side_effect=[self.checked['ipv4'],self.checked['ipv6']]))]:
                    stack.enter_context(patch.object(adopt,name,value))
                code={'manifest':'REGISTRATION_DRIFT','adapter':'RUNTIME_DRIFT','management':'MANAGEMENT_CHANGED'}
                with self.assertRaisesRegex(adopt.Refused,code.get(cause,'HOME_BOOT_PROFILE_UNAVAILABLE')):
                    adopt.apply(Path('fixture'),plan,None,b'fixture')
                write.assert_not_called()
                for call in run.call_args_list:
                    self.assertEqual(call.args[0],['/usr/bin/systemctl','is-active',adopt.UNIT])


@unittest.skipUnless(sys.platform=='linux' and os.environ.get('RPN_BOOT_FIXTURE')=='1',
                     'explicit synthetic, non-root Linux TPM test only')
class LinuxFixtureTests(unittest.TestCase):
    def test_user_tpm_named_profiles(self):
        publisher=module('publisher','scripts/lib/linux_boot_publish.py')
        self.assertTrue(linux_boot_fixture.exercise(assembled(),adopt,publisher))


class ReceiptTests(unittest.TestCase):
    def test_only_current_backup_and_exact_receipt(self):
        ssh=['/usr/bin/ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','lab-linux-backup']
        ok=b'BOOT_USER_REBIND_PREVIEW_OK '+b'a'*64+b' '+b'b'*64+b'\n'
        with patch.object(linux_boot_fixture.subprocess,'run') as run:
            for bad in [ssh[:-1]+['another'],ssh[3:],ssh[:3]+ssh[5:]]:
                with self.assertRaises(ValueError):
                    linux_boot_fixture.run_remote(bad)
            run.assert_not_called()
            for res in [result(ok,1),result(ok+ok),result(b''),result(b'partial'),
                        result(b'BOOT_USER_FIXTURE_OK\n'),result(b'BOOT_USER_PUBLISH_OK\n'),result(b'BOOT_USER_SOURCE_OK\n'),
                        result(b'BOOT_USER_BINDING_OK\n'),result(ok.replace(b'b'*64,b'a'*64)),
                        result(ok.replace(b'REBIND_PREVIEW',b'SELECTED'))]:
                run.return_value=res
                with self.assertRaises(ValueError):
                    linux_boot_fixture.run_remote(ssh)
            run.return_value=result(ok)
            self.assertEqual(linux_boot_fixture.run_remote(ssh),dict(program_sha256='a'*64,candidate_sha256='b'*64))
            args=run.call_args.args[0]
            self.assertEqual(args[-2:],['lab-linux-backup','/usr/bin/python3 -ISB -'])
            self.assertIn('ForwardAgent=no',args)
            self.assertIn('ClearAllForwardings=yes',args)
            self.assertLess(len(run.call_args.kwargs['input']),65536)
            self.assertLessEqual(run.call_args.kwargs['timeout'],90)
