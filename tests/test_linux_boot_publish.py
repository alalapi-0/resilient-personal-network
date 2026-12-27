"""Disposable credential publication. No system directory, account or binary is accessed."""
import fcntl
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from test_linux_node_runtime import module, Helper, result
from test_linux_boot_credential import assembled, profiles, builder


def exclusive_emulation(fd, source, name):
    # Only for local tests on hosts without Linux renameat2.
    os.link(source, name, src_dir_fd=fd, dst_dir_fd=fd)
    os.unlink(source, dir_fd=fd)


class Publication(unittest.TestCase):
    def setUp(self):
        self.p=p=module('publisher','scripts/lib/linux_boot_publish.py')
        self.a=a=assembled()
        self.items=profiles(a)
        self.current=a.canonical(self.items['previous'][0])
        self.regs={k:self.items[k][0] for k in ('ipv6','ipv4')}
        self.digests={k:a.sha(a.canonical(Helper().adapt_config(json.loads(body),'auto')))
                      for k,(_,body) in self.items.items()}
        self.directory=tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.vault=Path(self.directory.name).resolve()
        self.root_check=p._require_root
        p._require_root=Mock()
        if sys.platform!='linux':
            p._rename=exclusive_emulation
        a.os=Mock(wraps=os)
        a.os.getuid.return_value=a.os.geteuid.return_value=0
        a.protected=Mock(return_value=self.current)
        a.boot_vault=Mock(return_value=self.vault)
        a.load_helper=lambda reg:Helper()
        a.run=Mock(return_value=result())
        a.session=a.keyring_status=Mock(side_effect=AssertionError())
        self.encrypted={}
        self.probes={}
        def codec(action,reg,body,*,deadline):
            self.assertGreater(a.boot_timeout(90,deadline),0)
            name=a.boot_name(reg)
            if reg['profile']=='boot-test':
                if action=='encrypt':
                    sealed=('fixture-probe-'+str(len(self.probes))).encode()
                    self.probes[sealed]=(name,body)
                    return sealed
                self.assertEqual(self.probes[body][0],name)
                return self.probes[body][1]
            if action=='encrypt':
                sealed=('ciphertext-'+str(len(self.encrypted))).encode()
                self.encrypted[(name,sealed)]=body
                return sealed
            return self.encrypted[(name,body)]
        a.boot_codec=codec
        a.boot_read=lambda reg:(self.vault/(a.boot_name(reg)+'.cred')).read_bytes()
        self.authorize=Mock(return_value=True)
        self.source=Mock(side_effect=lambda role,deadline:self.items[role][1])
        self.adoption=module('home_txn','scripts/adopt_home_linux_node.py')
        self.adoption.RUNTIME=Mock()
        self.adoption.RUNTIME.read_bytes.return_value=b'reviewed'
        self.plan=dict(schema=1,source='a'*64,management={'device':'fixture'},
                       addresses=['192.0.2.20','2001:db8::20'],profiles=self.regs,
                       runtime_sha=a.sha(b'reviewed'))

    def path(self,role):
        return self.vault/(self.a.boot_name(self.items[role][0])+'.cred')

    def prepare(self,replace=False,registered=False,**changes):
        args=dict(manifest_sha=self.a.sha(self.current),
                  expected=self.digests if replace else {'previous':self.digests['previous']},
                  authorize=self.authorize,source_for=self.source)
        if replace:
            plan=dict(self.plan,profiles=changes.pop('replacements',self.regs))
            raw=self.adoption.encode(plan)
            args.update(adoption=self.adoption,generation=self.a.sha(raw),read_plan=lambda deadline:raw)
        if registered:
            del args['source_for']
            return self.p.prepare_registered(self.a,**dict(args,**changes))
        return self.p.prepare(self.a,**dict(args,**changes))

    def enrollment(self):
        a=self.a
        prefix=['fixture-user','DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1234/bus']
        self.p.os=SimpleNamespace(**vars(os))
        self.bus=Mock(st_mode=stat.S_IFSOCK,st_uid=1234,st_dev=3,st_ino=5,st_ctime_ns=7)
        self.p.os.lstat=Mock(return_value=self.bus)
        a.session=Mock(return_value=prefix)
        a.keyring_status=Mock(return_value='one_unlocked')
        self.requested=[]
        self.reject_trial=Mock(return_value=result(b'',code=1))
        self.responses={role:result(raw) for role,(_,raw) in self.items.items()}
        def request(args,*,timeout=20,data=None,env=None):
            self.assertGreater(timeout,0)
            if args[0]=='/usr/bin/systemd-creds':
                self.assertEqual(args[1],'--no-ask-password')
                self.assertEqual(args[3:],['decrypt','-','-'])
                self.assertNotEqual(args[2],'--name='+self.probes[data][0])
                self.assertEqual(env,{'PATH':'/usr/bin:/bin','LANG':'C'})
                return self.reject_trial()
            if args==[str(a.BINARY),'check','-c','stdin']:
                self.assertIn(a.sha(data),self.digests.values())
                return result()
            self.assertLessEqual(timeout,20)
            self.assertIsNone(data)
            start=len(prefix)+2
            self.assertEqual(args[:start],prefix+['/usr/bin/secret-tool','lookup'])
            role,=[k for k,(reg,raw) in self.items.items() if args[start:]==a.attributes(reg)]
            self.requested.append(role)
            return self.responses[role]
        a.run=Mock(side_effect=request)

    def test_registered_input_runs_both_families_and_rollback_without_session(self):
        self.enrollment()
        self.responses['previous']=result(self.items['previous'][1].rstrip(b'\n'))
        self.responses['ipv4']=result(self.items['ipv4'][1]+b'\n')
        self.assertEqual(self.prepare(registered=True)['created'],1)
        self.assertEqual(self.prepare(True,registered=True),
                         dict(state='boot_profiles_verified',created=2,reused=1,activated=False))
        self.assertEqual(self.requested,['previous','ipv6','ipv4'])
        self.assertEqual(self.a.keyring_status.call_count,6)
        self.assertEqual(list(self.encrypted.values()),[self.items[k][1] for k in self.requested])
        self.source.assert_not_called()
        a=self.a
        a.configuration=a.session=a.keyring_status=Mock(side_effect=AssertionError('session unavailable'))
        self.assertEqual(self.prepare(True,registered=True)['reused'],3)
        self.assertEqual(len(self.probes),2)  # once per writing transaction, never on a reread
        a.subprocess=Mock()
        a.signal=Mock(SIGINT=2,SIGTERM=15)
        for k in ('previous','ipv6','ipv4','previous'):
            a.protected.return_value=a.canonical(self.items[k][0])
            child=Mock(stderr=io.BytesIO())
            child.wait.return_value=child.poll.return_value=0
            a.subprocess.Popen.return_value=child
            self.assertEqual(a.serve(self.items[k][0]),0)
            args,=a.subprocess.Popen.call_args.args
            self.assertEqual(args,[str(a.BINARY),'run','-c','stdin'])
            child.stdin.write.assert_called_once()
            self.assertEqual(a.sha(child.stdin.write.call_args.args[0]),self.digests[k])
        a.session.assert_not_called()
        self.assertEqual(self.requested,['previous','ipv6','ipv4'])

    def test_registered_interruption_queries_only_missing_role(self):
        self.enrollment()
        with self.assertRaisesRegex(self.p.Unconfirmed,'BOOT_ROLLBACK_MISSING'):
            self.prepare(True,registered=True)
        self.a.session.assert_not_called()
        self.prepare(registered=True)
        good=self.responses['ipv4']
        self.responses['ipv4']=result(b'private error',code=1)
        with self.assertRaisesRegex(self.p.Unconfirmed,'^BOOT_SOURCE_UNCONFIRMED$'):
            self.prepare(True,registered=True)
        self.assertEqual(self.requested,['previous','ipv6','ipv4'])
        old=self.path('ipv6').stat().st_ino
        self.responses['ipv4']=good
        self.requested.clear()
        self.assertEqual(self.prepare(True,registered=True)['reused'],2)
        self.assertEqual(self.requested,['ipv4'])
        self.assertEqual(self.path('ipv6').stat().st_ino,old)

    def test_registered_rejects_ambiguous_or_changed_input_before_encryption(self):
        raw=self.items['previous'][1]
        for response in (result(b''),result(b'private error',code=1),result(self.items['ipv6'][1]),
                         result(raw+b'\n\n'),result(raw+b' '),result(b'x'*(self.a.MAX_INPUT+2)),
                         result(self.a.canonical(Helper().adapt_config(json.loads(raw),'auto')))):
            self.enrollment()
            self.responses['previous']=response
            with self.assertRaisesRegex(self.p.Unconfirmed,'^BOOT_SOURCE_UNCONFIRMED$'):
                self.prepare(registered=True)
        for statuses,calls in ((['absent'],0),(['one_unlocked','absent'],1),
                               ([RuntimeError('private error')],0)):
            self.enrollment()
            self.a.keyring_status.side_effect=statuses
            with self.assertRaisesRegex(self.p.Unconfirmed,'^BOOT_(SOURCE|PREPARATION)_UNCONFIRMED$'):
                self.prepare(registered=True)
            self.assertEqual(len(self.requested),calls)
        self.enrollment()
        self.a.session.side_effect=[self.a.session.return_value,['different']]
        with self.assertRaisesRegex(self.p.Unconfirmed,'BOOT_SOURCE_UNCONFIRMED'):
            self.prepare(registered=True)
        self.assertEqual(list(self.vault.iterdir()),[])
        self.assertFalse(self.encrypted)

    def test_recreated_session_bus_rejected_even_if_command_is_unchanged(self):
        for field,value in (('st_ino',6),('st_ctime_ns',8),('st_uid',1235),('st_mode',stat.S_IFREG)):
            self.enrollment()
            original = self.a.run.side_effect
            def replace(args, **kwargs):
                if '/usr/bin/secret-tool' in args:
                    setattr(self.bus,field,value)
                return original(args,**kwargs)
            self.a.run.side_effect=replace
            with self.assertRaisesRegex(self.p.Unconfirmed,'BOOT_SOURCE_UNCONFIRMED'):
                self.prepare(registered=True)
            self.assertEqual(self.requested,['previous'])
            self.assertEqual(list(self.vault.iterdir()),[])
        self.assertFalse(self.encrypted)

    def test_hardware_binding_failure_never_requests_the_real_profile(self):
        for response in (result(),result(code=-9),result(b'partial',code=1),RuntimeError('private')):
            self.enrollment()
            self.reject_trial.side_effect=[response]
            with self.assertRaisesRegex(self.p.Unconfirmed,'^BOOT_(BINDING|PREPARATION)_UNCONFIRMED$'):
                self.prepare(registered=True)
            self.a.session.assert_not_called()
            self.assertEqual(self.requested,[])
        self.enrollment()
        original=self.a.boot_codec
        def codec(action,reg,body,**kw):
            if action=='decrypt' and self.reject_trial.called:
                return b'changed'
            return original(action,reg,body,**kw)
        self.a.boot_codec=codec
        with self.assertRaisesRegex(self.p.Unconfirmed,'^BOOT_BINDING_UNCONFIRMED$'):
            self.prepare(registered=True)
        self.reject_trial.assert_called_once()
        self.a.session.assert_not_called()
        self.assertFalse(self.encrypted)
        self.assertEqual(list(self.vault.iterdir()),[])

    def test_registered_insufficient_time_or_changed_authority_stops_before_lookup(self):
        self.enrollment()
        clock=[1]
        def slow(reg):
            clock[0]+=72
            return self.a.session.return_value
        self.a.session.side_effect=slow
        with patch.object(self.p.time,'monotonic',side_effect=lambda:clock[0]):
            with self.assertRaisesRegex(self.p.Unconfirmed,'BOOT_CHECK_TIMEOUT'):
                self.prepare(registered=True)
        self.a.keyring_status.assert_not_called()
        self.enrollment()
        with self.assertRaisesRegex(self.p.Unconfirmed,'BOOT_AUTHORITY_CHANGED'):
            self.prepare(registered=True,authorize=lambda _:not self.a.keyring_status.called)
        self.assertEqual(self.requested,[])
        self.assertFalse(self.encrypted)

    def test_owner_only_and_manifest_bound(self):
        self.p._require_root=self.root_check
        with patch.object(self.p,'os') as identity:
            for uid,euid in [(1,0),(0,1),(1,1)]:
                identity.getuid.return_value=uid
                identity.geteuid.return_value=euid
                with self.assertRaisesRegex(self.p.Unconfirmed,'ROOT_REQUIRED'):
                    self.prepare()
        self.a.protected.assert_not_called()
        self.p._require_root=Mock()
        with self.assertRaisesRegex(self.p.Unconfirmed,'REGISTRATION_DRIFT'):
            self.prepare(manifest_sha='a'*64)
        self.source.assert_not_called()

    def test_current_then_both_families_then_reuse_without_plaintext_input(self):
        with self.assertRaisesRegex(self.p.Unconfirmed,'ROLLBACK_MISSING'):
            self.prepare(True)
        self.source.assert_not_called()
        self.assertEqual(self.prepare()['created'],1)
        self.assertEqual(self.prepare(True),dict(state='boot_profiles_verified',created=2,reused=1,activated=False))
        before={p:(p.stat().st_ino,p.read_bytes()) for p in self.vault.iterdir()}
        self.assertEqual(len(before),3)
        self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 and raw.startswith(b'ciphertext-')
                            for p,(_,raw) in before.items()))
        self.source.reset_mock()
        self.assertEqual(self.prepare(True)['reused'],3)
        self.source.assert_not_called()
        self.assertEqual(before,{p:(p.stat().st_ino,p.read_bytes()) for p in self.vault.iterdir()})
        self.a.session.assert_not_called()

    def test_interruption_after_first_candidate_resumes_only_the_missing_family(self):
        self.prepare()
        def interrupted(role,deadline):
            if role=='ipv4':
                raise RuntimeError('private fixture error')
            return self.items[role][1]
        with self.assertRaisesRegex(self.p.Unconfirmed,'^BOOT_PREPARATION_UNCONFIRMED$'):
            self.prepare(True,source_for=interrupted)
        self.assertTrue(self.path('ipv6').exists())
        self.source.reset_mock()
        self.assertEqual(self.prepare(True)['reused'],2)
        self.assertEqual([call.args[0] for call in self.source.call_args_list],['ipv4'])

    def test_lost_result_after_rename(self):
        with patch.object(self.p,'_rename',wraps=self.p._rename) as rename:
            sync=os.fsync
            def fault(fd):
                if rename.called:
                    raise OSError('lost')
                sync(fd)
            with patch.object(self.p.os,'fsync',side_effect=fault):
                with self.assertRaises(self.p.Unconfirmed):
                    self.prepare()
        self.assertEqual(self.prepare()['reused'],1)
        self.source.assert_called_once()

    def test_decline_existing_corrupt_or_redirected_even_if_first_candidate_is_missing(self):
        self.prepare()
        path=self.path('ipv4')
        self.source.reset_mock()
        for create in (lambda:path.write_bytes(b'unknown'),lambda:path.symlink_to('dangling'),
                       lambda:os.link(self.path('previous'),path)):
            create()
            if not path.is_symlink():
                path.chmod(0o600)
            with self.assertRaises(self.p.Unconfirmed):
                self.prepare(True)
            self.assertTrue(os.path.lexists(path))
            path.unlink()
        self.source.assert_not_called()
        self.assertEqual(len(list(self.vault.iterdir())),1)

    def test_identity_and_route_drift_before_write(self):
        self.prepare()
        self.source.reset_mock()
        for changes in [dict(replacements={'ipv6':self.regs['ipv6']}),
                        dict(replacements=dict(self.regs,ipv6=self.regs['ipv4'])),
                        dict(replacements=dict(self.regs,ipv6=dict(self.regs['ipv6'],username='different'))),
                        dict(expected=dict(self.digests,previous='3'*64))]:
            with self.assertRaises(self.p.Unconfirmed):
                self.prepare(True,**changes)
        self.source.assert_not_called()
        with self.assertRaises(self.p.Unconfirmed):
            self.prepare(True,expected=dict(self.digests,ipv6='b'*64))
        self.assertEqual(len(self.encrypted),1)
        self.assertEqual(len(list(self.vault.iterdir())),1)

    def test_unchanged_owner_generation_required_through_rename(self):
        self.prepare()
        previous=self.path('previous').read_bytes()
        self.source.reset_mock()
        for override in (dict(generation=None),dict(generation='f'*64),dict(adoption=None),
                         dict(read_plan=None),dict(read_plan=lambda deadline:b'other')):
            with self.assertRaises(self.p.Unconfirmed):
                self.prepare(True,**override)
        self.source.assert_not_called()
        raw=self.adoption.encode(self.plan)
        for changed in ('runtime','plan'):
            def read_plan(deadline):
                if list(self.vault.glob('.pending-*')):
                    if changed=='plan':
                        return raw+b' '
                    self.adoption.RUNTIME.read_bytes.return_value=b'next'
                return raw
            with self.assertRaises(self.p.Unconfirmed):
                self.prepare(True,read_plan=read_plan)
            self.adoption.RUNTIME.read_bytes.return_value=b'reviewed'
            self.assertEqual(list(self.vault.iterdir()),[self.path('previous')])
            self.assertEqual(self.path('previous').read_bytes(),previous)

    def test_stale_authority_manifest_or_directory_during_prepare(self):
        with tempfile.TemporaryDirectory() as spare:
            for change in ('authority','manifest','directory'):
                def guard(deadline):
                    if not list(self.vault.glob('.pending-*')):
                        return True
                    if change=='authority':
                        return False
                    if change=='directory':
                        self.a.boot_vault.return_value=Path(spare)
                    if change=='manifest':
                        self.a.protected.return_value=b'other'
                    return True
                with self.assertRaises(self.p.Unconfirmed):
                    self.prepare(authorize=guard)
                self.assertEqual(list(self.vault.iterdir()),[])
                self.assertEqual(list(Path(spare).iterdir()),[])
                self.a.protected.return_value=self.current
                self.a.boot_vault.return_value=self.vault

    def test_noreplace_and_stage_substitution(self):
        def intruder(deadline):
            if list(self.vault.glob('.pending-*')):
                self.path('previous').write_bytes(b'hold')
            return True
        with self.assertRaises(self.p.Unconfirmed):
            self.prepare(authorize=intruder)
        self.assertEqual(self.path('previous').read_bytes(),b'hold')
        self.path('previous').unlink()
        def change_temp(deadline):
            for p in self.vault.glob('.pending-*'):
                p.unlink()
                p.write_bytes(b'other')
            return True
        with self.assertRaises(self.p.Unconfirmed):
            self.prepare(authorize=change_temp)
        self.assertFalse(self.path('previous').exists())
        self.assertEqual([p.read_bytes() for p in self.vault.iterdir()],[b'other'])

    def test_busy_vault_and_timeout_no_write(self):
        fd=os.open(self.vault,os.O_RDONLY|os.O_DIRECTORY)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(self.p.Unconfirmed):
                self.prepare()
        finally:
            os.close(fd)
        with patch.object(self.p.time,'monotonic',side_effect=[1,92]):
            with self.assertRaises(self.p.Unconfirmed):
                self.prepare()
        self.source.assert_not_called()
        self.assertEqual(list(self.vault.iterdir()),[])

    def stage_owner(self):
        self.enrollment()
        a,p,tx=self.a,self.p,self.adoption
        work=tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        home=Path(work.name).resolve()
        tx.BASE=home/'transactions'
        tx.BASE.mkdir(mode=0o700)
        self.lock=tx.BASE/'lock'
        self.lock.touch(mode=0o600)
        self.invocation='e'*32
        service=('Id='+tx.UNIT+'\nLoadState=loaded\nActiveState=active\n'
                 'NeedDaemonReload=no\nInvocationID='+self.invocation+'\n').encode()
        tx.run=Mock(return_value=service)
        tx.write=tx.root_action=tx.service_owner=tx.publish=Mock(side_effect=AssertionError())
        p.pwd=Mock()
        account=p.pwd.getpwnam.return_value
        account.pw_name=self.items['previous'][0]['username']
        account.pw_uid=os.getuid() or 1234
        account.pw_dir=str(home)
        self.raw=tx.encode(self.plan)
        self.txn=a.sha(self.raw)
        self.stage=tx.user_dir(home)/self.txn/'plan.json'
        # mkdir(parents=True) applies mode only to the last directory.
        tx.user_dir(home).mkdir(mode=0o700,parents=True)
        self.stage.parent.mkdir(mode=0o700)
        self.stage.write_bytes(self.raw)
        self.stage.chmod(0o600)
        if os.getuid()==0:
            # Root-run suites must not chown a fixture to a real user.
            read=tx.own_file
            tx.own_file=lambda path,uid:read(path,os.getuid())
        a.protected=Mock(side_effect=lambda path:{a.MANIFEST:self.current,tx.RUNTIME:b'reviewed'}[path])
        p._transaction_directory=lambda path:path.lstat()
        stamp=p._lock_stamp
        def owned(st):
            if st is None:
                return stamp(st)
            meta=SimpleNamespace(st_uid=0,**{k:getattr(st,k) for k in
                                 ('st_mode','st_nlink','st_dev','st_ino','st_ctime_ns')})
            return stamp(meta)
        p._lock_stamp=owned

    def before(self,replace=False,**overrides):
        opts=dict(manifest_sha=self.a.sha(self.current),runtime_sha=self.a.sha(b'reviewed'),
                  invocation=self.invocation,authorize=self.authorize,
                  expected=self.digests if replace else {'previous':self.digests['previous']},
                  generation=self.txn if replace else None)
        return self.p.prepare_before_launch(self.a,self.adoption,**dict(opts,**overrides))

    def test_owner_preparation_joins_the_original_lock_and_leaves_launch_separate(self):
        self.stage_owner()
        with self.lock.open('rb') as rival:
            fcntl.flock(rival,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(self.p.Unconfirmed):
                self.before()
            self.authorize.assert_not_called()
            self.a.session.assert_not_called()
        with self.assertRaisesRegex(self.p.Unconfirmed,'BOOT_ROLLBACK_MISSING'):
            self.before(True)
        self.assertEqual(self.before()['created'],1)
        self.responses['ipv4']=result(code=1)
        with self.assertRaisesRegex(self.p.Unconfirmed,'BOOT_SOURCE_UNCONFIRMED'):
            self.before(True)
        self.responses['ipv4']=result(self.items['ipv4'][1])
        self.requested.clear()
        self.assertEqual(self.before(True),dict(state='boot_profiles_verified',created=1,
                                                reused=2,activated=False))
        self.assertEqual(self.requested,['ipv4'])
        self.a.session.reset_mock()
        trial_count=len(self.probes)
        self.assertEqual(self.before(True)['reused'],3)
        self.a.session.assert_not_called()
        self.assertEqual(len(self.probes),trial_count)
        self.assertEqual([p.name for p in self.adoption.BASE.iterdir()],['lock'])
        self.assertEqual(self.stage.read_bytes(),self.raw)
        self.adoption.root_action.assert_not_called()
        for call in self.adoption.run.call_args_list:
            self.assertEqual(call.args[0][:2],['/usr/bin/systemctl','show'])
            self.assertLessEqual(call.kwargs['timeout'],2)

    def test_changed_or_submitted_owner_transaction_never_replays(self):
        self.stage_owner()
        for change,reason in ((dict(invocation='b'*32),'BOOT_SERVICE_CHANGED'),
                              (dict(runtime_sha='d'*64),'RUNTIME_DRIFT'),
                              (dict(manifest_sha='f'*64),'REGISTRATION_DRIFT'),
                              (dict(authorize=lambda end:False),'BOOT_AUTHORITY_CHANGED')):
            with self.assertRaisesRegex(self.p.Unconfirmed,reason):
                self.before(**change)
        self.stage.write_bytes(self.raw+b' ')
        with self.assertRaisesRegex(self.p.Unconfirmed,'STAGE_DRIFT'):
            self.before(True)
        self.stage.write_bytes(self.raw)
        (self.adoption.BASE/self.txn).mkdir()
        with self.assertRaisesRegex(self.p.Unconfirmed,'BOOT_ALREADY_SUBMITTED'):
            self.before(True)
        self.assertFalse(self.probes)
        self.a.session.assert_not_called()
        self.assertEqual(list(self.vault.iterdir()),[])

    def test_lock_replaced_or_service_restarted_while_checking(self):
        self.stage_owner()
        def replace_lock(end):
            if self.probes and self.lock.exists():
                self.lock.rename(self.lock.with_name('previous'))
                self.lock.touch(mode=0o600)
            return True
        with self.assertRaisesRegex(self.p.Unconfirmed,'BOOT_LOCK_CHANGED'):
            self.before(authorize=replace_lock)
        def restart(end):
            if self.requested:
                self.adoption.run.return_value=self.adoption.run.return_value.replace(
                    self.invocation.encode(),b'f'*32)
            return True
        with self.assertRaisesRegex(self.p.Unconfirmed,'BOOT_SERVICE_CHANGED'):
            self.before(authorize=restart)
        self.assertFalse(self.encrypted)
        self.assertEqual(list(self.vault.iterdir()),[])

    def test_installed_preflight_rejects_drift_and_partial_replies_without_retry(self):
        self.stage_owner()
        tx,a,p=self.adoption,self.a,self.p
        tx.RUNTIME=tx.BASE.parent/'runtime.py'
        tx.RUNTIME.write_bytes(b'reviewed')
        a.protected.side_effect=lambda path:{a.MANIFEST:self.current,tx.RUNTIME:tx.RUNTIME.read_bytes()}[path]
        expected=dict(check='boot_profile_verified',activation='not_performed',headless_verified=False)
        reply=(json.dumps(expected)+'\n').encode()
        status=tx.run.return_value
        recorded=[]
        def preflight():
            return p.verify_before_restart(a,tx,manifest_sha=a.sha(self.current),runtime_sha=a.sha(b'reviewed'),
                                           expected=dict(previous=self.digests['previous']),
                                           invocation=self.invocation,authorize=self.authorize)
        with self.lock.open('rb') as other:
            fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(p.Unconfirmed):
                preflight()
            tx.run.assert_not_called()
        for change in ('authority','reply','extra','manifest','program','service','timeout','ok'):
            with self.subTest(change=change):
                recorded.clear()
                tx.RUNTIME.write_bytes(b'reviewed')
                self.current=a.canonical(self.items['previous'][0])
                self.authorize.side_effect=[True,change!='authority']
                def check(cmd,**kw):
                    if cmd[0]=='/usr/bin/systemctl':
                        self.assertEqual(cmd[1],'show')
                        if recorded and change=='service':
                            return status.replace(self.invocation.encode(),b'f'*32)
                        return status
                    self.assertEqual(cmd,['/usr/bin/python3','-I','-B',str(tx.RUNTIME),'check-boot'])
                    self.assertEqual(kw['data'],self.digests['previous'].encode())
                    self.assertTrue(0<kw['timeout']<=50)
                    recorded.append(True)
                    if change=='timeout':
                        raise TimeoutError('private')
                    if change=='manifest':
                        self.current=b'other'
                    if change=='program':
                        tx.RUNTIME.write_bytes(b'other')
                    return {'reply':reply[:-1],'extra':reply+reply}.get(change,reply)
                tx.run.side_effect=check
                if change=='ok':
                    self.assertEqual(preflight(),expected)
                else:
                    with self.assertRaises(p.Unconfirmed) as error:
                        preflight()
                    self.assertNotIn('private',str(error.exception))
                self.assertEqual(recorded,[True])
                tx.root_action.assert_not_called()
                a.session.assert_not_called()
                self.assertFalse(list(self.vault.iterdir()))

    def image_window(self):
        """Pin a real temporary directory and programs, with no installed paths."""
        self.stage_owner()
        a,tx,p=self.a,self.adoption,self.p
        self.installer=module('installer','scripts/activate_linux_node.py')
        root=tx.BASE.parent
        tx.RUNTIME=self.installer.RUNTIME=root/'runtime.py'
        self.image=tx.RUNTIME
        self.old=builder.ADAPTER.read_bytes()
        self.new=builder.candidate(self.old,builder.sha(self.old))
        self.image.write_bytes(self.old)
        self.image.chmod(0o644)
        self.identity=self.image.stat().st_ino
        self.installer.MANIFEST=tx.MANIFEST=a.MANIFEST=root/'selection'
        a.MANIFEST.write_bytes(self.current)
        a.BOOT_VAULT=self.vault=root/'boot-profiles'
        a.boot_vault.return_value=self.vault
        a.protected.side_effect=lambda path:path.read_bytes()
        self.installer.load_runtime=Mock(return_value=a)
        self.options=dict(original=self.old,original_sha=a.sha(self.old),target_sha=a.sha(self.new),
                          invocation=self.invocation,manifest_sha=a.sha(self.current),
                          authorize=self.authorize,expected=dict(previous=self.digests['previous']))
        self.commands=[]
        self.reply=(json.dumps(dict(check='boot_profile_verified',activation='not_performed',
                                   headless_verified=False))+'\n').encode()
        def run(cmd,**kw):
            if cmd[0]=='/usr/bin/systemctl':
                self.assertEqual(cmd[1],'show')
                return tx.run.return_value
            self.assertEqual(cmd,['/usr/bin/python3','-I','-B',str(self.image),'check-boot'])
            self.assertEqual(kw['data'],self.digests['previous'].encode())
            self.assertTrue(0<kw['timeout']<=50)
            self.commands.append('check-boot')
            self.assertEqual(self.image.read_bytes(),self.new)
            self.assertEqual(self.slot().read_bytes(),self.old)
            self.assertEqual(self.saved().read_bytes(),self.old)
            with self.lock.open('rb') as other,self.assertRaises(BlockingIOError):
                fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
            return self.probe()
        tx.run.side_effect=run
        self.probe=Mock(return_value=self.reply)
        if sys.platform!='linux':
            # Emulate only in this disposable directory on the Mac.
            def exchange(fd,source,target):
                def rename(x,y):
                    os.rename(x,y,src_dir_fd=fd,dst_dir_fd=fd)
                rename(source,'temporary')
                rename(target,source)
                rename('temporary',target)
            p._exchange=exchange
        self.exchange=p._exchange=Mock(wraps=p._exchange)

    def slot(self):
        slot,=self.image.parent.glob('.boot-*.swap')
        return slot

    def saved(self):
        saved,=self.adoption.BASE.glob('boot-*.original')
        return saved

    def install(self,**changes):
        return builder.install_reviewed(self.installer,self.adoption,self.p,**dict(self.options,**changes))

    def setup_combined(self):
        self.image_window()
        self.owner=module('boot_owner','scripts/lib/linux_boot_owner.py')
        self.manager=module('linux_boot','scripts/maintain_linux_boot.py')
        self.network=module('network','scripts/rotation_home_probe.py')
        a,tx=self.a,self.adoption
        raw=a.canonical(dict(self.plan,runtime_sha=a.sha(self.old),profiles=dict(self.regs,ipv4=json.loads(self.current))))
        self.approved=tx.BASE/a.sha(raw)
        self.approved.mkdir(mode=0o700)
        for name,value in [('status',b'confirmed-ipv4'),('plan.json',raw),('ipv4.json',self.current)]:
            path=self.approved/name
            path.write_bytes(value)
            path.chmod(0o600)
        self.network.active_service=Mock(return_value=self.invocation)
        self.network.service_components=lambda:[['unit','8'*64],['program',a.sha(tx.RUNTIME.read_bytes())]]
        self.receipt=dict(invocation=self.invocation,original_sha=a.sha(self.old),target_sha=a.sha(self.new),
            normal_service=self.network.service_digest(self.network.service_components()),
            generation=a.sha(self.plan['addresses'][0].encode()),transaction=a.sha(raw),revision='7'*64,
            manifest_sha=a.sha(self.current),family='ipv4',management='c'*64,publication='b'*64,
            binding=1,helpers='3'*64)
        tx.check_profile=Mock(return_value=self.digests['previous'])
        self.history=[]
        self.allow=Mock(return_value=True)
        self.manager.inspect=lambda *_:self.read_enrollment()
        def publication(registry,route,before,direction,files):
            self.assertEqual(before,self.read_enrollment())
            targets=('rotation_home_probe.py','rotation_home_protocol.py')
            self.receipt.update(binding=2 if direction=='upgraded' else 1,publication='d'*64,
                helpers=self.manager.digest({k:a.sha(files[k].encode()) for k in targets}))
        self.publish_fixture=self.manager.publish=Mock(side_effect=publication)

    def read_enrollment(self):
        image='original' if self.image.read_bytes()==self.old else 'upgraded'
        return dict(self.receipt,program=image,next_step=self.manager.ACTIONS[image,self.receipt['binding']])

    def authenticated(self,request,action):
        self.history.append(action)
        return self.owner.system_step(request,action,installer=self.installer,adoption=self.adoption,
            runtime=self.a,builder=builder,publisher=self.p,probe=self.network,authorize=self.allow)

    def combined(self,direction='upgraded',**kw):
        opts=dict(receipt=self.manager.digest(self.read_enrollment()),direction=direction,
                  authorize=lambda *_:True,authenticated=self.authenticated)
        return self.manager.owner_maintenance(None,None,**dict(opts,**kw))

    def test_one_owner_session_recovers_missing_replies_without_repeating_writes(self):
        self.setup_combined()
        def lost_system(request,action):
            self.authenticated(request,action)
            raise TimeoutError()
        with self.assertRaisesRegex(self.manager.Unconfirmed,'inspect_system_before_retry'):
            self.combined(authenticated=lost_system)
        self.assertEqual(self.history,['install'])
        self.assertEqual(self.exchange.call_count,1)
        self.publish_fixture.assert_not_called()
        self.assertEqual(self.read_enrollment()['next_step'],'check_before_rebind')
        marker=self.approved/'boot-route.json'
        saved=marker.read_bytes()
        self.assertEqual(set(json.loads(saved)),{'window','expected'})
        self.assertEqual(stat.S_IMODE(marker.stat().st_mode),0o600)
        self.assertNotIn(self.current,saved)
        self.a.session=Mock(side_effect=AssertionError('no session lookup during reconciliation'))
        complete=self.publish_fixture.side_effect
        def lost_publish(*args):
            complete(*args)
            raise TimeoutError()
        self.publish_fixture.side_effect=lost_publish
        with self.assertRaisesRegex(self.manager.Unconfirmed,'check_publication_before_retry'):
            self.combined()
        self.publish_fixture.side_effect=complete
        result=self.combined()
        self.assertEqual(result,dict(state='boot_files_and_binding_verified',program='upgraded',
            system_step='verify',publication_changed=False,activation='not_performed',headless_verified=False))
        self.assertEqual(self.history,['install','verify','verify'])
        self.assertEqual(self.publish_fixture.call_count,1)
        self.assertEqual(self.exchange.call_count,1)
        self.assertEqual(self.combined('restored')['program'],'original')
        self.assertEqual(self.exchange.call_count,2)
        self.assertEqual(self.image.read_bytes(),self.old)
        self.assertEqual(self.publish_fixture.call_count,2)
        self.assertEqual(marker.read_bytes(),saved)
        self.assertEqual(self.adoption.check_profile.call_count,1)
        self.assertFalse(self.combined('restored')['publication_changed'])
        self.assertEqual(self.exchange.call_count,2)
        self.assertEqual(self.publish_fixture.call_count,2)

    def test_owner_checks_stage_lock_and_authority_before_touching_an_original(self):
        self.setup_combined()
        self.allow.return_value=False
        with self.assertRaisesRegex(self.owner.Stop,'AUTHORITY'):
            self.authenticated(self.read_enrollment(),'install')
        self.allow.return_value=True
        with self.lock.open('rb') as held:
            fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.authenticated(self.read_enrollment(),'install')
        with self.assertRaisesRegex(self.manager.Unconfirmed,'window_changed'):
            self.combined(receipt='f'*64)
        with self.assertRaisesRegex(self.manager.Unconfirmed,'owner_required'):
            self.combined(authorize=lambda *_:False)
        self.reject_trial.return_value=result(b'bad',code=0)
        with self.assertRaisesRegex(self.p._Refused,'BINDING'):
            self.authenticated(self.read_enrollment(),'install')
        (self.approved/'status').write_bytes(b'armed')
        with self.assertRaisesRegex(self.owner.Stop,'STAGE_CHANGED'):
            self.authenticated(self.read_enrollment(),'install')
        self.assertFalse((self.approved/'boot-route.json').exists())
        self.adoption.check_profile.assert_not_called()
        self.exchange.assert_not_called()
        self.publish_fixture.assert_not_called()

    def test_recheck_cannot_prepare_or_switch_even_if_the_source_became_original(self):
        self.setup_combined()
        with self.assertRaisesRegex(self.p.Unconfirmed,'BOOT_SUCCESSOR_REQUIRED'):
            builder.recheck_reviewed(self.installer,self.adoption,self.p,**self.options)
        self.exchange.assert_not_called()
        self.assertFalse(self.vault.exists())
        self.combined()
        self.slot().write_bytes(b'changed')
        with self.assertRaisesRegex(self.manager.Unconfirmed,'inspect_system_before_retry'):
            self.combined()
        self.assertEqual(self.exchange.call_count,1)
        self.assertEqual(self.publish_fixture.call_count,1)

    def test_wrong_original_receipt_or_late_service_change_blocks_patrol(self):
        self.setup_combined()
        def changed(request,action):
            result=self.authenticated(request,action)
            self.receipt['invocation']='0'*32
            return result
        with self.assertRaisesRegex(self.manager.Unconfirmed,'window_changed'):
            self.combined(authenticated=changed)
        self.receipt['invocation']=self.invocation
        self.receipt['management']='9'*64
        with self.assertRaisesRegex(self.owner.Stop,'APPROVAL_CHANGED'):
            self.authenticated(self.read_enrollment(),'verify')
        (self.approved/'boot-route.json').unlink()
        with self.assertRaisesRegex(self.owner.Stop,'ORIGINAL_RECEIPT_REQUIRED'):
            self.authenticated(self.read_enrollment(),'restore')
        self.publish_fixture.assert_not_called()
        self.assertEqual(self.exchange.call_count,1)
        self.assertEqual(self.adoption.check_profile.call_count,1)

    def test_install_and_readback_share_one_lock_and_reopen_does_not_republish(self):
        self.image_window()
        answer=dict(state='boot_program_verified',check='boot_profile_verified',
                    activation='not_performed',headless_verified=False,resumed=False)
        self.assertEqual(self.install(),answer)
        self.assertEqual(self.slot().stat().st_ino,self.identity)
        self.assertEqual(stat.S_IMODE(self.saved().stat().st_mode),0o600)
        self.assertEqual(stat.S_IMODE(self.vault.stat().st_mode),0o700)
        self.assertEqual(stat.S_IMODE(self.image.stat().st_mode),0o644)
        self.assertEqual(self.image.read_bytes(),self.new)
        self.assertEqual(self.install(),dict(answer,resumed=True))
        self.assertEqual(self.commands,['check-boot','check-boot'])
        self.assertEqual(self.requested,['previous'])
        self.assertEqual(self.exchange.call_count,1)
        self.assertEqual(self.a.MANIFEST.read_bytes(),self.current)
        self.adoption.root_action.assert_not_called()

    def test_failed_check_restores_exact_original_once_and_retains_both_files(self):
        self.image_window()
        self.probe.return_value=self.reply+b'extra'
        with self.assertRaisesRegex(self.p.Unconfirmed,'^BOOT_CHECK_FAILED_ORIGINAL_RESTORED$'):
            self.install()
        self.assertEqual(self.image.stat().st_ino,self.identity)
        self.assertEqual(self.image.read_bytes(),self.old)
        self.assertEqual(self.slot().read_bytes(),self.new)
        self.assertEqual(self.saved().read_bytes(),self.old)
        with self.assertRaisesRegex(self.p.Unconfirmed,'^BOOT_EXCHANGE_PENDING$'):
            self.install()
        self.assertEqual(self.commands,['check-boot'])
        self.assertEqual(self.exchange.call_count,2)
        self.adoption.root_action.assert_not_called()

    def test_interrupted_check_reopens_without_keyring_or_second_switch(self):
        self.image_window()
        self.probe.side_effect=KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.install()
        self.a.session.side_effect=AssertionError('must not reopen session')
        self.probe.side_effect=TimeoutError('private')
        with self.assertRaisesRegex(self.p.Unconfirmed,'^BOOT_PREVIOUS_SWITCH_UNCONFIRMED$'):
            self.install()
        self.probe.side_effect=None
        self.assertTrue(self.install()['resumed'])
        self.assertEqual(self.exchange.call_count,1)
        self.assertEqual(self.image.read_bytes(),self.new)
        self.assertEqual(self.requested,['previous'])
        self.adoption.root_action.assert_not_called()

    def test_install_refuses_lock_wrong_approval_program_or_original(self):
        self.image_window()
        with self.lock.open('rb') as other:
            fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(self.p.Unconfirmed):
                self.install()
        with self.assertRaisesRegex(ValueError,'TARGET_CHANGED'):
            self.install(target_sha='0'*64)
        with self.assertRaisesRegex(self.p.Unconfirmed,'BOOT_AUTHORITY_CHANGED'):
            self.install(authorize=lambda deadline:False)
        self.image.chmod(0o666)
        with self.assertRaises(self.p.Unconfirmed):
            self.install()
        self.image.chmod(0o644)
        link=self.image.parent/'alias'
        os.link(self.image,link)
        with self.assertRaises(self.p.Unconfirmed):
            self.install()
        self.assertFalse(self.commands or self.requested or self.exchange.called)
        self.assertEqual(set(self.adoption.BASE.iterdir()),{self.lock})
        self.assertFalse(self.vault.exists())

    def test_preparation_failure_keeps_the_backup_and_never_overwrites_a_collision(self):
        self.image_window()
        self.responses['previous']=result(code=1)
        with self.assertRaisesRegex(self.p.Unconfirmed,'BOOT_SOURCE_UNCONFIRMED'):
            self.install()
        self.assertEqual(self.image.stat().st_ino,self.identity)
        self.saved().write_bytes(b'other')
        self.responses['previous']=result(self.items['previous'][1])
        with self.assertRaises(self.p.Unconfirmed):
            self.install()
        self.assertEqual(self.saved().read_bytes(),b'other')
        self.assertEqual(self.requested,['previous'])
        self.exchange.assert_not_called()

    def test_unfinished_or_armed_rotations_block_even_without_a_lock_owner(self):
        self.image_window()
        folder=self.adoption.BASE/('a'*64)
        folder.mkdir(mode=0o700)
        for state in (b'armed',b'awaiting-ipv4',b'awaiting-ipv6',b'prepared',b'confirmed-wrong',b''):
            (folder/'status').write_bytes(state)
            (folder/'status').chmod(0o600)
            with self.assertRaisesRegex(self.p.Unconfirmed,'BOOT_UNFINISHED_ROTATION'):
                self.install()
        self.assertFalse(self.requested)
        self.assertEqual(self.image.stat().st_ino,self.identity)
        self.assertFalse(self.vault.exists())
        self.assertEqual(set(self.adoption.BASE.iterdir()),{self.lock,folder})
        for state in (b'confirmed-ipv6',b'confirmed-ipv4',b'restored'):
            (folder/'status').write_bytes(state)
            self.assertEqual(self.install()['state'],'boot_program_verified')
        self.assertEqual(self.exchange.call_count,1)

    def test_restore_requires_original_guard_and_never_restarts_or_republishes(self):
        self.image_window()
        def restore(**overrides):
            return builder.restore_reviewed(self.installer,self.adoption,self.p,
                                           **dict(self.options,**overrides))
        with self.assertRaises(self.p.Unconfirmed):
            restore()
        self.assertFalse(self.vault.exists() or self.exchange.called)
        self.install()
        self.a.boot_read=Mock(side_effect=AssertionError('no profile access'))
        with self.assertRaisesRegex(self.p.Unconfirmed,'BOOT_AUTHORITY_CHANGED'):
            restore(authorize=lambda deadline:False)
        with self.assertRaises(self.p.Unconfirmed):
            restore(invocation='f'*32)
        self.assertEqual(self.image.read_bytes(),self.new)
        self.assertEqual(restore(),dict(state='boot_original_verified',restored=True,
                                        activation='not_performed',headless_verified=False))
        self.assertFalse(restore()['restored'])
        self.assertEqual(self.image.stat().st_ino,self.identity)
        self.assertEqual(self.slot().read_bytes(),self.new)
        self.assertEqual(self.saved().read_bytes(),self.old)
        self.assertEqual(self.commands,['check-boot'])
        self.assertEqual(self.exchange.call_count,2)
        self.adoption.root_action.assert_not_called()

    def test_failure_does_not_undo_a_concurrent_service_or_program_change(self):
        self.image_window()
        def changed():
            self.adoption.run.return_value=self.adoption.run.return_value.replace(
                self.invocation.encode(),b'1'*32)
            raise TimeoutError('private')
        self.probe.side_effect=changed
        with self.assertRaisesRegex(self.p.Unconfirmed,'^BOOT_ROLLBACK_UNCONFIRMED$'):
            self.install()
        self.assertEqual(self.image.read_bytes(),self.new)
        self.assertEqual(self.slot().read_bytes(),self.old)
        self.exchange.assert_called_once()

    def test_even_an_identical_new_inode_prevents_automatic_rollback(self):
        self.image_window()
        def replace():
            other=self.image.with_suffix('.new')
            other.write_bytes(self.new)
            other.chmod(0o644)
            self.other=other.stat().st_ino
            other.replace(self.image)
            return self.reply
        self.probe.side_effect=replace
        with self.assertRaisesRegex(self.p.Unconfirmed,'^BOOT_ROLLBACK_UNCONFIRMED$'):
            self.install()
        self.assertEqual(self.image.stat().st_ino,self.other)
        self.assertEqual(self.slot().stat().st_ino,self.identity)
        self.exchange.assert_called_once()

    def test_replaced_backup_never_authorizes_rollback(self):
        self.image_window()
        def damage():
            self.saved().write_bytes(b'unrelated')
            return b'partial'
        self.probe.side_effect=damage
        with self.assertRaisesRegex(self.p.Unconfirmed,'^BOOT_ROLLBACK_UNCONFIRMED$'):
            self.install()
        self.assertEqual(self.saved().read_bytes(),b'unrelated')
        self.assertEqual(self.image.read_bytes(),self.new)
        self.assertEqual(self.slot().stat().st_ino,self.identity)
        self.exchange.assert_called_once()

    def test_profile_change_during_check_restores_the_previous_program(self):
        self.image_window()
        def change():
            self.path('previous').write_bytes(b'changed')
            return self.reply
        self.probe.side_effect=change
        with self.assertRaisesRegex(self.p.Unconfirmed,'^BOOT_CHECK_FAILED_ORIGINAL_RESTORED$'):
            self.install()
        self.assertEqual(self.image.stat().st_ino,self.identity)
        self.assertEqual(self.image.read_bytes(),self.old)
        self.assertEqual(self.path('previous').read_bytes(),b'changed')
        self.assertEqual(self.exchange.call_count,2)

    def test_missing_exchange_primitive_never_falls_back_to_file_replacement(self):
        self.image_window()
        self.exchange.side_effect=OSError('private')
        with self.assertRaisesRegex(self.p.Unconfirmed,'^BOOT_EXCHANGE_UNCONFIRMED$'):
            self.install()
        self.assertEqual(self.image.stat().st_ino,self.identity)
        self.assertEqual(self.slot().read_bytes(),self.new)
        self.assertEqual(self.commands,[])
        self.adoption.root_action.assert_not_called()

    def test_reviewed_enrollment_then_successor_only_replacement(self):
        a,tx=self.a,self.adoption
        from test_home_linux_adoption import source, OLD, NEW
        self.plan.update(addresses=NEW,management=OLD)
        for key,address in zip(('ipv4','ipv6'),NEW):
            profile=tx.routed_profile(source(),address,OLD['addresses']+NEW,OLD['device'])
            digest=a.sha(a.canonical(profile))
            self.regs[key].update(config_sha256=digest,profile='home-'+digest[:24])
            self.items[key]=self.regs[key],a.canonical(profile)
            self.digests[key]=a.sha(a.canonical(Helper().adapt_config(profile,'auto')))
        self.stage_owner()
        installer=module('installer','scripts/activate_linux_node.py')
        original=builder.ADAPTER.read_bytes()
        candidate=builder.candidate(original,builder.sha(original))
        tx.RUNTIME=installer.RUNTIME=tx.BASE.parent/'runtime.py'
        tx.RUNTIME.write_bytes(original)
        a.protected=Mock(side_effect=lambda path:{a.MANIFEST:self.current,tx.RUNTIME:tx.RUNTIME.read_bytes()}[path])
        accept=installer.load_runtime
        def load(program):
            self.assertEqual(program,candidate)
            loaded=accept(program)
            for key in ('protected','boot_vault','boot_read','os','load_helper','session',
                        'keyring_status','run','boot_codec'):
                setattr(loaded,key,getattr(a,key))
            return loaded
        installer.load_runtime=Mock(side_effect=load)
        options=dict(original=original,original_sha=builder.sha(original),
                     target_sha=builder.sha(candidate),invocation=self.invocation,
                     manifest_sha=a.sha(self.current),authorize=self.authorize,
                     expected={'previous':self.digests['previous']})
        def execute(**updates):
            return builder.prepare_reviewed(installer,tx,self.p,**dict(options,**updates))
        for args in (dict(original=original+b' '),dict(target_sha='7'*64)):
            with self.assertRaises(ValueError):
                execute(**args)
        installer.load_runtime.assert_not_called()
        self.assertEqual(execute()['created'],1)
        raw=tx.encode(dict(self.plan,runtime_sha=options['target_sha']))
        generation=a.sha(raw)
        path=self.stage.parents[1]/generation/'plan.json'
        path.parent.mkdir(mode=0o700)
        path.write_bytes(raw)
        path.chmod(0o600)
        self.requested.clear()
        with self.assertRaisesRegex(self.p.Unconfirmed,'RUNTIME_DRIFT'):
            execute(generation=generation,expected=self.digests)
        ready=dict(options)
        with self.assertRaisesRegex(self.p.Unconfirmed,'RUNTIME_DRIFT'):
            builder.verify_reviewed(installer,tx,self.p,**ready)
        tx.RUNTIME.write_bytes(candidate)
        calls=[]
        def run_installed(cmd,**kw):
            if cmd[0]=='/usr/bin/systemctl':
                return tx.run.return_value
            self.assertEqual(cmd,['/usr/bin/python3','-I','-B',str(tx.RUNTIME),'check-boot'])
            selected=load(tx.RUNTIME.read_bytes())
            selected.resource=Mock()
            selected.sys=SimpleNamespace(platform='linux',argv=[str(tx.RUNTIME),cmd[-1]],stderr=io.StringIO())
            selected.sys.stdin=SimpleNamespace(isatty=lambda:False,buffer=io.BytesIO(kw['data']))
            selected.session=selected.store=selected.serve=Mock(side_effect=AssertionError())
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(selected.main(),0)
            selected.session.assert_not_called()
            calls.append(cmd[-1])
            return out.getvalue().encode()
        tx.run.side_effect=run_installed
        self.assertEqual(builder.verify_reviewed(installer,tx,self.p,**ready),
                         dict(check='boot_profile_verified',activation='not_performed',headless_verified=False))
        self.assertEqual(calls,['check-boot'])
        tx.run.side_effect=None
        with self.assertRaisesRegex(self.p.Unconfirmed,'RUNTIME_DRIFT'):
            execute()
        self.assertEqual(self.requested,[])
        proof=execute(generation=generation,expected=self.digests)
        self.assertEqual(proof,dict(state='boot_profiles_verified',created=2,reused=1,activated=False))
        self.assertEqual(self.requested,['ipv6','ipv4'])
        self.assertTrue(tx.check_boot_set(a,self.items['previous'][0],self.regs,self.digests))
        tx.root_action.assert_not_called()
        self.simulate_adoption(path,raw)

    def simulate_adoption(self,path,raw):
        """Only temporary registration files. No service manager, network, credential or clock wait."""
        tx=module('isolated_switch','scripts/adopt_home_linux_node.py')
        a=self.a
        tx.RUNTIME=self.adoption.RUNTIME
        tx.runtime=lambda:a
        tx.MANIFEST=a.MANIFEST=path.parent/'selection'
        a.protected=lambda item:item.read_bytes()
        tx.pwd=Mock()
        tx.pwd.getpwnam.return_value=Mock(pw_uid=os.getuid(),pw_dir=str(path.parent))
        tx.time=Mock(wraps=tx.time)
        tx.time.sleep=Mock()
        tx.production_route=Mock()
        plan=json.loads(raw)
        accepted=path.parent/'reply'/'accepted'
        accepted.parent.mkdir(mode=0o700)
        def publish(reg,folder,name,value):
            if name=='challenge':
                self.assertEqual(folder,accepted.parent)
                tx.write(accepted,value)
        tx.publish=publish
        def owner(reg,source,action,arg):
            if action=='inspect-link':
                return tx.encode(plan['management'])
            self.assertEqual(action,'verify-egress')
            if started[-1]!=working:
                raise tx.Refused('FIXTURE_EGRESS')
        def manager(args,**kwargs):
            if args[0]=='/usr/bin/systemd-run':
                self.assertEqual((state/'status').read_bytes(),b'armed')
                self.assertFalse(started)
                return b''
            self.assertEqual(args[0],'/usr/bin/systemctl')
            self.assertIn(args[1],('is-active','restart'))
            self.assertEqual(args[2:], [tx.UNIT])
            if args[1]=='restart':
                reg=json.loads(tx.MANIFEST.read_bytes())
                key,=[k for k,(item,_) in self.items.items() if item==reg]
                with patch.object(a,'session',side_effect=AssertionError('login during boot')):
                    self.assertEqual(a.sha(a.boot_check(reg)),self.digests[key])
                started.append(key)
            return b''
        tx.run=manager
        tx.service_owner=owner
        for working,order in (('ipv6',['ipv6']),('ipv4',['ipv6','ipv4']),
                              ('previous',['ipv6','ipv4','previous'])):
            started=[]
            state=path.parent/working/path.parent.name
            state.mkdir(parents=True)
            tx.MANIFEST.write_bytes(self.current)
            accepted.unlink(missing_ok=True)
            if working=='previous':
                with self.assertRaisesRegex(tx.Refused,'FIXTURE_EGRESS'):
                    tx.apply(state,plan,path.parent,b'fixture')
                self.assertEqual((state/'status').read_text(),'restored')
            else:
                tx.apply(state,plan,path.parent,b'fixture')
                self.assertEqual((state/'status').read_text(),'confirmed-'+working)
            self.assertEqual(started,order)
            self.assertEqual(json.loads(tx.MANIFEST.read_bytes()),self.items[working][0])
