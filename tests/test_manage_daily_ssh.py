"""Fixture-only checks for ordinary SSH role selection, guarded pin use and CAS."""
import contextlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import manage_daily_ssh as daily
from lib import backup_mac_adoption as mac


class DailyRoles(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.ssh=self.root/'mac config'
        self.approved=self.root/'trusted ssh.conf'
        self.pins=self.root/'known hosts'
        # Generate only disposable host material. Fake identity references are never opened.
        key=self.root/'fixture'
        subprocess.run(['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-f',str(key)],check=True)
        pub=key.with_suffix('.pub').read_text().split()
        self.write(self.pins,('lab-root-verified '+pub[0]+' '+pub[1]+'\n').encode())
        common=f'''    User fixture
    HostKeyAlias lab-root-verified
    UserKnownHostsFile "{self.pins}"
    HostKeyAlgorithms ssh-ed25519
    IdentitiesOnly yes
    StrictHostKeyChecking yes
    IdentityFile /fixture/identity
'''
        self.write(self.approved,('Host lab-linux-backup\n    HostName 127.0.0.1\n    Port 2200\n'+common+
                '    ClearAllForwardings yes\n    ControlMaster no\n    ControlPath none\n    ProxyCommand /usr/bin/ssh -F none -p 22 -W %h:%p fixture.invalid\n').encode())
        self.before=('# BEGIN fixture TAILSCALE\nHost lab-linux\n    HostName 100.64.0.8\n'+common+
               '# END fixture TAILSCALE\nHost *\nInclude "'+str(self.approved)+'"\nHost other\n    User preexisting\n').encode()
        self.write(self.ssh,self.before)
        self.stack=contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        def mock(obj,key,**kw):
            return self.stack.enter_context(patch.object(obj,key,**kw))
        self.mock=mock
        mock(daily.reg,'default_root',return_value=self.root)
        mock(daily.reg,'current_backup_config',return_value=str(self.approved))
        mock(daily,'mesh_binary',return_value='/fixture/tailscale')
        mock(mac,'_paths',return_value={'ssh':self.ssh})
        mock(daily.reg,'_load',return_value=({},'a'*64))
        mock(daily.reg,'approved_backup',return_value=(None,None,{'assets':{'ssh_config':{'path':str(self.approved)}}},{},{}))
        mock(daily.reg,'matches_backup',return_value=True)
        run=subprocess.run
        def wrapped(command,*args,**kwargs):
            if command[0]=='/fixture/tailscale':
                return subprocess.CompletedProcess(command,0,json.dumps({'BackendState':'Running','Peer':{'id':
                    {'HostName':'lab-root','TailscaleIPs':['100.64.0.8']}}}).encode(),b'')
            return run(command,*args,**kwargs)
        mock(subprocess,'run',side_effect=wrapped)

    def write(self,path,data):
        path.write_bytes(data)
        path.chmod(0o600)

    def adopt(self):
        preview=daily.operate('preview')
        self.assertEqual(preview['status'],'ready')
        self.assertEqual(self.ssh.read_bytes(),self.before)
        return daily.operate('apply',preview['expected'])['receipt']

    def test_apply_verified_idempotent_then_safe_rollback(self):
        receipt=self.adopt()
        daily.verify_primary(self.ssh,self.approved)
        self.assertEqual(daily.effective(self.ssh,'other')['user'],['preexisting'])
        preview=daily.operate('preview')
        self.assertEqual(daily.operate('apply',preview['expected'])['status'],'current')
        self.assertEqual(daily.operate('rollback',receipt)['status'],'rolled_back')
        self.assertEqual(self.ssh.read_bytes(),self.before)
        self.assertEqual(daily.operate('rollback',receipt)['status'],'rolled_back')

    def test_proxy_exact_argument_vector_and_reject_stale(self):
        runner=self.mock(os,'execv')
        daily.proxy(daily.reg.digest(self.approved.read_bytes()))
        args=runner.call_args.args[1]
        self.assertEqual(args[-2:],[ '127.0.0.1:2200','fixture.invalid'])
        with self.assertRaisesRegex(ValueError,'GENERATION_STALE'):
            daily.proxy('0'*64)
        self.assertEqual(runner.call_count,1)

    def test_rotate_projected_block_reusing_verified_guard(self):
        self.adopt()
        new=self.root/'second generation'
        self.write(new,self.approved.read_bytes().replace(b'fixture.invalid',b'next-fixture.invalid'))
        before=self.ssh.read_bytes()
        changed=daily.rotate_projection(before,self.approved,new)
        self.write(self.ssh,mac._include(changed,self.approved,new))
        daily.verify_primary(self.ssh,new)
        with self.assertRaisesRegex(ValueError,'PRIMARY_DRIFT'):
            daily.rotate_projection(self.ssh.read_bytes(),self.approved,new)

    def test_reject_inherited_duplicate_identity_and_stale_restore(self):
        receipt=self.adopt()
        self.write(self.ssh,self.ssh.read_bytes()+b'Host lab-linux-backup\n IdentityFile /fixture/extra\n')
        with self.assertRaisesRegex(ValueError,'MESH_EFFECTIVE_DRIFT'):
            daily.verify_primary(self.ssh,self.approved)
        with self.assertRaisesRegex(ValueError,'ROLLBACK_DRIFT'):
            daily.operate('rollback',receipt)

    def test_cursor_and_client_forwards_survive_rotation_and_rollback(self):
        # These mirror the owned client block's directives without real identities or network identifiers.
        extras=('    IdentityAgent none\n    UseKeychain yes\n    PubkeyAuthentication yes\n'
                '    PasswordAuthentication no\n    KbdInteractiveAuthentication no\n    ForwardAgent no\n'
                '    Port 22\n')
        self.before=self.before.replace(b'# END fixture TAILSCALE',(extras+'# END fixture TAILSCALE').encode())
        begin=self.before.index(b'Host lab-linux\n')
        end=self.before.index(b'# END fixture TAILSCALE')
        cursor=self.before[begin:end].replace(b'Host lab-linux\n',b'Host lab-linux-cursor\n')
        self.before+=('# BEGIN '+daily.CURSOR_BLOCK+'\n').encode()+cursor+(
            '    ConnectTimeout 30\n    ServerAliveInterval 15\n    ServerAliveCountMax 4\n'
            '    Compression yes\n    ControlMaster auto\n    ControlPath /fixture/socket-%C\n'
            '    ControlPersist 30m\n# END '+daily.CURSOR_BLOCK+'\n').encode()
        self.write(self.ssh,self.before)
        receipt=self.adopt()
        after=self.ssh.read_bytes()
        for host in (daily.PRIMARY,daily.CURSOR):
            config=daily.effective(self.ssh,host)
            self.assertEqual(config['clearallforwardings'],['no'])
            self.assertFalse(any(key in config for key in daily.FORWARD_KEYS))
            self.assertFalse(config.get('controlpath'))
            self.assertEqual(config['controlmaster'],['false'])
            cli=subprocess.run(['/usr/bin/ssh','-G','-F',str(self.ssh),'-D','127.0.0.1:15004',host],
                               capture_output=True,check=True)
            self.assertIn(b'15004',cli.stdout)
        for host in (daily.MESH,daily.BACKUP):
            self.assertTrue(daily.effective(self.ssh,host)['proxycommand'][0].startswith('/fixture/tailscale nc'))
        self.assertEqual(daily.effective(self.approved,daily.BACKUP)['clearallforwardings'],['yes'])
        next_release=self.root/'next role candidate'
        self.write(next_release,self.approved.read_bytes().replace(b'fixture.invalid',b'new.invalid'))
        changed=daily.rotate_projection(after,self.approved,next_release)
        self.write(self.ssh,mac._include(changed,self.approved,next_release))
        daily.verify_primary(self.ssh,next_release)
        # Reverse the rotation before exercising role rollback's exact preimage check.
        reverse=daily.rotate_projection(self.ssh.read_bytes(),next_release,self.approved)
        self.write(self.ssh,mac._include(reverse,next_release,self.approved))
        self.assertEqual(daily.operate('rollback',receipt)['status'],'rolled_back')
        self.assertEqual(self.ssh.read_bytes(),self.before)

    def test_unowned_cursor_and_configured_forward_fail_preflight(self):
        self.write(self.ssh,self.before+b'Host lab-linux-cursor\n    User unrelated\n')
        with self.assertRaisesRegex(ValueError,'UNOWNED_CURSOR'):
            daily.operate('preview')
        self.write(self.ssh,self.before.replace(b'# END fixture TAILSCALE',b'    LocalForward 3000 localhost:22\n# END fixture TAILSCALE'))
        with self.assertRaisesRegex(ValueError,'LEGACY_FORWARDING'):
            daily.operate('preview')

    def test_mesh_budget_adopts_from_registered_release_and_rotates_without_losing_original(self):
        self.before = self.before.replace(b'Host lab-linux\n', b'Host lab-linux\n    ConnectTimeout 5\n')
        self.write(self.ssh, self.before)
        self.write(self.approved, self.approved.read_bytes().replace(b'Host lab-linux-backup\n',
                   b'Host lab-linux-backup\n    ConnectTimeout 20\n'))
        self.adopt()
        configured = self.ssh.read_bytes()
        managed = configured.replace((daily.MESH_TIMEOUT + '    ConnectTimeout 20\n').encode(), b'', 1)
        self.assertNotEqual(managed, configured)
        self.write(self.ssh, managed)
        first = daily.operate('preview')
        self.assertEqual(first['status'], 'ready')
        receipt = daily.operate('apply', first['expected'])['receipt']
        self.assertEqual(self.ssh.read_bytes(), configured)
        self.assertEqual(daily.operate('preview')['status'], 'current')
        self.assertEqual(daily.mesh_timeout_projection(configured,self.approved), configured)
        self.write(self.ssh, configured)
        self.assertEqual(daily.single(daily.effective(self.ssh,daily.MESH), 'connecttimeout'), '20')
        self.assertEqual(daily.single(daily.effective(self.ssh,daily.BACKUP), 'connecttimeout'), '20')
        smaller = self.root/'shorter'
        self.write(smaller, self.approved.read_bytes().replace(b'ConnectTimeout 20', b'ConnectTimeout 3'))
        self.assertEqual(daily.mesh_timeout_projection(configured,smaller), managed)
        self.assertEqual(daily.operate('rollback',receipt)['status'], 'rolled_back')
        self.assertEqual(self.ssh.read_bytes(), managed)

    def test_reject_preimage_drift_and_unexpected_release_structure(self):
        preview=daily.operate('preview')
        self.write(self.ssh,self.before+b'# concurrent owner edit\n')
        with self.assertRaisesRegex(ValueError,'CAS_MISMATCH'):
            daily.operate('apply',preview['expected'])
        with self.assertRaisesRegex(ValueError,'UNSUPPORTED_RELEASE'):
            daily.projection(self.approved.read_bytes()+b'Host *\n', 'a'*64)


if __name__=='__main__':
    unittest.main()
