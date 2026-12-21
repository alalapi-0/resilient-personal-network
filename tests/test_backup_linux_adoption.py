import base64
import json
from pathlib import Path
import shutil
import struct
import tempfile
import unittest
from unittest.mock import patch

from scripts.lib import backup_linux_adoption as linux
from scripts.lib import backup_family_linux as family


def pins(host, seed):
    alg = b'ssh-ed25519'
    blob = struct.pack('>I',len(alg)) + alg + struct.pack('>I',32) + bytes([seed]) * 32
    return host.encode() + b' ssh-ed25519 ' + base64.b64encode(blob) + b'\n'


class TransactionFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name).resolve()
        self.state, self.unit, self.override = linux.layout(self.home)
        self.oldhost, self.newhost = '192.0.2.1', '198.51.100.2'
        self.oldpin, self.newpin = pins(self.oldhost, 1), pins(self.newhost, 2)
        self.packet = dict(generation='a' * 64, registry_sha='b' * 64, endpoint=self.newhost, ssh_port=22,
                           reverse_port=4000, pins=base64.b64encode(self.newpin).decode(),
                           previous_endpoint=self.oldhost, previous_port=22,
                           previous_pins=base64.b64encode(self.oldpin).decode(),
                           runtime_sha=linux.sha(b'fixture runtime'))
        prior = self.state / 'releases/vps-old'
        prior.mkdir(mode=0o700, parents=True)
        self.override.parent.mkdir(mode=0o700, parents=True)
        (prior/'runtime.py').write_bytes(b'fixture runtime')
        (prior/'known_hosts').write_bytes(self.oldpin)
        self.old = dict(schema=1,endpoint=self.oldhost,ssh_port=22,username='fixtureuser',interface='wifi0',
                        tcp_timeout=3,ssh_timeout=5,alive_interval=20,alive_count=3,fallback=False,
                        known_hosts=str(prior/'known_hosts'),reverse_port=4000,local_port=2222)
        raw = linux.encode(self.old)
        (prior / 'transport.json').write_bytes(raw)
        self.original_argv = ['/usr/bin/python3', '-I', '-B', str(prior/'runtime.py'), 'tunnel', '--config',
                              str(prior/'transport.json'), '--sha256', linux.sha(raw)]
        self.unit.write_text('[Service]\nLoadCredentialEncrypted=ssh-key:%h/.config/credstore.encrypted/lab-ssh-backup.cred\n')
        credential = self.home / '.config/credstore.encrypted/lab-ssh-backup.cred'
        credential.parent.mkdir(mode=0o700)
        credential.touch(mode=0o600)
        (self.state/'tunnel.pub').write_text('ecdsa-sha2-nistp256 Zml4dHVyZQ== lab-ssh-backup\n')
        self.prior_drop = self.override.parent/'20-mlpa-transport.conf'
        self.prior_drop.write_text('[Service]\nExecStart=\nExecStart='+' '.join(self.original_argv)+'\n')
        self.active = 'active'
        self.calls = []
        self.socket_ok = True
        self.reject_verify = False
        self.patch('safe', lambda path: Path(path))
        self.patch('getprops', self.properties)
        self.patch('command', lambda cmd, **kw: 'yes\n' if 'show-user' in cmd else '')
        self.patch('ctl', self.control)
        self.patch('verify_running', self.verify)
        self.patch('verify_soon', self.verify)

    def patch(self, name, new):
        p = patch.object(linux, name, new)
        p.start()
        self.addCleanup(p.stop)

    def properties(self):
        paths = sorted(self.override.parent.glob('*.conf'))
        lines = [line for path in paths for line in path.read_text().splitlines() if line.startswith('ExecStart=/')]
        return dict(LoadState='loaded', ActiveState=self.active, MainPID='123',
                    FragmentPath=str(self.unit), DropInPaths=' '.join(map(str, paths)),
                    ExecStart='{ path=/usr/bin/python3 ; argv[]='+lines[-1][len('ExecStart='):]+' ; }',
                    NeedDaemonReload='no', UnitFileState='enabled', LoadCredentialEncrypted='[unprintable]')

    def control(self, action, *args, **kw):
        self.calls.append(action)
        if action in ('start', 'restart'):
            self.active = 'active'
            self.socket_ok = True
        if action == 'stop':
            self.active = 'inactive'
        return ''

    def verify(self, home, packet):
        props, argv, cfg, pin, _ = linux.inspect(home, packet)
        linux.need(linux.same_release(home, packet, argv, cfg, pin) and props['ActiveState']=='active',
                   'linux_target_not_running')
        linux.need(self.socket_ok and not self.reject_verify, 'linux_socket_not_verified')
        return {'status': 'current', 'live_exec': True, 'physical_socket': True}

    def act(self, action):
        return linux.transaction(self.home, self.packet, action)

    def test_unreachable_predecessor_auto_restart_can_migrate_without_old_socket(self):
        self.active = 'activating'
        self.socket_ok = False
        self.patch('getprops', lambda: dict(self.properties(), SubState='auto-restart'))
        self.assertEqual(self.act('prepare')['status'], 'prepared')
        self.assertEqual(self.act('apply')['status'], 'adopted')
        self.assertEqual(self.calls.count('restart'), 1)

    def test_cutover_and_old_target_rollback(self):
        if not shutil.which('ssh-keygen'):
            self.skipTest('requires OpenSSH public pin parser')
        self.assertEqual(self.act('public')['username'], 'fixtureuser')
        self.assertEqual(self.act('prepare')['status'], 'prepared')
        self.assertEqual(self.calls, [])
        self.assertEqual(self.act('apply')['status'], 'adopted')
        props, args, new, pins_, _ = linux.inspect(self.home,self.packet)
        self.assertEqual(new['endpoint'],self.newhost)
        for field in ('username','interface','fallback','local_port','reverse_port','tcp_timeout'):
            self.assertEqual(new[field], self.old[field])
        self.assertEqual(pins_,self.newpin)
        self.assertEqual(self.act('prepare')['status'], 'current')
        self.assertEqual(self.act('apply')['status'], 'current')
        self.assertEqual(self.calls.count('restart'),1)
        self.assertEqual(self.act('rollback')['service'],'stopped_stale_predecessor')
        self.assertEqual(self.active,'inactive')
        self.assertFalse(self.override.exists())
        self.assertTrue(linux.hold_state(self.override))
        self.assertEqual(self.calls.count('restart'),1)
        self.assertEqual(self.act('apply')['status'],'adopted')
        self.assertFalse(linux.hold_state(self.override))

    def install_family_fixture(self, before_sha):
        state = self.state
        old = state / 'releases' / ('vps-' + before_sha[:20])
        old.mkdir(mode=0o700)
        (old/'runtime.py').write_bytes(b'fixture runtime')
        (old/'known_hosts').write_bytes(self.oldpin)
        cfg = dict(self.old, known_hosts=str(old/'known_hosts'))
        transport = linux.encode(cfg)
        (old/'transport.json').write_bytes(transport)
        worker = b'fixture family worker'
        self.packet['family_worker_sha'] = linux.sha(worker)
        data = dict(schema=1, vps_registry_sha256=before_sha, manifest_sha256='c'*64,
                    runtime_sha=self.packet['runtime_sha'],worker_sha=linux.sha(worker),
                    transport_sha=linux.sha(transport),vps_pin_sha=linux.sha(self.oldpin),
                    ipv4=self.oldhost, ipv6='2001:db8::1',ssh_port=cfg['ssh_port'])
        raw = family.dump(data)
        directory = state/'family'/before_sha/linux.sha(raw)
        directory.mkdir(parents=True,mode=0o700)
        (directory/'family.json').write_bytes(raw)
        (directory/'worker.py').write_bytes(worker)
        args = [*self.original_argv[:3],str(directory/'worker.py'),'tunnel','--config',
                str(old/'transport.json'),'--sha256',linux.sha(transport)]
        self.override.write_text(linux.MARKER+'[Service]\nExecStart=\nExecStart='+' '.join(args)+'\n')
        # Use only a documentation address; discovery's separate tests cover
        # rejection of non-global inputs. This fixture tests preimage rotation.
        global_fixture = patch.object(family.ipaddress.IPv6Address,'is_global',new=property(lambda _: True))
        global_fixture.start()
        self.addCleanup(global_fixture.stop)
        safe = patch.object(family,'safe',side_effect=Path)
        safe.start()
        self.addCleanup(safe.stop)
        return args, directory

    def test_rotation_replaces_previous_family_and_never_restarts_it_on_rollback(self):
        _, directory = self.install_family_fixture('d'*64)
        previous = self.override.read_bytes()
        self.assertTrue(self.act('family-enabled')['enabled'])
        self.assertEqual(self.act('prepare')['status'],'prepared')
        self.assertEqual(self.act('apply')['status'],'adopted')
        self.assertNotIn(str(directory).encode(), self.override.read_bytes())
        self.assertEqual(self.act('family-enabled'),{'enabled':False})
        self.assertEqual(self.act('rollback')['service'],'stopped_stale_predecessor')
        self.assertEqual(self.override.read_bytes(),previous)
        self.assertTrue(linux.hold_state(self.override))
        self.assertEqual(self.active,'inactive')

    def test_family_generation_and_worker_preimage_are_checked(self):
        args, directory = self.install_family_fixture('d'*64)
        _, _, cfg, trust, _ = linux.inspect(self.home,self.packet)
        current = dict(self.packet, registry_sha='d'*64,generation='c'*64,endpoint=self.oldhost,
                       pins=base64.b64encode(self.oldpin).decode())
        self.assertTrue(linux.same_release(self.home,current,args,cfg,trust))
        self.assertFalse(linux.same_release(self.home,dict(current,generation='e'*64),args,cfg,trust))
        self.act('prepare')
        (directory/'worker.py').write_bytes(b'changed')
        with self.assertRaises((linux.LinuxAdoptionError,family.FamilyError)):
            self.act('apply')
        self.assertEqual(self.calls,[])

    def test_abandoned_family_switch_blocks_new_vps_before_it_can_restart(self):
        state = self.home/'.local/state/rpn-backup-family'
        state.mkdir(parents=True,mode=0o700)
        (state/'receipt.json').write_text('{"state":"switched"}')
        with patch.object(family,'safe',side_effect=Path):
            with self.assertRaisesRegex(linux.LinuxAdoptionError,'linux_family_transaction_pending'):
                self.act('prepare')
        self.assertFalse(self.override.exists())
        self.assertEqual(self.calls,[])

    def test_same_ip_new_host_pin(self):
        self.packet['endpoint'] = self.oldhost
        self.packet['pins'] = base64.b64encode(pins(self.oldhost,3)).decode()
        self.assertEqual(self.act('prepare')['status'],'prepared')
        self.assertEqual(self.act('apply')['status'],'adopted')
        self.assertEqual(self.act('rollback')['service'],'stopped_stale_predecessor')

    def test_foreign_predecessor_and_credential_reset(self):
        self.packet['previous_pins'] = base64.b64encode(pins(self.oldhost,8)).decode()
        with self.assertRaisesRegex(linux.LinuxAdoptionError,'predecessor_mismatch'):
            self.act('public')
        with self.prior_drop.open('a') as f:
            f.write('LoadCredentialEncrypted=\n')
        with self.assertRaisesRegex(linux.LinuxAdoptionError,'credential_reference'):
            self.act('prepare')
        self.assertFalse(self.override.exists())

    def test_foreign_preimage_preserved(self):
        self.act('prepare')
        with self.prior_drop.open('a') as f:
            f.write('# external change\n')
        with self.assertRaisesRegex(linux.LinuxAdoptionError,'preimage_drift'):
            self.act('apply')
        self.assertFalse(self.override.exists())
        self.assertEqual(self.calls,[])

    def test_verification_failure_holds_stale_predecessor(self):
        self.act('prepare')
        self.reject_verify = True
        with self.assertRaisesRegex(linux.LinuxAdoptionError,'apply_failed_rolled_back'):
            self.act('apply')
        self.assertEqual(self.active,'inactive')
        self.assertTrue(linux.hold_state(self.override))
        self.assertEqual(self.calls.count('restart'),1)

    def test_registered_inactive_or_running_without_socket(self):
        # Simulate a release correctly installed earlier, with a newly missing
        # VPS account: prepare waits for downstream account provisioning.
        self.act('prepare')
        self.act('apply')
        old_journal = self.home/'.local/state/rpn-backup-linux'/self.packet['generation']
        for initial in ('failed','active'):
            with self.subTest(initial):
                # A later outage uses the last successful receipt, not the old VPS rollback.
                self.active = initial
                self.socket_ok = False
                self.assertEqual(self.act('prepare')['status'],'prepared')
                self.assertTrue((old_journal/'previous-plan.json').is_file())
                self.assertEqual(self.act('apply')['status'],'adopted')
                self.assertEqual(self.act('prepare')['status'],'current')
                self.assertEqual(self.act('rollback')['service'],'active' if initial=='active' else 'stopped')
                self.assertFalse(linux.hold_state(self.override))


if __name__ == '__main__':
    unittest.main()
