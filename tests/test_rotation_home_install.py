import base64
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import rotation_home_install as installer
import rotation_home_probe as probe
from rotation_home_probe import file_bytes
import linux_boot_fixture
import prepare_linux_boot as builder
from lib import patrol_transport, vps_registry


class Publication(unittest.TestCase):
    def test_registered_refresh_uses_only_verified_route_and_non_secret_selection(self):
        route = ['/usr/bin/ssh','-o','StrictHostKeyChecking=yes','-o','BatchMode=yes','lab-linux-backup']
        approved = ({'endpoint':'192.0.2.1'},'revision')
        args = ['program','--boot-binding','upgraded']
        with patch.object(sys, 'argv', args), patch('builtins.print'), patch.object(sys,'path',sys.path[:]), \
             patch.object(vps_registry,'load',return_value=approved) as registry, \
             patch.object(patrol_transport,'verified_backup_argv',return_value=route), \
             patch.object(patrol_transport,'ssh_argv',side_effect=AssertionError('unexpected route')), \
             patch.object(installer,'bundle_expected',side_effect=AssertionError('export requested')), \
             patch.object(installer.subprocess,'run',return_value=SimpleNamespace(
                 returncode=0, stdout=b'home_probe_installed_healthy\n')) as run:
            installer.main()
            command = run.call_args.args[0]
            self.assertEqual(command[-2],route[-1])
            self.assertIn('ForwardAgent=no',command)
            self.assertIn('ClearAllForwardings=yes',command)
            payload = run.call_args.kwargs['input']
            self.assertLessEqual(len(payload), 131072)
            self.assertNotIn(b'192.0.2.1',payload)
            packet = json.loads(payload)
            self.assertEqual(set(packet),{'generation','boot_binding','nonce','probe','probe_sha',
                                          'protocol','protocol_sha','installer'})
            self.assertEqual(packet['generation'],probe.digest(b'192.0.2.1'))
            self.assertEqual(packet['boot_binding'],'upgraded')
            self.assertEqual(registry.call_count,3)
            run.reset_mock()
            registry.side_effect = [approved,(approved[0],'changed')]
            with self.assertRaises(ValueError):
                installer.main()
            run.assert_not_called()
            registry.side_effect = [approved,approved,(approved[0],'changed')]
            with self.assertRaises(ValueError):
                installer.main()
            run.assert_called_once()
            for extra in (['--export-dir','unused'],['--via-managed-ssh']):
                with patch.object(sys,'argv',args+extra), self.assertRaises(ValueError):
                    installer.main()
            run.assert_called_once()

    def test_partial_install_recovers_once_never_overwrites_concurrent_edit(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve()
            journal=root/'home-publication.json'
            old=b'original'
            new=b'proposed'
            first,second,*unused=sorted(installer.NAMES)
            rows={name:dict(original=base64.b64encode(old).decode() if name==first else None,
                            next=hashlib.sha256(new).hexdigest()) for name in installer.NAMES}
            installer.write(journal,json.dumps(rows).encode())
            installer.write(root/first,new)
            installer.write(root/second,b'unrelated')
            with self.assertRaises(ValueError):
                installer.recover(journal,file_bytes)
            self.assertEqual((root/second).read_bytes(),b'unrelated')
            self.assertEqual((root/first).read_bytes(),new)
            installer.write(root/second,new)
            installer.recover(journal,file_bytes)
            self.assertEqual((root/first).read_bytes(),old)
            self.assertFalse((root/second).exists())
            self.assertFalse(journal.exists())
            installer.recover(journal,file_bytes)


class BootBinding(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.home = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.dest = self.home/'.local/lib/rpn-rotation'
        self.dest.mkdir(mode=0o700, parents=True)
        installer.write(self.dest/'home-install.lock', b'')
        self.generation = '7'*64
        self.port = 12345
        self.source = builder.ADAPTER.read_bytes()
        self.original = probe.digest(self.source)
        self.program = builder.candidate(self.source, self.original)
        self.target = probe.digest(self.program)
        self.assertEqual(probe.BOOT_BUILDS[self.original], self.target)
        raw = json.dumps({'runtime_sha': self.original}).encode()
        self.txn = probe.digest(raw)
        stage = self.home/'.local/state/rpn-home-node'/self.txn
        (stage/'reply').mkdir(parents=True)
        installer.write(stage/'plan.json', raw)
        installer.write(stage/'reply/status', b'confirmed-ipv4')
        self.unit = [['unit','a'*64], ['supplement.conf','b'*64]]
        self.before = [*self.unit, ['program', self.original]]
        self.after = [*self.unit, ['program', self.target]]
        self.first = self.select(None, self.before)
        self.next = self.select(self.first, self.after)
        self.install(self.first)

    def select(self, previous, parts, *, generation=None, port=None, txn=None, original=None):
        return installer.publication_binding(
            probe, generation or self.generation, port or self.port, txn or self.txn,
            None if previous is None else json.dumps(previous).encode(), original or self.original, parts)

    def install(self, binding):
        files = {'home-binding.json': json.dumps(binding).encode(), 'rotation_home_probe.py': b'prior',
                 'rotation_home_protocol.py': b'original'}
        for name, data in files.items():
            installer.write(self.dest/name, data)
        installer.write(self.dest/'home-install.json', json.dumps({k:probe.digest(v) for k,v in files.items()}).encode())

    def test_legacy_identity_preserved_exact_transition_idempotency_and_inverse(self):
        self.assertEqual(self.first['service_sha256'], hashlib.sha256(
            json.dumps(self.before, separators=(',', ':')).encode('ascii')).hexdigest())
        self.assertEqual(self.next['schema'], 2)
        self.assertEqual(self.next['previous_service_sha256'], self.first['service_sha256'])
        self.assertLess(len(json.dumps(self.next)), 1024)
        self.assertEqual(self.select(self.next, self.after), self.next)
        self.assertEqual(self.select(self.next, self.before), self.first)
        self.assertEqual(self.select(self.first, self.before), self.first)
        # A genuinely new, confirmed plan must pin its own program.
        later = self.select(self.next, self.after, generation='6'*64, txn='1'*64, original=self.target)
        self.assertEqual(later['schema'], 1)

    def test_no_adoption_from_missing_or_unrelated_installation(self):
        for previous, parts, changes in [
                (None, self.after, {}), (self.first, self.after, dict(generation='6'*64)),
                (self.first, self.after, dict(txn='5'*64)), (self.first, self.after, dict(port=self.port+1)),
                (self.first, self.after, dict(original='b'*64)),
                (self.first, [*self.unit, ['program','e'*64]], {}),
                (self.first, [self.unit[0], self.after[-1]], {}),
                (self.first, [['unit','f'*64], *self.after[1:]], {}),
                (self.first, [self.unit[0], ['changed.conf','b'*64], self.after[-1]], {}),
                (dict(self.next, previous_service_sha256='e'*64), self.before, {}),
                (dict(self.next, service_sha256='c'*64), self.before, {}),
                (dict(self.next, schema=1), self.after, {}),
                (dict(self.first, schema=True), self.before, {}),
                (dict(self.first, schema=2), self.after, {}),
                (dict(self.first, unexpected=1), self.before, {})]:
            with self.subTest(changes=list(changes)), self.assertRaises(ValueError):
                self.select(previous, parts, **changes)

    def test_service_and_adapter_have_to_agree_with_both_identities(self):
        with patch.object(probe, 'service_components', return_value=self.after):
            self.assertTrue(probe.service_matches(self.home, self.next, adapter=self.program))
            self.assertFalse(probe.service_matches(self.home, self.first))
            self.assertFalse(probe.service_matches(self.home, dict(self.next, previous_service_sha256='9'*64)))
            with self.assertRaises(ValueError):
                probe.service_matches(self.home, self.next, adapter=self.source)
            installer.write(self.home/'.local/state/rpn-home-node'/self.txn/'plan.json', b'{}')
            with self.assertRaises(ValueError):
                probe.service_matches(self.home, self.next)

    def test_mode_rejects_port_override_stale_generation_wrong_direction_and_initial_enrollment(self):
        packet = dict(generation=self.generation, boot_binding='upgraded')
        prior = json.dumps(self.first).encode()
        with patch.object(probe, 'home_stage', return_value=(('one','two'),'device')), \
             patch.object(probe, 'service_components', return_value=self.after):
            for data, enrollment in [(packet,None), (dict(packet,port=self.port),prior),
                                     (dict(packet,addresses=['one','two']),prior),
                                     (dict(packet,boot_binding='other'),prior),
                                     (dict(packet,boot_binding='restored'),prior),
                                     (dict(packet,generation='0'*64),prior),
                                     (dict(generation=self.generation,addresses=['one','two'],port=self.port),prior)]:
                with self.assertRaises(ValueError):
                    installer.publication_target(probe, self.home, data, enrollment)
            self.assertEqual(installer.publication_target(probe,self.home,packet,prior),self.next)
        with patch.object(probe, 'home_stage', return_value=(('one','two'),'device')), \
             patch.object(probe, 'service_components', return_value=self.before):
            initial = dict(generation=self.generation,addresses=['one','two'],port=self.port)
            self.assertEqual(installer.publication_target(probe,self.home,initial,None),self.first)

    def test_read_only_preview_checks_receipt_journal_and_concurrent_service_change(self):
        def preview():
            linux_boot_fixture.preview_binding(probe, installer, self.home, self.original, self.target)
        before = installer.verified_publication(self.dest, file_bytes)
        with patch.object(probe, 'active_service', return_value='original') as service, \
             patch.object(probe, 'home_stage', return_value=('addresses','device')), \
             patch.object(probe, 'service_components', return_value=self.before):
            preview()
            self.assertEqual(before, installer.verified_publication(self.dest, file_bytes))
            service.side_effect = ['original', 'original', 'changed', 'changed']
            with self.assertRaises(ValueError):
                preview()
            service.side_effect = None
            journal = self.dest/'home-publication.json'
            installer.write(journal, b'{}')
            with self.assertRaises(ValueError):
                preview()
            journal.unlink()
            installer.write(self.dest/'rotation_home_protocol.py', b'unrelated')
            with self.assertRaises(ValueError):
                preview()

    def test_publication_rolls_back_on_late_service_change_then_allows_reconciliation(self):
        # Exercise the actual single-file bootstrap, journal and file publication.
        # No system checks or protocol clients run outside this temporary directory.
        state = SimpleNamespace(invocation='first', components=self.after)
        src = Path(probe.__file__).read_bytes() + b"""
import fixture_network as state
def active_service(): return state.invocation
def service_components(): return state.components
def home_stage(*args): return (['one', 'two'], 'device')
def collect(*args): return {'rounds':[{'entry4':'up'}]}
def validate_evidence(*args): return 'healthy'
def isolated_family(*args): return 'usable'
"""
        packet = {'generation':self.generation, 'nonce':'d'*32, 'boot_binding':'upgraded'}
        for name, content in [('probe',src), ('protocol',b'fixture protocol')]:
            packet[name] = base64.b64encode(content).decode()
            packet[name+'_sha'] = probe.digest(content)
        def run(*args, **kwargs):
            state.invocation = 'second'
            return SimpleNamespace(returncode=0, stdout=b'{"rounds":[{"entry4":"up","entry6":"up"}]}')
        before = installer.verified_publication(self.dest, file_bytes)
        with patch.dict(sys.modules, fixture_network=state), patch.object(installer, 'verify_host'), \
             patch('pwd.getpwuid', return_value=SimpleNamespace(pw_dir=str(self.home))), \
             patch('signal.alarm'), patch.object(installer.os, 'umask'), patch('builtins.print'), \
             patch.object(installer.subprocess, 'run', side_effect=run):
            with self.assertRaises(ValueError):
                installer.remote_install(packet)
            self.assertEqual(before, installer.verified_publication(self.dest, file_bytes))
            self.assertFalse((self.dest/'home-publication.json').exists())
            installer.remote_install(packet)
            self.assertEqual(json.loads(file_bytes(self.dest/'home-binding.json',1024)),self.next)
            with patch.object(installer,'write',side_effect=AssertionError('unnecessary write')):
                installer.remote_install(packet)
            state.components = self.before
            packet['boot_binding'] = 'restored'
            installer.remote_install(packet)
            self.assertEqual(json.loads(file_bytes(self.dest/'home-binding.json',1024)),self.first)
