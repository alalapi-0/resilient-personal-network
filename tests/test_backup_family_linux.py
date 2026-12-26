import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts.lib import backup_family_linux as family


class FamilyConnectorTest(unittest.TestCase):
    def test_transport_fallback_without_authentication_downgrade(self):
        native = Mock(return_value=('ipv4','physical-direct'))
        v6 = Mock(return_value=('ipv6','physical-direct'))
        self.assertEqual(family.choose_connect({}, 'test', 'fdpass', native, v6)[0], 'ipv6')
        native.assert_not_called()
        v6.side_effect = TimeoutError()
        self.assertEqual(family.choose_connect({}, 'test','fdpass',native,v6)[0], 'ipv4')
        with self.assertRaises(TimeoutError):
            family.choose_connect({},'test','only6',native,v6)
        native.reset_mock()
        v6.side_effect = family.FamilyError('family_unexpected_protocol')
        with self.assertRaises(family.FamilyError):
            family.choose_connect({},'test','fdpass',native,v6)
        native.assert_not_called()

    def test_fdpass_preserves_native_failure_protocol(self):
        template = """
class TCPUnavailable(Exception): pass
class HandoffFailed(Exception): pass
def read_config(*args): return {}
def connect(cfg): pass
def fdpass(cfg): raise FAILURE()
"""
        for error, expected, marker in [('TCPUnavailable', 69, 'tcp-unavailable'),
                                       ('HandoffFailed', 74, 'handoff-failed')]:
            raw = template.replace('FAILURE', error).encode()
            material = ({'runtime_sha': family.digest(raw), 'ipv6': '2001:db8::1'}, {}, Path('/fixture/runtime.py'))
            with self.subTest(error=error), patch.object(family, 'owned_material', return_value=material), \
                    patch.object(family, 'read', return_value=raw), contextlib.redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(family.run_tunnel('fdpass', 'fixture', 'checksum'), expected)
                self.assertEqual(stderr.getvalue(), 'lab-vps-connect: ' + marker + '\n')

    def test_only_approved_key_and_no_identity_in_probe(self):
        cfg={'known_hosts':'/approved/known_hosts','ssh_port':443,'username':'fixture','endpoint':'192.0.2.1'}
        args=['/usr/bin/python3','-I','-B','unused','tunnel','--config','/approved/transport','--sha256','a'*64]
        response=Mock(returncode=255,stderr=b'is known and matches the ED25519 host key\nPermission denied')
        with patch.object(family,'system',return_value=response) as run:
            family.hostkey_test(Path('/approved/worker.py'),cfg,args,'only6')
            cmd=run.call_args.args[0]
            self.assertIn('StrictHostKeyChecking=yes',cmd)
            self.assertIn('PubkeyAuthentication=no',cmd)
            self.assertIn('IdentityAgent=none',cmd)
            self.assertIn('fixture@192.0.2.1',cmd)
            self.assertTrue(any('only6' in word for word in cmd))
            response.stderr=b'host key verification failed'
            with self.assertRaisesRegex(family.FamilyError,'ipv6_preflight'):
                family.hostkey_test(Path('/approved/worker.py'),cfg,args,'only6')

    def test_report_family_uses_owned_ssh_child_physical_socket(self):
        desc='0 0 [2001:db8::a%wlan0]:345 [2001:db8::b]:22 users:(("ssh",pid=123,fd=4))\n'
        cfg={'interface':'wlan0','endpoint':'192.0.2.1','ssh_port':22}
        with patch.object(Path,'read_text',return_value='123'), patch.object(family,'physical_address',return_value=True), \
                patch.object(family,'system',return_value=Mock(stdout=desc.encode())):
            self.assertEqual(family.socket_family(55,cfg,'2001:db8::b'),'ipv6')
            # Observed iproute2 layout places the bound device after the bracket.
            live_shape=desc.replace('::a%wlan0]', '::a]%wlan0')
            with patch.object(family,'system',return_value=Mock(stdout=live_shape.encode())):
                self.assertEqual(family.socket_family(55,cfg,'2001:db8::b'),'ipv6')
            self.assertEqual(family.socket_family(55,cfg,'2001:db8::d'),'unknown')
            cfg['interface']='other'
            self.assertEqual(family.socket_family(55,cfg,'2001:db8::b'),'unknown')


class GuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home=Path(self.tmp.name).resolve()
        self.units,self.drop,self.state=family.paths(self.home)
        self.drop.parent.mkdir(parents=True)
        self.state.mkdir(parents=True)
        self.token='3'*32
        self.plan={'worker':str(self.home/'worker.py'),'expected':self.token,'before':None,
                   'state':'prepared','packet':{},'after':family.MARKER+'replacement\n',
                   'before_args':['old'], 'background':{}}
        self.receipt=self.state/'receipt.json'
        self.link=self.units/'timers.target.wants'/(family.GUARD+'.timer')
        self.patcher=patch.object(family,'safe',side_effect=lambda x:Path(x))
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.calls=[]

    def ctl(self,*args,**kwargs):
        self.calls.append(args)
        if args[0]=='enable':
            self.link.parent.mkdir(exist_ok=True)
            self.link.symlink_to(self.units/(family.GUARD+'.timer'))
        if args[0]=='disable':
            self.link.unlink()
        if args[:2]==('show',family.GUARD+'.service'):
            return Mock(stdout=('LoadState=loaded\nFragmentPath='+str(self.units/(family.GUARD+'.service'))+
                               '\nExecStart='+self.plan['worker']+' guarded-rollback --expected '+self.token+
                               ' --guard-deadline '+str(self.plan['deadline'])).encode())
        return Mock(stdout=b'Fri in the future\n')

    def test_guard_armed_and_verified_before_any_switch(self):
        with patch.object(family,'ctl',side_effect=self.ctl):
            family.arm_guard(self.home,self.plan,self.receipt)
            self.assertEqual(json.loads(self.receipt.read_text())['state'],'pending')
            self.assertFalse(self.drop.exists())
            self.assertTrue(self.link.is_symlink())
            timer=(self.units/(family.GUARD+'.timer')).read_text()
            self.assertIn('Persistent=yes',timer)
            self.assertIn(' UTC',timer)
            self.assertIn('is-active',[c[0] for c in self.calls])
            self.assertNotIn('restart',[c[0] for c in self.calls])
            family.cleanup_guard(self.home,self.plan)
            self.assertFalse(self.link.exists())
            self.assertFalse((self.units/(family.GUARD+'.service')).exists())

    def test_foreign_guard_never_removed(self):
        with patch.object(family,'ctl',side_effect=self.ctl):
            family.arm_guard(self.home,self.plan,self.receipt)
            other=self.units/(family.GUARD+'.service')
            other.write_text('foreign after arming')
            with self.assertRaisesRegex(family.FamilyError,'guard_drift'):
                family.cleanup_guard(self.home,self.plan)
            self.assertEqual(other.read_text(),'foreign after arming')

    def test_lost_control_restores_ipv4_without_a_mac(self):
        self.drop.write_text(self.plan['after'])
        with patch.object(family,'ctl',side_effect=self.ctl), patch.object(family,'properties',return_value={}), \
                patch.object(family,'background_material',return_value={}), patch.object(family,'material',return_value={}), \
                patch.object(family,'running',side_effect=[(['candidate'],5,{}),(['old'],7,{})]), \
                patch.object(family,'socket_family',return_value='ipv4'):
            family.arm_guard(self.home,self.plan,self.receipt)
            result=family.repair_owned_guard(self.home,self.plan,self.receipt)
        self.assertEqual((result['status'],result['family']),('rolled_back','ipv4'))
        self.assertFalse(self.drop.exists())
        self.assertFalse(self.link.exists())
        self.assertIn(('restart',family.UNIT),self.calls)

    def test_successor_requires_sealed_source_and_live_preimage(self):
        previous = ['python','-I','-B','worker.py','tunnel','--config','fixture','--sha256','sum']
        source = family.MARKER+'previous\n'
        self.drop.write_text(source)
        self.plan.update(source_args=previous, source=source, prior='4'*32)
        prior = {'state':'confirmed','expected':self.plan['prior'],'after_args':previous,
                 'after':source,'before_args':['old'],'before':None,'packet':{'worker_sha':'sha'}}
        saved = self.state/('confirmed-'+self.plan['prior']+'.json')
        saved.write_text(json.dumps(prior))
        with patch.object(family,'running',return_value=(previous,12,{})), \
                patch.object(family,'background_material',return_value={}), patch.object(family,'material',return_value={}), \
                patch.object(family,'owned_material',return_value=({'worker_sha':'sha','ipv6':'fixture'}, {}, None)), \
                patch.object(family,'socket_family',return_value='ipv6'):
            self.assertEqual(family.verify_source(self.home,self.plan),'ipv6')
            prior['before']='concurrent'
            saved.write_text(json.dumps(prior))
            with self.assertRaisesRegex(family.FamilyError,'preimage_drift'):
                family.verify_source(self.home,self.plan)
            self.drop.write_text(family.MARKER+'concurrent\n')
            with self.assertRaisesRegex(family.FamilyError,'preimage_drift'):
                family.verify_source(self.home,self.plan)

    def test_guard_before_successor_switch_restores_original_ipv4(self):
        self.plan['source']=family.MARKER+'previous family worker\n'
        self.drop.write_text(self.plan['source'])
        with patch.object(family,'ctl',side_effect=self.ctl), patch.object(family,'properties',return_value={}), \
                patch.object(family,'background_material',return_value={}), patch.object(family,'material',return_value={}), \
                patch.object(family,'running',side_effect=[(['previous family'],5,{}),(['old'],7,{})]), \
                patch.object(family,'socket_family',return_value='ipv4'):
            family.arm_guard(self.home,self.plan,self.receipt)
            result=family.repair_owned_guard(self.home,self.plan,self.receipt)
        self.assertEqual(result['family'],'ipv4')
        self.assertFalse(self.drop.exists())
        self.assertEqual(self.calls.count(('restart',family.UNIT)),1)

    def test_external_dropin_preserved(self):
        change=family.MARKER+'external change\n'
        self.drop.write_text(change)
        with self.assertRaisesRegex(family.FamilyError,'override_drift'):
            family.rollback(self.home,self.plan,self.receipt)
        self.assertEqual(self.drop.read_text(),change)


if __name__=='__main__':
    unittest.main()
