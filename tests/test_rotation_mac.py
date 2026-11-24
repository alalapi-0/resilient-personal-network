import base64
from contextlib import ExitStack
import json
from pathlib import Path
import plistlib
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from scripts import rotation_mac as m


class AdoptionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.node = dict(schema='rpn.node.v1', host='192.0.2.21', port=7443,
                         uuid='00000000-0000-4000-8000-000000000001', flow='xtls-rprx-vision',
                         server_name='fixture.example', public_key=base64.urlsafe_b64encode(bytes(32)).decode()[:-1],
                         short_id='1234abcd', name='fixture')
        self.old = self.profile('00000011',self.node,['192.0.2.21','2001:db8::21'])
        self.new = self.profile('00000022',dict(self.node,host='192.0.2.22'),['192.0.2.22','2001:db8::22'])
        self.current = self.old.pair
        self.events = []
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.real_select=m.selections
        self.real_desired=m.desired
        self.real_verify=m.verify
        self.mock('selections',side_effect=lambda:self.current)
        self.mock('arm',side_effect=lambda tx:self.events.append('armed'))
        self.mock('disarm',side_effect=lambda tx:self.events.append('disarmed'))
        self.mock('desired',return_value=self.new)
        self.stack.enter_context(patch.object(m.patrol_probe,'mac_path',return_value=(['--proxy','localhost'],None)))
        self.mock('open_url',side_effect=self.native)
        self.mock('install_policy',side_effect=self.install)
        self.mock('verify',side_effect=self.verify)
        self.candidate = self.root/'candidate.json'

    def mock(self,name,**kwargs):
        return self.stack.enter_context(patch.object(m,name,**kwargs))

    def profile(self,label,node,pair):
        folder=m.exporter.write_private(self.root,m.exporter.render(node,pair,'192.0.2.15',label))
        return m.Profile(self.root,folder.name,'IPv4')

    def native(self,url):
        if url.startswith('vless:'):
            self.events.append('node_import')
        else:
            name=m.urlsplit(url).query.split('=',1)[1]
            self.events.append('selected')
            self.current=(name,self.current[1])

    def install(self,profile):
        self.events.append('policy_applied')
        self.current=(self.current[0],profile.rule)

    def verify(self,profile):
        self.events.append('verified')
        self.assertEqual(self.current,profile.pair)

    def run_adoption(self):
        return m.adopt(self.root,self.node,self.candidate)

    def record(self):
        return m.read_state(m.local_state(self.root))

    def test_apply_then_retry_same_generation_without_duplicate_or_switch(self):
        result=self.run_adoption()
        self.assertEqual(result,dict(status='verified',export_dir=str(self.new.directory)))
        self.assertEqual(self.events,['armed','node_import','node_import','policy_applied','selected','verified','disarmed'])
        self.assertEqual(self.record()['phase'],'verified')
        self.events.clear()
        self.run_adoption()
        self.assertEqual(self.events,['disarmed','verified'])

    def test_failed_egress_restores_and_verifies_only_previous_pair(self):
        def check(profile):
            if profile.pair==self.new.pair:
                raise m.Unverified('egress_mismatch')
            self.verify(profile)
        with patch.object(m,'verify',side_effect=check):
            with self.assertRaisesRegex(m.Unverified,'egress_mismatch'):
                self.run_adoption()
        self.assertEqual(self.current,self.old.pair)
        self.assertEqual(self.record()['phase'],'restored')

    def test_watchdog_independently_restores_after_foreground_disappears(self):
        st=m.local_state(self.root)
        record=dict(schema=1, transaction='a'*32, deadline=int(time.time())-10, phase='pending',
                    before=self.old.description(), after=self.new.description())
        m.write(st,record)
        self.current=self.new.pair
        m.rollback(self.root,st,'b'*32)
        self.assertEqual(self.current,self.new.pair)
        m.rollback(self.root,st,record['transaction'])
        self.assertEqual(self.current,self.old.pair)
        self.assertEqual(self.record()['phase'],'restored')

    def test_external_selection_is_preserved_on_rollback_and_next_request(self):
        st=m.local_state(self.root)
        r=dict(schema=1, transaction='a'*32, deadline=int(time.time())-10, phase='pending',
               before=self.old.description(), after=self.new.description())
        m.write(st,r)
        self.current=('owner-selected-other-node','owner-selected-other-rule')
        m.rollback(self.root,st,r['transaction'])
        self.assertEqual(self.record()['phase'],'drift')
        self.assertNotIn('selected',self.events)
        with self.assertRaisesRegex(m.Unverified,'unrecognized_active_configuration'):
            self.run_adoption()

    def test_missing_rollback_watchdog_prevents_traffic_cutover(self):
        with patch.object(m,'arm',side_effect=m.Unverified('watchdog_not_armed')):
            with self.assertRaisesRegex(m.Unverified,'watchdog_not_armed'):
                self.run_adoption()
        self.assertNotIn('node_import',self.events)
        self.assertNotIn('policy_applied',self.events)
        self.assertEqual(self.current,self.old.pair)

    def test_policy_download_without_activation_never_passes(self):
        def wait(profile,seconds=7):
            if profile.pair != self.current:
                raise m.Unverified('app_did_not_activate_pair')
        with patch.object(m,'install_policy'),patch.object(m,'await_pair',side_effect=wait):
            with self.assertRaisesRegex(m.Unverified,'app_did_not_activate_pair'):
                self.run_adoption()
        self.assertEqual(self.current,self.old.pair)
        self.assertEqual(self.record()['phase'],'restored')

    def test_before_profile_tamper_is_detected(self):
        ref=self.old.description()
        p=self.old.directory/(self.old.rule+'.conf')
        p.write_bytes(self.old.policy+b'\n')
        with self.assertRaisesRegex(m.Unverified,'private_profile_changed'):
            m.load_profile(self.root,ref)

    def test_native_compiled_database_preference_and_matching_export(self):
        pref=self.root/'preferences.plist'
        pref.write_bytes(plistlib.dumps({'group.com.liguangming.SelectedServerName':self.old.name,
                              'group.com.liguangming.CurrentRuleFileName':self.old.rule+'.db'}))
        with patch.object(m,'PREFS',pref):
            pair=self.real_select()
        self.assertEqual(pair,self.old.pair)
        self.assertEqual(m.original(self.root,pair).signature,self.old.signature)

    def test_require_current_real_render_without_issuing_new_exports(self):
        self.candidate.write_text('{}')
        pair=['192.0.2.21','2001:db8::21']
        baseline=set(self.root.iterdir())
        with patch.object(m.registry,'load',return_value=({'endpoint':'192.0.2.15'},'unused')), \
                patch.object(m.candidate,'candidate_addresses',return_value=pair):
            self.assertEqual(self.real_desired(self.root,self.node,self.candidate,self.old,True).signature,
                             self.old.signature)
            different=dict(self.node,short_id='11112222')
            with self.assertRaisesRegex(m.Unverified,'candidate_not_current'):
                self.real_desired(self.root,different,self.candidate,self.old,True)
        self.assertEqual(set(self.root.iterdir()),baseline)

    def test_real_verifier_checks_both_observers_and_unsigned_openai_https(self):
        def fetch(args,**kwargs):
            assert '--proxy' in args
            if 'api.openai.com/' in args[-1]:
                out=b'\n401 0'
            else:
                out=self.old.egress.encode()+b'\n200 0'
            return subprocess.CompletedProcess([],0,out)
        with patch.object(m.subprocess,'run',side_effect=fetch) as requests:
            self.real_verify(self.old)
            self.assertEqual(requests.call_count,3)
        with patch.object(m.subprocess,'run',return_value=subprocess.CompletedProcess([],0,b'192.0.2.23\n200 0')):
            with self.assertRaises(m.Unverified):
                self.real_verify(self.old)

    def test_expired_watchdog_stops_retrying_unusable_native_handler(self):
        st=m.local_state(self.root)
        record=dict(schema=1,transaction='a'*32,deadline=int(time.time())-10,phase='restoring',
                    before=self.old.description(),after=self.new.description(),restore_attempts=3)
        m.write(st,record)
        self.current=self.new.pair
        m.rollback(self.root,st,record['transaction'])
        self.assertEqual(self.record()['phase'],'rollback_failed')
        with self.assertRaisesRegex(m.Unverified,'rollback_requires_recovery'):
            self.run_adoption()
        self.assertNotIn('policy_applied',self.events)

    def test_watchdog_job_is_per_transaction_and_runs_without_parent(self):
        agents=self.root/'Library/LaunchAgents'
        agents.mkdir(parents=True)
        with patch.object(m.Path,'home',return_value=self.root):
            path,service,plist=m.schedule({'transaction':'a'*32})
        contents=plistlib.loads(plist)
        self.assertTrue(contents['RunAtLoad'])
        self.assertEqual(contents['StartInterval'],15)
        self.assertEqual(contents['ProgramArguments'][-3:],['rollback-worker','--transaction','a'*32])
        self.assertEqual(service.rsplit('/',1)[1],path.stem)


if __name__=='__main__':
    unittest.main()
