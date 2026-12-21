import contextlib
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import adopt_home_linux_node as activate


def source():
    return {'inbounds':[dict(type='tun',route_exclude_address=['100.64.0.0/10','fd7a:115c:a1e0::/48'])],
            'outbounds':[dict(type='selector',tag='proxy',default='node',outbounds=['node','direct']),
                         dict(type='vless',tag='node',server='192.0.2.20'),
                         dict(type='direct',tag='direct')]}


OLD=dict(device='wlan0',addresses=['192.0.2.1','2001:db8::1'],release='a'*64)
NEW=['192.0.2.20','2001:db8::20']


class Tests(unittest.TestCase):
    def test_both_generations_excluded_and_only_one_target(self):
        orig=source()
        for ip in NEW:
            cfg=activate.routed_profile(orig,ip,OLD['addresses']+NEW,OLD['device'])
            self.assertEqual(cfg['outbounds'][0]['outbounds'],['node'])
            self.assertEqual(cfg['outbounds'][1]['server'],ip)
            self.assertNotIn('bind_interface',cfg['outbounds'][1])
            adapter=Mock()
            adapter.check.return_value=activate.encode(cfg)
            activate.check_profile(adapter,{},ip,OLD,NEW)
            cfg['inbounds'][0]['route_exclude_address'].remove('2001:db8::1/128')
            adapter.check.return_value=activate.encode(cfg)
            with self.assertRaisesRegex(activate.Refused,'ADAPTED_BYPASS'):
                activate.check_profile(adapter,{},ip,OLD,NEW)
        self.assertEqual(orig,source())

    def test_literal_source_uses_the_selected_physical_device(self):
        def responses(args):
            return json.dumps([{'dev':'wlan0','prefsrc':NEW[1]}] if 'route' in args else
                              [{'addr_info':[{'local':NEW[1]}]}]).encode()
        with patch.object(activate,'run',side_effect=responses):
            activate.production_route(NEW[1],'wlan0')
            with self.assertRaisesRegex(activate.Refused,'PHYSICAL_ROUTE'):
                activate.production_route(NEW[1],'other')

    def test_transaction_fallback_or_restore(self):
        for mode in ('ipv6', 'ipv4', 'unreachable', 'no_confirmation'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
                base=Path(tmp).resolve()
                old=dict(username='fixture',version='old')
                manifest=base/'active'; manifest.write_bytes(activate.encode(old))
                state=base/'state'; state.mkdir()
                stage=base/'stage'; (stage/'reply').mkdir(parents=True)
                plan=dict(profiles={k:dict(username='fixture',version=k) for k in ('ipv4','ipv6')},
                          source='g',management=OLD,addresses=NEW)
                adapter=Mock();adapter.protected.return_value=manifest.read_bytes()
                adapter.validate_registration.side_effect=lambda v:v
                for attr,value in [('MANIFEST',manifest),('runtime',lambda:adapter),('validate_plan',Mock()),
                                   ('production_route',Mock()),('check_profile',Mock()),
                                   ('run',Mock())]:
                    stack.enter_context(patch.object(activate,attr,value))
                account=Mock(pw_uid=os.getuid(),pw_dir=str(base))
                stack.enter_context(patch.object(activate.pwd,'getpwnam',return_value=account))
                stack.enter_context(patch.object(activate.time,'sleep'))
                stack.enter_context(patch.object(activate.time,'monotonic',side_effect=
                                                  [0,60] if mode=='no_confirmation' else [0,1,2]))
                def verify(_):
                    active=json.loads(manifest.read_bytes())['version']
                    if mode=='unreachable' or (mode=='ipv4' and active=='ipv6'):
                        raise activate.Refused('NO_EGRESS')
                def owner(reg,source,action,arg):
                    if action=='inspect-link': return activate.encode(OLD)
                    self.assertEqual(action,'verify-egress')
                    return verify(arg)
                stack.enter_context(patch.object(activate,'service_owner',side_effect=owner))
                def publish(reg,folder,name,value):
                    if name=='challenge' and mode!='no_confirmation':
                        activate.write(folder/'accepted',value)
                stack.enter_context(patch.object(activate,'publish',side_effect=publish))
                stack.enter_context(patch.object(activate,'verify_network',side_effect=verify))
                if mode in ('ipv6','ipv4'):
                    activate.apply(state,plan,stage,b'fixture')
                    self.assertEqual((state/'status').read_text(),'confirmed-'+mode)
                    self.assertEqual(json.loads(manifest.read_bytes())['version'],mode)
                else:
                    with self.assertRaises(activate.Refused):
                        activate.apply(state,plan,stage,b'fixture')
                    self.assertEqual(manifest.read_bytes(),activate.encode(old))
                    self.assertEqual((state/'status').read_text(),'restored')

    def test_restore_refuses_unrelated_registration(self):
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp)
            for name in ('previous','ipv4','ipv6'):
                (state/(name+'.json')).write_bytes(activate.encode({'username':'fixture','version':name}))
            manifest=state/'runtime'; manifest.write_bytes(b'concurrent change')
            with patch.object(activate,'MANIFEST',manifest), self.assertRaisesRegex(activate.Refused,'CONCURRENT'):
                activate.restore(state)
            self.assertEqual(manifest.read_bytes(),b'concurrent change')


if __name__=='__main__':
    unittest.main()
