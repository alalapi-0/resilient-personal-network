import base64
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import check_home_candidate as probe


def node():
    return {'schema': 'rpn.node.v1', 'host': '192.0.2.5', 'port': 8443,
            'uuid': str(uuid.UUID(int=4, version=4)), 'flow': 'xtls-rprx-vision',
            'server_name': 'www.example.com', 'public_key': base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip('='),
            'short_id': '0011', 'name': 'fixture'}


class CandidateTests(unittest.TestCase):
    def test_profile_is_single_proxy_and_transport_port_only_from_node(self):
        n = node()
        payload = probe.prepare(n, [n['host'], '2001:db8::5'])
        conf = payload['config']
        self.assertEqual([x['type'] for x in conf['outbounds']], ['vless'])
        self.assertEqual(conf['outbounds'][0]['server_port'], 8443)
        self.assertEqual(conf['route']['final'], conf['outbounds'][0]['tag'])
        self.assertEqual(conf['inbounds'][0]['listen'], '127.0.0.1')
        self.assertEqual(payload['egress'], n['host'])
        with self.assertRaises(ValueError):
            probe.prepare(n, ['192.0.2.12', '2001:db8::12'])

    def test_iproute_socket_binding_spellings_and_child_identity(self):
        for source in ('[2001:db8::8]%wlan0:1444', '[2001:db8::8%wlan0]:1444'):
            rows = f'0 0 {source} [2001:db8::1]:8443 users:(("sing-box",pid=42,fd=8))\n'.encode()
            with patch.object(probe, 'system', return_value=rows) as run:
                self.assertTrue(probe.owned_dial(42, '2001:db8::1', 8443, 'wlan0', {'2001:db8::8'}))
                self.assertIn('[2001:db8::1]', run.call_args.args[0])
                self.assertFalse(probe.owned_dial(4, '2001:db8::1', 8443, 'wlan0', {'2001:db8::8'}))
                self.assertFalse(probe.owned_dial(42, '2001:db8::1', 8443, 'tailscale0', {'2001:db8::8'}))

    def test_tls_egress_and_physical_socket_are_each_required(self):
        result = {'config_check': True, 'listener_owned': True, 'physical_socket': True, 'cleanup': 'complete',
                  'egress_ipv4': {'matched': True, 'tls_verified': True}, 'openai_api': {'http': 401, 'tls_verified': True},
                  'chatgpt': {'http': 403, 'tls_verified': True}}
        self.assertTrue(probe.assess(result))
        for k, val in [('physical_socket', False), ('cleanup', 'unconfirmed'),
                       ('openai_api', {'http': 401, 'tls_verified': False}), ('egress_ipv4', {'matched': False})]:
            self.assertFalse(probe.assess(dict(result, **{k: val})))

    def test_unguarded_or_non_global_addresses_are_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'public.json'
            path.write_text(json.dumps({'schema': 1, 'ipv4': '127.0.0.1', 'ipv6': '::1', 'ssh_port': 22}))
            for mode in (0o644, 0o600):
                path.chmod(mode)
                with self.assertRaises(ValueError):
                    probe.candidate_addresses(path)


if __name__ == '__main__':
    unittest.main()
