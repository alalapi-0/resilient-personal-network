import base64
import json
import os
from pathlib import Path
import tempfile
import unittest
import uuid
from urllib.parse import parse_qs, urlsplit

from scripts import refresh_device_profiles as devices
from scripts.lib import secure_client


def fixture_node():
    return {
        'schema': 'rpn.node.v1', 'name': 'fixture-reference', 'host': '192.0.2.43',
        'port': 2443, 'server_name': 'www.example.org', 'flow': 'xtls-rprx-vision',
        'uuid': str(uuid.UUID(int=2, version=4)),
        'public_key': base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip('='),
        'short_id': '00' * 8,
    }


class DeviceProfileTests(unittest.TestCase):
    def test_both_families_keep_policy_and_change_all_node_inputs(self):
        node = fixture_node()
        old = dict(node, host='192.0.2.90', port=8443, name='old-fixture',
                   server_name='old.example.org', short_id='11' * 8,
                   public_key=base64.urlsafe_b64encode(bytes(range(32, 64))).decode().rstrip('='),
                   uuid=str(uuid.UUID(int=3, version=4)))
        phone = secure_client.derive_profiles(old)['profiles']['singbox-linux-tun']
        phone['route']['final'] = next(o['tag'] for o in phone['outbounds'] if o['type'] == 'vless')
        before = json.dumps(phone)
        families = (node['host'], '2001:db8::2')
        files = devices.render(node, families, phone)
        self.assertEqual(before, json.dumps(phone))
        for version, address in zip((4, 6), families):
            obj = json.loads(files[f'iphone-singbox-ipv{version}.json'])
            self.assertEqual(obj['dns'], phone['dns'])
            self.assertEqual(obj['route'], phone['route'])
            self.assertEqual(obj['inbounds'], phone['inbounds'])
            vless = next(o for o in obj['outbounds'] if o['type'] == 'vless')
            self.assertEqual((address, node['port'], node['uuid']),
                             (vless['server'], vless['server_port'], vless['uuid']))
            self.assertEqual(node['server_name'], vless['tls']['server_name'])
            reality = vless['tls']['reality']
            self.assertEqual((node['public_key'], node['short_id']),
                             (reality['public_key'], reality['short_id']))
            link = urlsplit(files[f'vless-ipv{version}.txt'].decode().strip())
            self.assertEqual((address, node['port'], node['uuid']), (link.hostname, link.port, link.username))
            query = parse_qs(link.query)
            self.assertEqual(query['pbk'], [node['public_key']])
            self.assertEqual(query['sid'], [node['short_id']])
        with self.assertRaises(ValueError):
            devices.render(node, (old['host'], families[1]), phone)
        with self.assertRaises(ValueError):
            devices.render(node, (node['host'], old['host']), phone)
        phone['outbounds'].append({'type': 'shadowsocks', 'server': old['host']})
        with self.assertRaises(ValueError):
            devices.render(node, families, phone)

    def test_stable_publication_is_idempotent_and_rejects_changed_files(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            files = {'iphone-singbox-ipv4.json': b'{}\n', 'vless-ipv4.txt': b'fixture\n'}
            devices.publish(root, files)
            release = devices.current_release(root)
            self.assertEqual((root / 'current' / 'vless-ipv4.txt').read_bytes(), b'fixture\n')
            self.assertEqual((release / 'vless-ipv4.txt').stat().st_mode & 0o777, 0o600)
            devices.publish(root, files)
            self.assertEqual(devices.current_release(root), release)
            (release / 'vless-ipv4.txt').write_bytes(b'changed')
            with self.assertRaises(ValueError):
                devices.publish(root, files)
            self.assertEqual(devices.current_release(root), release)

    def test_refuses_foreign_pointer(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            os.symlink('some-other-directory', root / 'current')
            with self.assertRaises(ValueError):
                devices.current_release(root)
