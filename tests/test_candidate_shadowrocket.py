import base64
import ipaddress
import stat
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from scripts import export_candidate_shadowrocket as export


class CandidateExportTests(unittest.TestCase):
    def setUp(self):
        self.node = dict(schema='rpn.node.v1', host='192.0.2.21', port=7443,
                         uuid='00000000-0000-4000-8000-000000000001', flow='xtls-rprx-vision',
                         server_name='fixture.example', public_key=base64.urlsafe_b64encode(bytes(32)).decode()[:-1],
                         short_id='1234abcd', name='fixture')
        self.addresses = [self.node['host'],'2001:db8::21']

    def files(self):
        return export.render(self.node,self.addresses,'192.0.2.30','fixture')

    def test_two_independent_node_imports_and_credential_free_policy(self):
        files = self.files()
        for address in self.addresses:
            family = 'IPv'+str(ipaddress.ip_address(address).version)
            uri = urlsplit(files[family+'-node.txt'].decode().strip())
            self.assertEqual((uri.hostname,uri.port,uri.username), (address,7443,self.node['uuid']))
            self.assertEqual(parse_qs(uri.query), dict(encryption=['none'], flow=[self.node['flow']], security=['reality'],
                             sni=['fixture.example'],fp=['chrome'],pbk=[self.node['public_key']],
                             sid=[self.node['short_id']],type=['tcp'],headerType=['none']))
            policy = files[uri.fragment+'-rules.conf'].decode()
            self.assertIn('proxy = select, '+uri.fragment+', direct',policy)
            self.assertNotIn('[Proxy]\n',policy)
            for field in ('uuid','public_key','short_id','server_name'):
                self.assertNotIn(self.node[field],policy)
            self.assertTrue(policy.rstrip().endswith('FINAL,PROXY'))
            for net in ['100.64.0.0/10','fd7a:115c:a1e0::/48','192.0.2.30/32','192.0.2.21/32','2001:db8::21/128']:
                self.assertIn(net+',DIRECT,no-resolve',policy)
            self.assertIn('DOMAIN-SUFFIX,openai.com,proxy',policy)
            self.assertIn('GEOIP,CN,direct',policy)
        self.assertIn(b'@[2001:db8::21]:7443',files['IPv6-node.txt'])

    def test_reject_mismatched_candidate_and_public_output_directory(self):
        with self.assertRaises(ValueError):
            export.render(self.node,['192.0.2.22',self.addresses[1]],'192.0.2.30','fixture')
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp).resolve()
            folder=export.write_private(base,self.files())
            self.assertEqual(stat.S_IMODE(folder.stat().st_mode),0o700)
            for path in folder.iterdir():
                self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
            base.chmod(0o755)
            with self.assertRaises(ValueError):
                export.write_private(base,self.files())
