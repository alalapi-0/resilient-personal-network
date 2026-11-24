import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import rotation_management as management


class ManagementAdoptionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.folder = self.root/'candidate'
        self.folder.mkdir(mode=0o700)
        self.candidate = self.folder/'candidate.json'
        self.pin = self.folder/'known_hosts'
        self.old_pin = self.root/'previous-host'
        key = self.root/'fixture-identity'
        self.write(key,b'fixture material\n')
        self.write(self.old_pin,b'192.0.2.1 ssh-ed25519 AAAAfake-old\n')
        self.write(self.pin,b'192.0.2.2 ssh-ed25519 AAAAfake-new\n')
        self.previous = dict(schema=1,endpoint='192.0.2.1',username='fixture',ssh_port=22,
                             identity_file=str(key),known_hosts_file=str(self.old_pin))
        self.original = management.registry.encode(self.previous)
        self.old_sha = hashlib.sha256(self.original).hexdigest()
        self.write(self.root/'current-vps.json',self.original)
        self.write(self.candidate,b'{"ssh_port":22}\n')
        self.mock(management,'candidate_addresses',return_value=['192.0.2.2','2001:db8::2'])
        self.mock(management.registry,'default_root',return_value=self.root)
        self.mock(management.registry,'load',return_value=(self.previous,self.old_sha))
        self.worker = self.mock(management,'run_tool')

    def mock(self,module,name,**kwargs):
        patcher = patch.object(module,name,**kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    @staticmethod
    def write(path,raw):
        path.write_bytes(raw)
        path.chmod(0o600)

    def test_no_independent_channel_preserves_registration_and_old_image(self):
        self.mock(management.patrol_transport,'ssh_argv',side_effect=ValueError('mesh unavailable'))
        with self.assertRaisesRegex(management.ManagementError,'INDEPENDENT_HOME_SSH_REQUIRED'):
            management.adopt(self.candidate,self.pin)
        self.assertEqual((self.folder/'previous-vps.json').read_bytes(),self.original)
        self.assertEqual((self.root/'current-vps.json').read_bytes(),self.original)
        self.worker.assert_not_called()

    def test_previous_key_cannot_pin_new_host(self):
        self.write(self.pin,b'192.0.2.2 ssh-ed25519 AAAAfake-old\n')
        with self.assertRaisesRegex(management.ManagementError,'INDEPENDENT_HOST_PIN_REQUIRED'):
            management.adopt(self.candidate,self.pin)
        self.worker.assert_not_called()

    def test_stale_order_cannot_save_another_instances_registry_as_its_preimage(self):
        self.write(self.folder/'previous-digest', b'0'*64+b'\n')
        with self.assertRaisesRegex(management.ManagementError,'PREVIOUS_DIGEST_CHANGED'):
            management.adopt(self.candidate,self.pin)
        self.assertFalse((self.folder/'previous-vps.json').exists())
        self.worker.assert_not_called()

    def test_single_target_pin_file_rejects_an_additional_wildcard(self):
        self.write(self.pin, self.pin.read_bytes()+b'* ssh-ed25519 AAAAunrelated\n')
        with self.assertRaisesRegex(management.ManagementError,'INDEPENDENT_HOST_PIN_REQUIRED'):
            management.adopt(self.candidate,self.pin)
        self.worker.assert_not_called()

    def test_registered_candidate_preserves_original_preimage_on_resume(self):
        public = dict(self.previous,endpoint='192.0.2.2',known_hosts_file=str(self.pin))
        current = management.registry.encode(public)
        new_sha = hashlib.sha256(current).hexdigest()
        self.write(self.root/'current-vps.json',current)
        self.write(self.folder/'previous-vps.json',self.original)
        self.write(self.folder/management.SPEC,b'{}\n')
        management.registry.load.return_value = (public,new_sha)
        self.mock(management.patrol_transport,'ssh_argv',return_value=['test-transport'])
        self.mock(management,'remote_args',return_value=['lab-root','fixture'])
        reply = dict(status='verified',route='physical-direct',home_tunnel_family='ipv4',
                     mac_daily_login='verified',linux_tunnel='verified',vps_account_listener='verified')
        self.worker.side_effect = [{},reply]
        actual = management.adopt(self.candidate,self.pin)
        self.assertEqual(actual['status'],'verified')
        self.assertEqual([call.args[1][0] for call in self.worker.call_args_list],['backup-prepare','verify'])
        self.assertEqual((self.folder/'previous-vps.json').read_bytes(),self.original)
        self.assertEqual(json.loads((self.folder/'proposed-vps.json').read_bytes()),public)


if __name__=='__main__':
    unittest.main()
