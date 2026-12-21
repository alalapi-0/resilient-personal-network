import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from lib import patrol_transport as transport


class TransportTests(unittest.TestCase):
    def mesh_argv(self, ssh_config, *, peer='lab-root', address='100.64.0.9', exit_node=None):
        # Exercise the actual OpenSSH -G parser without making a connection.
        real_read = subprocess.check_output
        status = {'BackendState':'Running', 'Peer':{'fixture':{'HostName':peer,'TailscaleIPs':[address]}}}
        if exit_node:
            status['ExitNodeStatus'] = exit_node
        with tempfile.TemporaryDirectory() as fixture:
            conf = Path(fixture) / 'ssh-config'
            conf.write_text(ssh_config)
            def read(args, **kw):
                if args[0] == '/usr/bin/ssh':
                    self.assertIn('-G',args)
                    return real_read([args[0], '-F', str(conf), *args[1:]], **kw)
                self.assertEqual(args, ['/usr/bin/true','status','--json'])
                return json.dumps(status).encode()
            with mock.patch.object(transport,'TAILSCALE_BINS',('/usr/bin/true',)), \
                    mock.patch.object(subprocess,'check_output',side_effect=read):
                return transport.ssh_argv()

    def test_old_and_new_mesh_roles_use_only_the_verified_peer(self):
        mesh = '  HostName 100.64.0.9\n  Port 2401\n  User fixture\n  HostKeyAlias lab-root-verified\n'
        vps = '  HostName 127.0.0.1\n  ProxyCommand /usr/bin/false\n'
        for config, wanted in [
            ('Host lab-linux\n'+mesh,'lab-linux'),
            ('Host lab-linux-tailscale lab-linux-backup\n'+mesh+'Host lab-linux\n'+vps, 'lab-linux-tailscale')]:
            with self.subTest(wanted=wanted):
                args = self.mesh_argv(config)
                self.assertEqual(args[-1],wanted)
                self.assertIn('ProxyCommand=/usr/bin/true nc %h %p',args)
                self.assertIn('ControlPath=none',args)
                self.assertIn('HostName=100.64.0.9',args)
                self.assertIn('HostKeyAlias=lab-root-verified',args)
                self.assertEqual(args[-5:-1],['-p','2401','-l','fixture'])

    def test_wrong_explicit_target_or_unverified_peer_never_uses_daily_vps(self):
        mesh = 'Host lab-linux\n HostName 100.64.0.9\n User fixture\n HostKeyAlias lab-root-verified\n'
        for config, facts in [
            ('Host lab-linux-tailscale\n HostName 127.0.0.1\n'+mesh, {}),
            ('Host lab-linux\n HostName 127.0.0.1\n', {}),
            (mesh.replace('lab-root-verified','unexpected'), {}),
            (mesh,{'peer':'wrong-peer'}), (mesh,{'address':'100.64.0.10'}), (mesh,{'exit_node':{'Online':True}})]:
            with self.subTest(config=config, facts=facts), self.assertRaises(ValueError):
                self.mesh_argv(config, **facts)

    def test_route_priority_and_failed_pulls(self):
        sample = {"host": "lab-root"}
        for replies, answer in [([sample], (sample, "tailscale")),
                                ([None, sample], (sample, "verified_backup")),
                                ([None, None], (None, "unavailable"))]:
            with self.subTest(answer=answer), mock.patch.object(transport, "read_export",
                                                               side_effect=replies) as read:
                end = time.monotonic() + 10
                self.assertEqual(transport.fetch_with_route("unit", end), answer)
                calls = read.call_args_list
                self.assertEqual([call.args[0] for call in calls],
                                 ["tailscale", "verified_backup"][:len(replies)])
                self.assertLess(calls[0].args[2], end)
                if len(replies) == 2:
                    self.assertEqual(calls[1].args[2], end)

    def test_no_start_past_deadline_or_with_invalid_id(self):
        with mock.patch.object(transport, "read_export") as read:
            self.assertEqual(transport.fetch_with_route(deadline=time.monotonic() - 1),
                             (None, "unavailable"))
            self.assertEqual(transport.fetch("../sample"), None)
            read.assert_not_called()

    def test_bounded_read_and_process_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            worker = Path(directory) / "worker.py"
            with mock.patch.object(transport, "__file__", str(worker)):
                for body, expected in [("print('{}')", {}),
                                       ("print('[]')", None),
                                       ("print('{}'); raise SystemExit(1)", None),
                                       ("print(' ' * 262144 + '{}')", None)]:
                    worker.write_text(body)
                    self.assertEqual(transport.read_export("tailscale", None, time.monotonic() + 2),
                                     expected)
                worker.write_text("import time; time.sleep(10)")
                start = time.monotonic()
                self.assertIsNone(transport.read_export("verified_backup", None, start + 0.25))
                self.assertLess(time.monotonic() - start, 2)


if __name__ == "__main__":
    unittest.main()
