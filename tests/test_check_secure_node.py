"""Offline tests. No real keychain, binary, listener, or HTTPS requests."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import MagicMock, patch


spec = importlib.util.spec_from_file_location(
    'check_secure_node', Path(__file__).resolve().parents[1] / 'scripts/check_secure_node.py')
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class SecureNodeCheckTests(unittest.TestCase):
    def setUp(self):
        self.runtime = MagicMock()
        self.runtime.verify.return_value = (None, 'fixture-binary', None, None)
        self.client = MagicMock()
        self.client.load_keychain.return_value = {'node': {'host': '192.0.2.1'}}
        self.client.validate_node.side_effect = lambda node: node
        self.client.derive_profiles.return_value = {'profiles': {'singbox-mixed-test': {}}}
        modules = {'registered_runtime': self.runtime, 'secure_client': self.client}
        for name, replacement in (
                ('module', modules.__getitem__), ('socket', MagicMock()),
                ('subprocess', MagicMock())):
            guard = patch.object(probe, name, replacement)
            guard.start()
            self.addCleanup(guard.stop)
        probe.socket.socket.return_value.__enter__.return_value.getsockname.return_value = ('127.0.0.1', 12345)
        probe.subprocess.SubprocessError = subprocess.SubprocessError
        probe.subprocess.TimeoutExpired = subprocess.TimeoutExpired
        self.run = probe.subprocess.run
        self.start = probe.subprocess.Popen
        self.start.return_value.poll.return_value = None

    def cli(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = probe.main(['fixture-name'])
        self.assertNotIn('private-marker', out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def test_registration_failure_stops_before_keychain_or_socket(self):
        self.runtime.verify.side_effect = ValueError('private-marker')
        code, out, err = self.cli()
        self.assertEqual((code, out), (78, ''))
        self.assertIn('registered local runtime unverified, node not tested', err)
        with self.assertRaises(probe.RuntimeUnverified):
            probe.run_check_node({})
        self.client.load_keychain.assert_not_called()
        probe.socket.socket.assert_not_called()
        self.run.assert_not_called()
        self.start.assert_not_called()

    def test_configuration_failure_cannot_start_proxy(self):
        for result in (subprocess.CompletedProcess([], 1), subprocess.TimeoutExpired('private-marker', 15)):
            with self.subTest(cause=type(result).__name__):
                self.run.side_effect = [result]
                code, out, err = self.cli()
                self.assertEqual((code, out), (78, ''))
                self.assertIn('local configuration check did not pass, node not tested', err)
                self.start.assert_not_called()

    def test_all_requests_ignore_curlrc_and_use_explicit_loopback_proxy(self):
        self.run.side_effect = [subprocess.CompletedProcess([], 0, body) for body in (
            b'', b'192.0.2.1\n200', b'{"Status":0,"Answer":[{}]}\n200', b'\n401', b'\n200')]
        code, out, err = self.cli()
        self.assertEqual((code, err), (0, ''))
        self.assertTrue(json.loads(out)['egress_match'])
        calls = [item.args[0] for item in self.run.call_args_list]
        self.assertEqual(calls[0], ['fixture-binary', 'check', '-c', 'stdin'])
        self.assertEqual(len(calls), 5)
        for args in calls[1:]:
            self.assertEqual(args[:2], ['/usr/bin/curl', '-q'])
            self.assertEqual(args[args.index('--proxy') + 1], 'socks5h://127.0.0.1:12345')
            self.assertEqual(args[args.index('--noproxy') + 1], '')
        self.start.return_value.terminate.assert_called_once_with()

    def test_egress_mismatch_still_fails_and_cleans_up(self):
        self.run.side_effect = [subprocess.CompletedProcess([], 0),
                                subprocess.CompletedProcess([], 0, b'private-marker\n200')]
        code, out, err = self.cli()
        self.assertEqual((code, out), (1, ''))
        self.assertNotIn('node not tested', err)
        self.start.return_value.terminate.assert_called_once_with()
