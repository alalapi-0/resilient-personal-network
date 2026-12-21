"""Offline checks: no SSH connection, firewall command, or credential reads."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / 'scripts/lib/require_tty.sh'


class PersonalSSHTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='rpn-ssh-policy-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.key = self.root / 'fixture-key'
        self.key.write_text('placeholder-only; never used for authentication\n')
        self.key.chmod(0o600)
        self.hosts = self.root / 'fixture-known-hosts'
        self.hosts.write_text('# fixture, no real host data\n')
        self.hosts.chmod(0o600)
        self.env = {
            'PATH': '/usr/bin:/bin', 'HOME': str(self.root),
            'SSH_IDENTITY_FILE': str(self.key),
            'SSH_KNOWN_HOSTS_FILE': str(self.hosts),
            'SSH_AUTH_SOCK': '/nonexistent/corporate-agent',
        }

    def compose(self, **overrides):
        env = {**self.env, **overrides}
        return subprocess.run(
            ['/bin/bash', '-c',
             'set -eu; source "$1"; configure_ssh_auth_opts; printf "%s\\0" "${SSH_AUTH_OPTS[@]}"',
             'test', str(HELPER)], env=env, capture_output=True, check=False)

    def test_default_isolated_options(self):
        result = self.compose()
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        args = result.stdout.decode().rstrip('\0').split('\0')
        self.assertEqual(args[:4], ['-F', '/dev/null', '-i', str(self.key)])
        for option in ['IdentityAgent=none', 'IdentitiesOnly=yes',
                       'PreferredAuthentications=publickey', 'PasswordAuthentication=no',
                       'KbdInteractiveAuthentication=no', 'BatchMode=yes',
                       'StrictHostKeyChecking=yes', 'UpdateHostKeys=no', 'ForwardAgent=no',
                       'ClearAllForwardings=yes', 'ControlPath=none',
                       'ControlMaster=no', 'ControlPersist=no', 'AddKeysToAgent=no']:
            self.assertIn(option, args)
        self.assertNotIn('/nonexistent/corporate-agent', args)
        self.assertIn('UserKnownHostsFile=' + str(self.hosts), args)

    def test_openssh_resolves_no_ambient_identity_or_control(self):
        # -G only resolves options. It never opens a network connection.
        ssh_dir = self.root / '.ssh'
        ssh_dir.mkdir(mode=0o700)
        (ssh_dir / 'config').write_text(
            'Host *\n IdentityAgent /nonexistent/corporate-agent\n'
            ' IdentityFile /nonexistent/other-key\n ForwardAgent yes\n'
            ' StrictHostKeyChecking no\n ControlPath /nonexistent/old-master\n')
        composed = self.compose()
        self.assertEqual(composed.returncode, 0)
        args = composed.stdout.decode().rstrip('\0').split('\0')
        result = subprocess.run(['/usr/bin/ssh', '-G', *args, 'fixture.example'],
                                env=self.env, capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        lines = result.stdout.decode().splitlines()
        identities = [line for line in lines if line.startswith('identityfile ')]
        self.assertEqual(identities, ['identityfile ' + str(self.key)])
        self.assertIn('identityagent none', lines)
        self.assertIn('stricthostkeychecking true', lines)
        self.assertIn('forwardagent no', lines)
        self.assertIn('controlmaster false', lines)
        self.assertNotIn('controlpath /nonexistent/old-master', lines)

    def test_refuses_missing_identity_and_host_store(self):
        for overrides in [{'SSH_IDENTITY_FILE': ''},
                          {'SSH_IDENTITY_FILE': 'relative'},
                          {'SSH_KNOWN_HOSTS_FILE': 'relative'},
                          {'SSH_KNOWN_HOSTS_FILE': str(self.root / 'absent')}]:
            with self.subTest(overrides=overrides):
                result = self.compose(**overrides)
                self.assertNotEqual(result.returncode, 0)

    def test_refuses_symlink_identity(self):
        link = self.root / 'key-link'
        link.symlink_to(self.key)
        self.assertNotEqual(self.compose(SSH_IDENTITY_FILE=str(link)).returncode, 0)

    def test_refuses_password_askpass_and_control_reuse(self):
        for overrides in [{'SSH_AUTH_MODE': 'password'},
                          {'SSH_ASKPASS_MODE': 'macos'},
                          {'SSH_CONTROL_PATH': '/nonexistent/master'},
                          {'SSH_SECURITY_MODE': 'unknown'}]:
            with self.subTest(overrides=overrides):
                self.assertNotEqual(self.compose(**overrides).returncode, 0)

    def test_legacy_requires_explicit_selection(self):
        self.assertNotEqual(self.compose(SSH_IDENTITY_FILE='').returncode, 0)
        result = self.compose(SSH_IDENTITY_FILE='', SSH_SECURITY_MODE='legacy')
        self.assertEqual(result.returncode, 0)
        self.assertNotIn(b'-F\0/dev/null', result.stdout)


class FirewallTests(unittest.TestCase):
    def firewall_block(self, script):
        # Execute the real remote branch with a shell function standing in for ufw.
        # Matching if/fi keeps unrelated deployment effects out of this test.
        lines = (ROOT / 'scripts' / script).read_text().splitlines()
        start = next(i for i, line in enumerate(lines)
                     if line == 'if command -v ufw >/dev/null 2>&1; then')
        depth = 0
        for end in range(start, len(lines)):
            stripped = lines[end].strip()
            if stripped.startswith('if '):
                depth += 1
            elif stripped == 'fi':
                depth -= 1
            if depth == 0:
                return '\n'.join(lines[start:end + 1])
        self.fail('firewall branch not found')

    def test_active_inactive_error_and_existing_rule(self):
        cases = [
            ('Status: inactive\n', 0, False),
            ('Status: active\n', 0, True),
            ('Status: active\n443/tcp ALLOW Anywhere\n', 0, False),
            ('Status: active\n', 1, False),
            ('Status: not active\n', 0, False),
        ]
        for script in ['deploy_xray_config.sh', 'update_node_and_clients.sh']:
            block = self.firewall_block(script)
            for status, code, expect_allow in cases:
                with self.subTest(script=script, status=status, code=code):
                    env = {'PATH': '/usr/bin:/bin', 'FIXTURE_STATUS': status,
                           'FIXTURE_CODE': str(code), 'LC_ALL': 'POSIX'}
                    fake = '''set -euo pipefail
CONFIG_PORT=443
ufw() {
  if [ "$1" = status ]; then
    [ "${LC_ALL:-}" = C ] || return 9
    printf '%s' "$FIXTURE_STATUS"
    return "$FIXTURE_CODE"
  fi
  if [ "$1" = allow ]; then printf 'ALLOW_CALLED\\n' >&2; return 0; fi
  return 99
}
'''
                    result = subprocess.run(['/bin/bash', '-c', fake + block],
                                            env=env, capture_output=True, check=False)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    self.assertEqual(b'ALLOW_CALLED' in result.stderr, expect_allow)


if __name__ == '__main__':
    unittest.main()
