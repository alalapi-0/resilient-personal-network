#!/usr/bin/env python3
"""Register a VPS locally, or explicitly adopt it for backup SSH in the same operation."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib import backup_release, vps_registry


def backup_reason(error):
    safe = {'CAS_MISMATCH', 'BACKUP_REQUIRES_IPV4', 'BACKUP_ENDPOINT_PIN_MISSING', 'PREVIOUS_VPS_KEY_REUSED',
            'BACKUP_ADOPTION_SOURCE_MISSING', 'INVALID_CANDIDATE_POINTER', 'INVALID_BACKUP_GENERATION',
            'CANDIDATE_RETAINED_ASSET_CHANGED', 'CANDIDATE_ASSET_PATH_MISMATCH', 'CANDIDATE_IDENTITY_CHANGED',
            'CANDIDATE_VPS_MISMATCH', 'UNSAFE_GENERATOR', 'UNSAFE_DOCTOR', 'PREVIOUS_ADOPTION_CHANGED'}
    if isinstance(error, vps_registry.RegistryError) and str(error) in safe:
        return str(error)
    if isinstance(error, FileNotFoundError):
        return 'REQUIRED_BACKUP_REFERENCE_MISSING'
    return 'BACKUP_PREPARATION_OR_VALIDATION_FAILED'


def adopt_registered_backup(digest, spec):
    process = subprocess.run(
        [sys.executable, '-I', '-B', str(Path(__file__).with_name('rotate_backup_ssh.py')),
         'apply', '--expected-sha256', digest, '--vps-spec', str(spec)],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    result = json.loads(process.stdout)
    if (process.returncode == 0 and result.get('status') == 'adopted'
            and result.get('route') == 'physical-direct'
            and all(result.get(field) == 'verified' for field in
                    ('mac_daily_login', 'linux_tunnel', 'vps_account_listener'))):
        return result, True
    return {'status': 'stopped', 'category': result.get('category', 'ACTIVATION_UNCONFIRMED'),
            'resume': 'rotate_backup_ssh.py prepare'}, False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('register', 'recover', 'show', 'status', 'backup-prepare', 'backup-status'))
    parser.add_argument('--expected-sha256')
    parser.add_argument('--backup-vps-spec', type=Path, metavar='FILE',
                        help='With register, also adopt and test backup SSH using the private VPS specification.')
    args = parser.parse_args()
    try:
        if args.backup_vps_spec is not None:
            if args.command != 'register' or not args.expected_sha256:
                parser.error('--backup-vps-spec requires register and the current --expected-sha256')
            spec_data = json.loads(vps_registry.read_public(args.backup_vps_spec))
            if set(spec_data) != {'sshd_config', 'account_home', 'service', 'expected_sha256'}:
                raise vps_registry.RegistryError('INVALID_VPS_SPEC')
        if args.command == 'register':
            result = vps_registry.register(sys.stdin.buffer.read(vps_registry.MAX_BYTES + 1), args.expected_sha256)
        elif args.command == 'recover':
            result = vps_registry.recover(args.expected_sha256)
        elif args.command in ('backup-prepare', 'backup-status'):
            result = backup_release.inspect(prepare=args.command == 'backup-prepare', expected=args.expected_sha256)
            if args.command == 'backup-prepare' and result['candidate'] != 'verified':
                print(json.dumps(result, sort_keys=True))
                return 78
        else:
            if args.expected_sha256 is not None:
                raise vps_registry.RegistryError('UNEXPECTED_OPTION')
            result = vps_registry.status()
        if args.command in ('register', 'recover'):
            # The central commit has already happened. Always report that fact if a dependent fails.
            try:
                result['backup_ssh'] = backup_release.inspect(prepare=True, expected=result['sha256'])
            except Exception as error:
                result['backup_ssh'] = {'candidate': 'prepare_failed', 'adoption': 'not_verified',
                                        'resume': 'backup-prepare', 'reason': backup_reason(error)}
                print(json.dumps(result, sort_keys=True))
                return 78
            if args.backup_vps_spec is not None:
                try:
                    activation, success = adopt_registered_backup(result['sha256'], args.backup_vps_spec)
                except (OSError, ValueError, KeyboardInterrupt):
                    activation, success = {'status': 'unconfirmed', 'resume': 'rotate_backup_ssh.py prepare'}, False
                result['backup_ssh']['activation'] = activation
                if not success:
                    print(json.dumps(result, sort_keys=True))
                    return 78
                result['backup_ssh'].update(mac_doctor='candidate_adopted', mac_ssh_include='verified',
                                            linux_tunnel='verified', vps_account_listener='verified',
                                            fresh_two_hop_login='verified')
            elif (result['backup_ssh']['candidate'] == 'verified'
                  and result['backup_ssh']['mac_doctor'] != 'candidate_adopted'):
                result['backup_ssh']['next_action'] = 'rotate_backup_ssh.py prepare'
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception as error:
        # Parser and subprocess exception text can contain endpoint/path/input.
        result = {'status': 'rejected'}
        if args.command in ('backup-prepare', 'backup-status'):
            result['reason'] = backup_reason(error)
        print(json.dumps(result))
        return 78


if __name__ == '__main__':
    sys.exit(main())
