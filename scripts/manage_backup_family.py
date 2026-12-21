#!/usr/bin/env python3
"""Adopt or inspect a home Linux tunnel address family for the current VPS."""
import argparse
from functools import partial
import json
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib import backup_release, vps_registry as registry


class FamilyManagementError(RuntimeError):
    pass


def latest(candidate):
    if backup_release.current_candidate() != candidate:
        raise FamilyManagementError('FAMILY_REGISTRATION_CHANGED')


def wait_status(stage, candidate, receipt, waiting, ready, seconds=100):
    from lib.backup_family_linux import FamilyError
    limit = time.monotonic() + seconds
    while time.monotonic() < limit:
        try:
            result = stage(*candidate, 'status')
        except FamilyError as exc:
            if str(exc) != 'family_delivery_unconfirmed':
                raise
        else:
            if result.get('expected') != receipt:
                raise FamilyManagementError('FAMILY_RECEIPT_CHANGED')
            if result['status'] in ready:
                return result
            if result['status'] not in waiting:
                raise FamilyManagementError('FAMILY_TRANSACTION_STOPPED')
        time.sleep(2)
    raise FamilyManagementError('FAMILY_STATUS_TIMEOUT')


def restore(stage, candidate, receipt):
    from lib.backup_family_linux import FamilyError
    try:
        result = stage(*candidate, 'rollback', expected=receipt)
    except FamilyError as exc:
        if str(exc) != 'family_delivery_unconfirmed':
            raise
        result = {'status': 'rollback_pending'}
    if result['status'] == 'rollback_pending':
        result = wait_status(stage, candidate, receipt, {'rollback_pending', 'switching','switched','pending'},
                             {'rolled_back'})
    if result['status'] == 'unchanged':
        # A prepared upgrade leaves the previous release running. Its live
        # socket may still use IPv6, even if an earlier worker reported IPv4.
        observed = stage(*candidate, 'status')
        if observed.get('expected') != receipt:
            raise FamilyManagementError('FAMILY_RECEIPT_CHANGED')
        if observed['status'] != 'prepared' or observed.get('family') not in ('ipv4', 'ipv6'):
            raise FamilyManagementError('FAMILY_ROLLBACK_UNCONFIRMED')
        return {'status': 'unchanged', 'expected': receipt, 'family': observed['family']}
    if result['status'] != 'rolled_back' or result.get('expected') != receipt or result.get('family') != 'ipv4':
        raise FamilyManagementError('FAMILY_ROLLBACK_UNCONFIRMED')
    return result


def run(action, candidate, entry, stage, expected=None, *, via_current_backup=False):
    """Keep the independent management channel available throughout the cutover."""
    latest(candidate)
    if via_current_backup:
        from lib import backup_mac_adoption
        if backup_mac_adoption.preflight(candidate)['status'] != 'current':
            raise FamilyManagementError('FAMILY_MAC_NOT_CURRENT')
        stage = partial(stage, management='current-backup')
    if action == 'status':
        return stage(*candidate, 'status')
    baseline = entry.login('daily' if via_current_backup else 'management')

    def login():
        if entry.login('daily') != baseline:
            raise FamilyManagementError('FAMILY_DAILY_IDENTITY')
        entry.doctor()
        latest(candidate)

    if action == 'rollback':
        if expected is None:
            raise FamilyManagementError('FAMILY_RECEIPT_REQUIRED')
        result = restore(stage, candidate, expected)
        login()
        return result
    if action == 'verify':
        result = stage(*candidate, 'verify')
        if result['status'] != 'verified' or result.get('family') != 'ipv6':
            raise FamilyManagementError('FAMILY_IPV6_UNCONFIRMED')
        login()
        return result
    if action not in ('prepare', 'apply'):
        raise FamilyManagementError('FAMILY_ACTION')
    plan = stage(*candidate, 'prepare')
    if action == 'prepare' or plan['status'] == 'unavailable':
        return plan
    if plan['status'] == 'current':
        observed = stage(*candidate, 'status')
        if observed.get('family') == 'ipv6':
            verified = stage(*candidate, 'verify')
            if verified['status'] != 'verified':
                raise FamilyManagementError('FAMILY_IPV6_UNCONFIRMED')
        elif observed.get('family') != 'ipv4':
            raise FamilyManagementError('FAMILY_CURRENT_SOCKET_UNKNOWN')
        login()
        return dict(observed, status='current')
    if plan['status'] not in ('prepared', 'pending', 'switching', 'switched') or not re.fullmatch(
            '[0-9a-f]{32}', plan.get('expected', '')):
        raise FamilyManagementError('FAMILY_PLAN_UNCONFIRMED')
    token = plan['expected']
    if expected is not None and token != expected:
        raise FamilyManagementError('FAMILY_PLAN_CHANGED')
    latest(candidate)
    # On a lost reply the Linux deadline protects the previous working entry;
    # only this generation and exact receipt may be confirmed or reversed.
    try:
        if plan['status'] == 'prepared':
            from lib.backup_family_linux import FamilyError
            try:
                switched = stage(*candidate, 'apply', expected=token)
            except FamilyError as exc:
                if str(exc) != 'family_delivery_unconfirmed':
                    raise
                switched = {'status': 'pending'}
        else:
            switched = plan
        if switched['status'] in ('pending', 'switching'):
            switched = wait_status(stage, candidate, token, {'pending', 'switching', 'arming'},
                                   {'switched', 'confirmed'})
        if switched['status'] not in ('switched', 'confirmed', 'current'):
            raise FamilyManagementError('FAMILY_SWITCH_UNCONFIRMED')
        verified = stage(*candidate, 'verify')
        if verified.get('family') != 'ipv6' or verified['status'] != 'verified':
            raise FamilyManagementError('FAMILY_IPV6_UNCONFIRMED')
        login()
    except (Exception, KeyboardInterrupt):
        try:
            # A confirmed receipt could belong to a preceding, completed run.
            state = stage(*candidate, 'status')
            if state.get('expected') == token and state['status'] in ('pending','switching','switched'):
                restore(stage, candidate, token)
                login()
        except (Exception, KeyboardInterrupt):
            raise FamilyManagementError('FAMILY_RECOVERY_REQUIRED') from None
        raise
    if switched['status'] in ('current', 'confirmed'):
        return dict(verified, status='current', expected=token)
    # Once confirmation is sent, missing acknowledgement calls for a status
    # check on the next run. An uncertain commit cannot authorize rollback.
    try:
        confirmed = stage(*candidate, 'confirm', expected=token)
        if confirmed['status'] != 'confirmed':
            raise FamilyManagementError('FAMILY_CONFIRM_ACK_UNKNOWN')
    except (Exception, KeyboardInterrupt):
        try:
            observed = stage(*candidate, 'status')
            if not (observed['status'] == 'confirmed' and observed.get('expected') == token
                    and observed.get('family') == 'ipv6'):
                raise FamilyManagementError('FAMILY_CONFIRM_ACK_UNKNOWN')
            latest(candidate)
        except (Exception, KeyboardInterrupt):
            raise FamilyManagementError('FAMILY_CONFIRM_ACK_UNKNOWN') from None
    return dict(verified, status='confirmed', expected=token)


def public_result(result):
    # Runtime inputs and probes can carry actual addresses. Only these enumerated
    # observations and the opaque CAS receipt can leave this command.
    if result.get('status') not in ('legacy', 'previously_adopted', 'prepared', 'pending',
            'confirmed', 'rolled_back', 'current', 'unavailable', 'verified', 'switching', 'switched',
            'arming', 'rollback_pending', 'unchanged'):
        raise FamilyManagementError('FAMILY_STATUS_INVALID')
    out = {'status': result['status']}
    if 'family' in result:
        if result['family'] not in ('ipv4', 'ipv6', 'unknown'):
            raise FamilyManagementError('FAMILY_STATUS_INVALID')
        out['family'] = result['family']
    if 'expected' in result and result['expected'] is not None:
        if not re.fullmatch('[0-9a-f]{32}', result['expected']):
            raise FamilyManagementError('FAMILY_RECEIPT_INVALID')
        out['expected'] = result['expected']
    if 'deadline' in result and type(result['deadline']) is int:
        out['deadline'] = result['deadline']
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('status', 'prepare', 'apply', 'verify', 'rollback'))
    parser.add_argument('--expected-sha256', required=True)
    parser.add_argument('--receipt')
    parser.add_argument('--via-current-backup', action='store_true',
                        help='Use the already adopted strict backup SSH on this same VPS generation.')
    args = parser.parse_args()
    try:
        from lib.backup_family_linux import family_stage
        from rotate_backup_ssh import Entry
        root = registry.default_root() / 'backup-rotation'
        root.mkdir(mode=0o700, exist_ok=True)
        with registry.locked(root):
            candidate = backup_release.current_candidate()
            if candidate[1]['vps_registry_sha256'] != args.expected_sha256:
                raise FamilyManagementError('FAMILY_REGISTRATION_CHANGED')
            if args.receipt and not re.fullmatch('[0-9a-f]{32}', args.receipt):
                raise FamilyManagementError('FAMILY_RECEIPT_INVALID')
            result = public_result(run(args.action, candidate, Entry(candidate), family_stage,
                                       args.receipt, via_current_backup=args.via_current_backup))
            if args.via_current_backup:
                result['management_path'] = 'current_backup'
        print(json.dumps(result, sort_keys=True))
        return 0 if result['status'] != 'unavailable' else 78
    except (Exception, KeyboardInterrupt) as exc:
        reason = 'FAMILY_OPERATION_UNCONFIRMED'
        if type(exc) is FamilyManagementError or (
                type(exc).__name__ == 'FamilyError' and re.fullmatch('family_[a-z0-9_]{1,60}', str(exc))):
            reason = str(exc)
        print(json.dumps({'status': 'stopped', 'category': reason}))
        return 78


if __name__ == '__main__':
    sys.exit(main())
