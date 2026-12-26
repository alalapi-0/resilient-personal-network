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
    if action in ('status','inspect-runtime'):
        return stage(*candidate, action)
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


def stage_tunnel(candidate, entry, stage):
    """Prepare only the confirmed same-generation predecessor. Never arm a switch.

    Use the existing registered two-hop login for the large worker payload.
    A lost prepare response is followed only by a read of this exact proposal.
    """
    from lib.backup_family_linux import FamilyError

    def step(action):
        if action not in ('inspect-runtime','status','prepare'):
            raise FamilyManagementError('FAMILY_ACTION')
        result = public_result(run(action,candidate,entry,stage,via_current_backup=True))
        latest(candidate)
        return result

    before = step('inspect-runtime')
    if before['status']=='current':
        return before
    family = before.get('family')
    if before['status']!='predecessor_verified' or family not in ('ipv4','ipv6'):
        raise FamilyManagementError('FAMILY_UNVERIFIED_RUNTIME')
    observed = step('status')
    if observed.get('family')!=family or observed['status'] not in ('previously_adopted','prepared'):
        raise FamilyManagementError('FAMILY_SOURCE_CHANGED')
    if observed['status']=='previously_adopted':
        try:
            pending = step('prepare')
        except FamilyError as error:
            if str(error)!='family_delivery_unconfirmed':
                raise
            pending = None
        observed = step('status')
        if pending is not None and observed!=pending:
            raise FamilyManagementError('FAMILY_RECEIPT_CHANGED')
    if observed['status']!='prepared' or not observed.get('expected') or observed.get('family')!=family:
        raise FamilyManagementError('FAMILY_PROPOSAL_UNCONFIRMED')
    live = step('inspect-runtime')
    if live['status']!='predecessor_verified' or live.get('family')!=family:
        raise FamilyManagementError('FAMILY_SOURCE_CHANGED')
    return dict(status='prepared',family=family)


def upgrade_tunnel(candidate,entry,stage):
    """One explicit maintenance action. Never invoked by an inspection or scheduled tick."""
    from lib import backup_mac_adoption as mac, backup_linux_adoption as linux
    from lib.backup_family_linux import maintenance_matches
    import install_rotation_maintenance as install
    import contextlib
    import io

    latest(candidate)
    if mac.preflight(candidate)['status']!='current':
        raise FamilyManagementError('FAMILY_MAC_NOT_CURRENT')
    baseline=entry.login('management')
    if entry.login('daily')!=baseline:
        raise FamilyManagementError('FAMILY_DAILY_IDENTITY')
    state=stage(*candidate,'inspect-runtime')
    if state['status'] not in ('predecessor_verified','current'):
        raise FamilyManagementError('FAMILY_UNVERIFIED_RUNTIME')
    if state['status']=='predecessor_verified' and state.get('idle') is not True:
        raise FamilyManagementError('FAMILY_LIVE_SESSIONS')
    latest(candidate)
    if not maintenance_matches():
        with contextlib.redirect_stdout(io.StringIO()):
            install.manage('upgrade-tunnel')
        if not maintenance_matches():
            raise FamilyManagementError('FAMILY_MAC_MAINTENANCE_UNVERIFIED')
    latest(candidate)
    if state['status']=='predecessor_verified':
        result=run('apply',candidate,entry,stage)
        if result['status'] not in ('current','confirmed'):
            raise FamilyManagementError('FAMILY_RUNTIME_NOT_ADOPTED')
    else:
        result=state
        entry.doctor()
    verify=linux.linux_stage(*candidate,'verify')
    after=stage(*candidate,'inspect-runtime')
    if (verify.get('status')!='current' or after['status']!='current'
            or not all(verify.get(k) is True for k in ('live_exec','physical_socket','linger'))
            or after.get('family') not in ('ipv4','ipv6') or verify.get('address_family')!=after['family']
            or entry.login('management')!=baseline or entry.login('daily')!=baseline or not maintenance_matches()):
        raise FamilyManagementError('FAMILY_RUNTIME_UNCONFIRMED')
    latest(candidate)
    return dict(status=result['status'],family=after['family'])


def public_result(result):
    # Runtime inputs and probes can carry actual addresses. Only these enumerated
    # observations and the opaque CAS receipt can leave this command.
    if result.get('status') not in ('predecessor_verified', 'legacy', 'previously_adopted', 'prepared', 'pending',
            'confirmed', 'rolled_back', 'current', 'unavailable', 'verified', 'switching', 'switched',
            'arming', 'rollback_pending', 'unchanged'):
        raise FamilyManagementError('FAMILY_STATUS_INVALID')
    out = {'status': result['status']}
    if type(result.get('idle')) is bool:
        out['idle'] = result['idle']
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
    parser.add_argument('action', choices=('status', 'inspect-runtime', 'stage-tunnel', 'upgrade-tunnel', 'prepare', 'apply', 'verify', 'rollback'))
    parser.add_argument('--expected-sha256')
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
            if args.expected_sha256 is not None or args.action not in ('inspect-runtime','stage-tunnel','upgrade-tunnel'):
                if candidate[1]['vps_registry_sha256'] != args.expected_sha256:
                    raise FamilyManagementError('FAMILY_REGISTRATION_CHANGED')
            if args.receipt and not re.fullmatch('[0-9a-f]{32}', args.receipt):
                raise FamilyManagementError('FAMILY_RECEIPT_INVALID')
            if args.action=='stage-tunnel':
                if args.via_current_backup or args.receipt:
                    raise FamilyManagementError('FAMILY_ACTION')
                result=public_result(stage_tunnel(candidate,Entry(candidate),family_stage))
            elif args.action=='upgrade-tunnel':
                if args.via_current_backup or args.receipt:
                    raise FamilyManagementError('FAMILY_INDEPENDENT_LINK_REQUIRED')
                result=public_result(upgrade_tunnel(candidate,Entry(candidate),family_stage))
            else:
                result = public_result(run(args.action, candidate, Entry(candidate), family_stage,
                                           args.receipt, via_current_backup=args.via_current_backup))
            if args.action=='inspect-runtime':
                from lib.backup_family_linux import maintenance_matches
                result['mac_maintenance_matches']=maintenance_matches()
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
