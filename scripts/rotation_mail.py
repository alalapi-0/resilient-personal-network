#!/usr/bin/env python3
"""Inspect the current center, or send one explicitly marked owner test."""
import argparse
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib import rotation_mail_client as mail


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    commands.add_parser('status')
    commands.add_parser('test')
    check = commands.add_parser('receipt')
    check.add_argument('test_id')
    args = parser.parse_args()
    if args.action == 'status':
        entry, _ = mail.registry.load()
        with tempfile.NamedTemporaryFile(dir=mail.directory()) as conf:
            conf.write(mail.registry.render(entry))
            conf.flush()
            answer = mail.exchange(conf.name, 'status')
        if answer.get('schema') != 1 or answer.get('status') != 'ready':
            raise ValueError('center status unverified')
        print(json.dumps({k: answer[k] for k in ('smtp_ready', 'queued', 'smtp_accepted',
                                                 'delivery_uncertain', 'permanent_failure')}))
        return
    if args.action == 'test':
        test_id = 'mail-test-' + secrets.token_hex(6)
        if not mail.queue_event(test_id, 'delivery_test', 'Mac', int(time.time()), test=True):
            raise ValueError('queue full')
    else:
        test_id = args.test_id
        if not re.fullmatch('mail-test-[a-f0-9]{12}', test_id):
            raise ValueError('invalid test label')
    try:
        mail.flush()
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    print(json.dumps(dict(test_id=test_id, event_id=mail.wire_id(test_id),
                          status=mail.event_status(test_id))))


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        sys.exit('mail_center_or_input_unverified')
