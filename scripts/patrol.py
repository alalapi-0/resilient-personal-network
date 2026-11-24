#!/usr/bin/env python3
"""One bounded observation, local alert reconciliation, or read-only export."""
import argparse
import json
import os
from pathlib import Path
import platform
import pwd
import re
import signal
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from lib import patrol_state


class PatrolDeadline(BaseException):
    pass


def deadline(_signal, _frame):
    raise PatrolDeadline()


def mail_id(event):
    return (event["test_id"] + ":" if event["test_id"] else "") + event["id"]


def deliver(event):
    from lib.rotation_mail_client import queue_event
    return queue_event(mail_id(event), event["category"], event["host"],
                       event["time"], test=bool(event["test_id"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run", "export", "collect", "receipts"))
    parser.add_argument("--test-id", metavar="ID")
    parser.add_argument("--scenario", choices=("healthy", "transient", "failure"))
    args = parser.parse_args()
    if args.test_id is not None and not re.fullmatch("[a-zA-Z0-9_-]{1,32}", args.test_id):
        parser.error("invalid test ID")
    if bool(args.scenario) != bool(args.action == "run" and args.test_id):
        parser.error("a test run requires both --test-id and --scenario")
    os.umask(0o077)
    if os.geteuid() == 0:
        parser.error("run as the desktop or designated unprivileged Linux user")
    host = {"Darwin": "Mac", "Linux": "lab-root"}[platform.system()]
    directory = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".local/state/rpn-patrol"
    directory = directory / "tests" / args.test_id if args.test_id else directory / "production"
    signal.signal(signal.SIGALRM, deadline)
    started = time.monotonic()
    signal.alarm(90)
    if args.action == "receipts":
        if host != "Mac" or not args.test_id:
            parser.error("receipts requires a Mac test ID")
        from lib.rotation_mail_client import event_status
        state = patrol_state.read_state(directory, host, args.test_id)
        receipts = []
        for event in state["events"]:
            receipts.append(dict(mail=event_status(mail_id(event)), host=event["host"],
                                 test_id=args.test_id, event_time=event["time"],
                                 accepted_locally=bool(event.get("notified"))))
        print(json.dumps(receipts, separators=(",", ":")))
        return 0
    if args.action == "export":
        if not (directory / "state.json").is_file():
            return 1
        snapshot = patrol_state.read_state(directory, host, args.test_id)
        print(json.dumps(snapshot, ensure_ascii=True, separators=(",", ":")))
        return 0
    if args.action == "collect" and host != "Mac":
        parser.error("collect requires the Mac user session")
    with patrol_state.locked(directory) as acquired:
        if not acquired:
            return 0
        state = patrol_state.read_state(directory, host, args.test_id)
        if args.action == "run":
            if args.test_id:
                def probe(_host, retry=False):
                    if args.scenario == "healthy" or (args.scenario == "transient" and retry):
                        return "pass", "egress_match"
                    return "fail", "request_failed"
            else:
                from lib.patrol_probe import probe
            patrol_state.sample(directory, state, probe)
        if host == "Mac":
            from lib.patrol_transport import fetch_with_route
            patrol_state.deliver_pending(directory, state, deliver)
            remote, route = fetch_with_route(args.test_id, deadline=started + 81)
            patrol_state.reconcile(directory, state, remote, deliver, route=route)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except PatrolDeadline:
        print("patrol deadline exceeded", file=sys.stderr)
        sys.exit(75)
    except Exception:
        print("patrol could not complete", file=sys.stderr)
        sys.exit(1)
