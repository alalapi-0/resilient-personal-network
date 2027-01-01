#!/usr/bin/python3
"""Run on the owner's Mac. No profile or service changes. iPhone evidence is separate."""
import argparse
import datetime as dt
import ipaddress
import subprocess
import sys
import time
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import check_stability_macos as receiver
    from lib import patrol_probe as patrol
else:
    from . import check_stability_macos as receiver
    from .lib import patrol_probe as patrol

audit = receiver.audit


def matched(path):
    """Use only the active Shadowrocket loopback path. No ambient curl defaults."""
    root = receiver.home.vps_registry
    entry, generation = root._load(root.root_directory(root.default_root()))
    expected = ipaddress.IPv4Address(entry["endpoint"])
    code, raw = audit.command([
        "/usr/bin/curl", "-q", "-4", "--silent", "--proto", "=https", "--connect-timeout", "4",
        "--max-time", "5", "--max-filesize", "64", "--write-out", "\n%{http_code}",
        *path, "https://" + patrol.OBSERVERS[0] + "/"], 6)
    body, _, status = raw.rpartition(b"\n")
    if code or status != b"200" or len(body) > 64:
        return None
    if ipaddress.IPv4Address(body.strip().decode("ascii")) != expected:
        return None
    return generation


def mac_sample():
    row = {"time": dt.datetime.now(audit.BJ).isoformat(timespec="seconds"),
           "path": "unverified", "targets": {}}
    try:
        path, error = patrol.mac_path()
        if error or not path:
            return row
        row["path"] = "egress_unverified"
        generation = matched(path)
        if not generation:
            return row
        row["path"] = "continuity_unverified"
        for key, (host, endpoint) in audit.TARGETS.items():
            if patrol.mac_path() != (path, None):
                return row
            code, raw = audit.command([
                "/usr/bin/curl", "-q", "--silent", "--proto", "=https", *path,
                "--connect-timeout", "5", "--max-time", "8", "--max-filesize", "4194304",
                "--output", "/dev/null", "--write-out",
                "%{http_code} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total} %{ssl_verify_result}",
                "https://" + host + endpoint], 10)
            metrics = {"connect": "unknown", "tls": "skipped", "http": "skipped"}
            audit.parse_https(metrics, key, code, raw)
            row["targets"][key] = metrics
        if patrol.mac_path() == (path, None) and matched(path) == generation:
            row["path"] = "matched"
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
        pass
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--date", type=dt.date.fromisoformat, required=True)
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("Mac only")
    mac = mac_sample()
    # Write this sample even if the subsequent independent transport is unavailable.
    receiver.save({"mac_shadowrocket": mac}, mac_sample=True)
    print("Mac sample saved:", mac["path"], flush=True)
    try:
        for attempt in range(2):
            if attempt:
                time.sleep(15)
            if not receiver.linux_sample(args.date.isoformat()):
                return 1
    except receiver.HostKeyError:
        print("SSH identity unverified. Stopped.")
        return 1
    return receiver.home.main(["--diagnose", "--save"])


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit("Observation not confirmed. Private diagnostics suppressed.")
