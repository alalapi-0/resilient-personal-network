#!/usr/bin/env python3
"""Run from the owner's Mac. No service changes, purchases or Codex starts.

Collect only the Linux audit allowlist. Optionally validate and stage the phone
trial using the approved private validator. Neither action changes active VPNs.
"""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

if __package__:
    from . import linux_model_log_audit as audit, prepare_iphone_fallback as phone
    from . import stability_home_check as home
    from .lib import patrol_transport
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import linux_model_log_audit as audit
    import prepare_iphone_fallback as phone
    import stability_home_check as home
    from lib import patrol_transport


ROOT = Path(__file__).resolve().parents[1]
SOURCES = {*audit.JOURNALS, "codex_cli", "codex_desktop", "codex_runtime"}
LEGACY_SOURCES = {"proxy", "links", "resolver", "kernel", "codex_cli", "codex_desktop", "codex_runtime"}
ISSUES = set("""no_offset payload_skipped outside_day query_timeout journal_unavailable
    journal_warning_or_restricted query_failed no_visible_entries row_limit unusable_row
    unparsed_lines invalid_timestamp unsafe_directory directory_unreadable no_log_files
    file_limit byte_limit unsafe_file line_limit file_unreadable
    runtime_missing runtime_unsafe runtime_schema runtime_wal runtime_query runtime_empty""".split())
SIGNALS = {prefix + key for key in audit.PATTERNS for prefix in ("", "model_", "other_app_")}
LEGACY_TIMING = {"dns_ms", "connect_ms", "tls_ms", "total_ms", "http_status"}
FIRST_BYTE_TIMING = {"ttfb_ms", "tls_to_first_byte_ms", "after_first_byte_ms"}
TIMING = LEGACY_TIMING | FIRST_BYTE_TIMING
PHASES = {"dns", "route", "connect", "tls", "http"}


class HostKeyError(ValueError):
    """No subsequent network action is safe after an SSH identity failure."""


def check_ssh_identity(stderr):
    message = (stderr or b"").lower()
    if any(x in message for x in (b"host key verification failed", b"host identification has changed",
                                   b"host key has changed", b"revoked host key")):
        raise HostKeyError("host verification")


def require(ok):
    if not ok:
        raise ValueError("invalid report")


def integer(x):
    return type(x) is int and 0 <= x <= 10**9


def clock(x):
    return isinstance(x, str) and re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d", x)


def checked_report(raw, day, *, legacy=False):
    """Read pre-TTFB reports (with or without boot) only in explicit offline legacy mode."""
    require(len(raw) <= 512 * 1024)
    report = json.loads(raw)
    require(set(report) == {"day", "utc_offset", "sources", "probe"})
    require(report["day"] == day and report["utc_offset"] == "+08:00")
    require(set(report["sources"]) == SOURCES or (legacy and set(report["sources"]) == LEGACY_SOURCES))
    for source, row in report["sources"].items():
        allowed = SIGNALS | set(audit.PROXY_EXITS.values()) if source == "proxy" and not legacy else SIGNALS
        require(set(row) == {"observed_rows", "signal_rows", "visibility", "issues", "minutes",
                             "signals", "hourly", "first", "last", "first_signal", "last_signal"})
        require(row["visibility"] in {"partial", "observed", "no_evidence"})
        require(integer(row["observed_rows"]))
        require(row["signal_rows"] is None or integer(row["signal_rows"]))
        require(all(row[k] is None or clock(row[k]) for k in ("first", "last")))
        require(all(k in ISSUES and integer(n) for k, n in row["issues"].items()))
        for group, minutes in row["minutes"].items():
            require(group in audit.MINUTE_GROUPS and isinstance(minutes, list) and len(minutes) <= 1440)
            require(all(integer(n) and n < 1440 for n in minutes) and minutes == sorted(set(minutes)))
        for k in ("first_signal", "last_signal"):
            require(all(name in allowed and clock(v) for name, v in row[k].items()))
        require(all(re.fullmatch(r"(?:[01]\d|2[0-3])", h) for h in row["hourly"]))
        for counts in [row["signals"] if row["signals"] is not None else {}, *row["hourly"].values()]:
            require(all(k in allowed and integer(n) for k, n in counts.items()))
    checked_probe(report["probe"], legacy=legacy)
    return report


def checked_probe(probe, *, legacy=False):
    """Shared boundary for live Linux metrics, with or without a historical log audit."""
    require(set(probe) == {"service", "targets"} and probe["service"] in {"active", "inactive", "unknown"})
    require(set(probe["targets"]) == {"api", "chatgpt"})
    timing = LEGACY_TIMING if legacy else TIMING
    for item in probe["targets"].values():
        require(set(item) == PHASES | timing)
        require(all(item[k] in {"pass", "fail", "unknown", "skipped"} for k in PHASES))
        require(all(item[k] is None or integer(item[k]) for k in timing))
        require(item["http_status"] is None or 100 <= item["http_status"] <= 599)
        if not legacy:
            if item["ttfb_ms"] is None:
                require(all(item[k] is None for k in FIRST_BYTE_TIMING))
                require(item["http_status"] is None and item["http"] != "pass")
            else:
                require(item["connect"] == item["tls"] == "pass" and item["http"] != "skipped")
                require(all(integer(item[k]) for k in FIRST_BYTE_TIMING | {"connect_ms", "tls_ms", "total_ms"}))
                require(item["ttfb_ms"] == item["connect_ms"] + item["tls_ms"] + item["tls_to_first_byte_ms"])
                require(item["total_ms"] == item["ttfb_ms"] + item["after_first_byte_ms"])
    return probe


def coincidence(report):
    """Unique Beijing minutes, not requests. Overlap alone never establishes cause."""
    rows = report["sources"]
    model = {m for k, row in rows.items() if k.startswith("codex_")
             for m in row["minutes"].get("model_transport", [])}
    overlap = {}
    for source in audit.JOURNALS:
        if source not in rows:  # A validated historical report can predate this source.
            continue
        row = rows[source]
        minutes = {m for values in row["minutes"].values() for m in values}
        overlap[source] = len(minutes & model) if model and row["observed_rows"] else None
    return len(model), overlap


def collect(day):
    require(dt.date.fromisoformat(day).isoformat() == day)
    source = Path(audit.__file__).read_bytes()
    target = ('test "$(id -u)" -gt 0 && test "$(hostname -s)" = lab-root && '
              'exec /usr/bin/python3 -I -B - --probe --date ' + day)
    for name, builder in (("mesh", patrol_transport.ssh_argv),
                          ("relay", patrol_transport.verified_backup_argv)):
        try:
            command = builder()
        except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
            check_ssh_identity(getattr(exc, "stderr", None))
            print(name, "route not verified", flush=True)
            continue
        try:
            result = subprocess.run([*command, target], input=source, capture_output=True, timeout=120)
        except (OSError, subprocess.SubprocessError) as exc:
            check_ssh_identity(getattr(exc, "stderr", None))
            print(name, "no completed SSH session", flush=True)
            continue
        check_ssh_identity(result.stderr)
        if result.returncode == 255:
            print(name, "SSH unavailable", flush=True)
            continue
        require(result.returncode == 0)
        return {"route": name, "received_at": dt.datetime.now(audit.BJ).isoformat(timespec="seconds"),
                "linux": checked_report(result.stdout, day)}
    raise ValueError("unavailable")


def checked_home_report(report):
    """Recheck the home collector's allowlist at the private file boundary."""
    probe = home.probe
    require(isinstance(report, dict) and set(report) == {
        "started_at", "completed_at", "rounds", "verdict", "owner"})
    require(report["owner"] in ("clear", "owner_exit_required", "unknown"))
    start, stop = report["started_at"], report["completed_at"]
    now = int(time.time())
    require(type(start) is int and type(stop) is int and 0 <= stop - start <= probe.MAX_DURATION
            and now - probe.MAX_AGE <= start <= stop <= now + 5)
    rounds = report["rounds"]
    require(isinstance(rounds, list) and 1 <= len(rounds) <= 2)
    for row in rounds:
        require(isinstance(row, dict) and set(row) == probe.ROUND_KEYS
                and type(row["time"]) is int and start <= row["time"] <= stop)
        require(all(isinstance(row[k], str) and row[k] in values for k, values in probe.VALID.items()))
    if len(rounds) == 2:
        require(rounds[1]["time"] - rounds[0]["time"] >= probe.RETRY_SECONDS)
    require(report["verdict"] == probe.verdict(rounds))
    return report


def save(report, *, home_sample=False, diagnostic_sample=False, mac_sample=False, comparison=False):
    require(sum((home_sample, diagnostic_sample, mac_sample, comparison)) <= 1)
    if home_sample:
        checked_home_report(report)
    logs = ROOT / "logs"
    info = logs.lstat()
    require(not logs.is_symlink() and logs.is_dir() and info.st_uid == os.getuid()
            and not info.st_mode & 0o022)
    payload = (json.dumps(report, sort_keys=True) + "\n").encode()
    prefix = "home-stability-" if home_sample else "stability-"
    if diagnostic_sample:
        prefix = "home-diagnostic-"
    if mac_sample:
        prefix = "mac-shadowrocket-"
    if comparison:
        prefix = "path-comparison-"
    with tempfile.NamedTemporaryFile(dir=logs, prefix=prefix, suffix=".json", delete=False) as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(payload)
    require(Path(f.name).read_bytes() == payload)


def linux_sample(day):
    try:
        report = collect(day)
        save(report)
        print("private Linux summary saved under logs/", flush=True)
        count, overlap = coincidence(report["linux"])
        if count:
            print("model transport signal minutes", count, "same-minute system signals", overlap)
        else:
            print("No model transport signal observed. Check log coverage before interpreting.")
        return True
    except HostKeyError:
        raise
    except Exception:
        print("Linux evidence not confirmed. No diagnosis inferred.", flush=True)
        return False


def follow_up(day):
    """Finish both application observations before the single, independent home probe."""
    first = linux_sample(day)
    time.sleep(15)
    second = linux_sample(day)
    # This collector suppresses SSH stderr. Keep it last and do not retry any failure.
    try:
        save(home.collect(), home_sample=True)
        print("private home summary saved under logs/", flush=True)
    except Exception:
        print("Independent home evidence not confirmed.", flush=True)
        return False
    return first and second


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--date", required=True, type=dt.date.fromisoformat)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--phone", action="store_true", help="also check and stage the inactive phone trial")
    mode.add_argument("--follow-up", action="store_true",
                      help="save two Linux samples and one independent home observation")
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("Mac only")
    try:
        day = args.date.isoformat()
        ok = follow_up(day) if args.follow_up else linux_sample(day)
    except HostKeyError:
        print("SSH host identity not verified. Stopped.", flush=True)
        return 1
    if args.phone:
        try:
            phone.run(check_vps=True, save=True)
        except Exception:
            ok = False
            print("Phone validation or staging failed. No activation.", flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
