#!/usr/bin/env python3
"""Read-only Linux network and Codex log counts, suitable for python3 -I -B -.

Only explicit timestamps qualify. A row can carry multiple symptoms. Even a
fully scanned source cannot prove retention, service health or request success.
No sessions, conversations, configuration or credentials are used. Only --probe
makes live requests. Its total_ms covers curl only, with DNS timed separately.
"""
import argparse
from collections import Counter
from contextlib import closing
from datetime import date, datetime, timedelta, timezone
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import sqlite3
import stat
import subprocess
import sys
import time


BJ = timezone(timedelta(hours=8))
MAX_ROWS = 20000
MAX_BYTES = 64 * 1024 * 1024  # per Codex source, newest files first
MAX_FILES = 48
MAX_LINE = 64 * 1024
JOURNALS = {
    "proxy": ["-u", "linux-agent-network.service"],
    "links": ["-u", "NetworkManager.service", "-u", "wpa_supplicant.service",
              "-u", "systemd-networkd.service"],
    "resolver": ["-u", "systemd-resolved.service"],
    # -k would silently discard earlier boots.
    "kernel": ["_TRANSPORT=kernel", "--case-sensitive=no",
               "--grep=deauth|disassoc|link is (down|up)|carrier|conntrack|NETDEV WATCHDOG|"
               "network is unreachable|no route to host|TCP:|wlan|wifi|wpa_supplicant"],
    # Include earlier boots and restrict systemd's startup line to the system manager.
    "boot": ["--grep=^(Linux version [0-9]|Startup finished in )",
             "_TRANSPORT=kernel", "+", "_PID=1", "_COMM=systemd"],
}
STAMP = re.compile(
    r"^\[?(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)(?:[.,](\d+))?"
    r"(Z|[+-]\d\d:?\d\d)?(?=\s|\]|$)"
)
ANSI = re.compile(r"\x1b\[[\d;]*m")
TUI_LOG = re.compile(r"codex-(?:tui|app-server)\.log(?:\.\d+)?")
DESKTOP_LOG = re.compile(r"(?:codex-desktop(?:-[\w.-]+)?|main|codex-app-server)\.log(?:\.\d+)?")
PAYLOAD = re.compile(
    r"tool[ _-]?(?:call|result|output)|\b(?:user_input|input_text|output_text|prompt|"
    r"request_body|response_body|arguments|authorization|messages)\b[\x22' ]*[:=]", re.I
)
MODEL_SOURCE = re.compile(
    r"\bcodex_api\b|codex_core::(?:client|stream_events)|\bmodel[_ -](?:stream|request|"
    r"response|provider)|/(?:v1/)?responses\b|responses[_ -](?:api|stream|websocket)", re.I
)
MODEL = re.compile(
    MODEL_SOURCE.pattern + r"|stream disconnected(?: before completion| - retrying)|"
    r"\bresponse\.(?:failed|incomplete)\b", re.I
)
# An SSH, remote-control or app-server handshake need not negotiate TLS.
# These are source details for generic handshakes, never independent errors.
HANDSHAKE_CONTEXT = {
    "ssh_handshake_failure": r"(?<![a-z0-9])(?:open)?ssh(?![a-z0-9])",
    "remote_control_handshake_failure": r"(?<![a-z0-9])remote[-_ ]?control(?![a-z0-9])",
    "app_server_handshake_failure": r"(?<![a-z0-9])app[-_ ]?server(?![a-z0-9])",
}
SIGNALS = {
    "stream_disconnect": r"stream (?:disconnected|interrupted|ended unexpectedly|closed (?:before|unexpectedly))|"
                         r"unexpected (?:end of (?:file|stream)|eof)",
    "timeout": r"\btimed?[ _-]?out\b(?![\s:=]+\d)|deadline exceeded|\betimedout\b",
    "dns": r"\bdns\b.{0,100}(?:fail|timeout|error|servfail|nxdomain|deadline)|"
           r"lookup .{0,120}(?:no such host|timeout|fail)|could not resolve|"
           r"failed to (?:lookup|resolve)|name or service not known|temporary failure in name resolution|"
           r"\b(?:enotfound|eai_again|servfail|nxdomain)\b",
    "tls": r"(?<![a-z0-9])(?:(?:(?:rust)?tls|(?:open)?ssl)(?:v?\d+(?:\.\d+)*)?|certificate|x\.?509)(?![a-z])"
           r"[^;\r\n]{0,80}(?:error|fail|timed?[ _-]?out\b(?![\s:=]+\d)|invalid|expired|unknown|"
           r"bad certificate|eof)|\binvalid peer certificate\b",
    "handshake_failure": r"\bhandshake[ _-]+(?:timed?[ _-]?out(?![\s:=]+\d)|failed|failure)\b",
    "reset_or_refused": r"connection (?:reset|refused|aborted)|broken pipe|econnreset|econnrefused",
    "no_route": r"no route to host|network is unreachable|enetunreach|ehostunreach",
    "interface_missing": r"missing default interface|no available network interface",
    "interface_change": r"updated default interface|default (?:network|interface) changed|wifi disconnected",
}
HTTP = r"(?:\bhttp(?:/\d(?:\.\d)?)?|\bstatus(?:[_ ]?code)?|\bresponse)[\x22\s:=_-]{1,8}"
MS_UNIT = r"(?:ms|msecs?|milliseconds?)\b"
STATUS_END = r"\b(?![.,]\d|\s*(?:" + MS_UNIT + r"|bytes?\b))"
SERVER_REASON = r"(?:internal server error|bad gateway|service unavailable|gateway timeout)\b"
APP_SIGNALS = {
    "response_failure": r"\bresponse\.(?:incomplete|failed)\b",
    "http_auth": HTTP + r"(?:401|403)" + STATUS_END + r"|\b(?:401 unauthorized|403 forbidden|invalid_api_key)\b",
    "rate_limit": HTTP + r"429" + STATUS_END + r"|\b429 too many requests|\brate[_ -]?limit(?:ed| exceeded|_exceeded)\b",
    "http_5xx": HTTP + r"(?P<status>5[0-9]{2})" + STATUS_END + r"|\b(?P<reason>5[0-9]{2}) " + SERVER_REASON,
    "retry": r"\bretrying\b|\breconnecting\b",
}
# One mutually exclusive detail per existing 5xx row, not an extra failure.
HTTP_DETAIL = {
    "automation_get_http_500": r"\A(?=[^\r\n]{0,2048}\bGET\b)[^\r\n]{0,2048}/automations(?=[/?#\s\x22']|$)",
    "remote_control_http_5xx": r"\bremote[-_ ]control\b|\bremote_control_",
    "telemetry_http_5xx": r"\b(?:telemetry|otel|opentelemetry|statsig|sentry)\b|/v1/(?:traces|metrics|logs)\b",
    **{"http_" + code: code for code in ("500", "502", "503", "504")},
    "http_5xx_other": r"5[0-9]{2}",
    "http_duration_ms": HTTP + r"(?:5[0-9]{2}|401|403|429)(?:[.,]\d+)?\s*" + MS_UNIT,
}
BOOT_SIGNALS = {"boot_kernel": r"^Linux version [0-9]", "boot_systemd": r"^Startup finished in "}
# linux_node_runtime.error_category emits one category on an abnormal process
# exit. Match the entire journald MESSAGE in the proxy unit only. These codes
# describe a service exit, not the number or cause of failed model requests.
PROXY_EXITS = {
    "NETWORK_ERROR:RUNTIME_PERMISSION": "proxy_exit_permission",
    "NETWORK_ERROR:RUNTIME_LISTENER_BUSY": "proxy_exit_listener_busy",
    "NETWORK_ERROR:RUNTIME_ROUTE_EXISTS": "proxy_exit_route_exists",
    "NETWORK_ERROR:RUNTIME_RULESET": "proxy_exit_ruleset",
    "NETWORK_ERROR:RUNTIME_TLS": "proxy_exit_tls",
    "NETWORK_ERROR:RUNTIME_NETWORK_UNREACHABLE": "proxy_exit_network_unreachable",
    "NETWORK_ERROR:RUNTIME_TIMEOUT": "proxy_exit_timeout",
    "NETWORK_ERROR:SING_BOX_RUNTIME_EXIT": "proxy_exit_other",
}
LINK_SIGNALS = {
    "proxy_lifecycle": r"(?:starting|stopping|started|stopped|restart(?:ing|ed)?)\s+linux-agent-network"
                       r"|linux-agent-network\.service: (?:failed|scheduled restart|main process exited)"
                       r"|\bsing-box started\b",
    "link_loss": r"link is down|lost carrier|carrier lost|deauthenticat|disassociat|"
                 r"ctrl-event-disconnected|state change: activated -> (?:disconnected|unavailable|failed)",
    "link_up": r"link is up|gained carrier|ctrl-event-connected|state change: \S+ -> activated",
    "kernel_pressure": r"conntrack.{0,60}table full|netdev watchdog|tcp: out of memory",
}
PATTERNS = {k: re.compile(v, re.I) for k, v in {
    **SIGNALS, **LINK_SIGNALS, **APP_SIGNALS, **HTTP_DETAIL, **BOOT_SIGNALS, **HANDSHAKE_CONTEXT,
}.items()}
MINUTE_GROUPS = {"model_transport", "model_response", "model_retry", "network_change",
                 "dns", "transport", "proxy_lifecycle", "boot"}


def minute_group(key):
    if key in BOOT_SIGNALS:
        return "boot"
    if key in PROXY_EXITS.values():
        return "proxy_lifecycle"
    # Do not mix unrelated desktop or SSH failures into the model timeline.
    if key.startswith("other_app_"):
        return None
    if key.startswith("model_"):
        if key == "model_retry":
            return key
        return "model_response" if key[6:] in APP_SIGNALS or key[6:] in HTTP_DETAIL else "model_transport"
    if key in ("dns", "proxy_lifecycle"):
        return key
    if key in LINK_SIGNALS or key in ("interface_missing", "interface_change"):
        return "network_change"
    return "transport"


def server_error_detail(message, match, model):
    code = match["status"] or match["reason"]
    if not model:
        if code == "500" and PATTERNS["automation_get_http_500"].search(message):
            return "automation_get_http_500"
        for key in ("remote_control_http_5xx", "telemetry_http_5xx"):
            if PATTERNS[key].search(message):
                return key
    return "http_" + code if "http_" + code in HTTP_DETAIL else "http_5xx_other"


class Counts:
    """Every emitted key is fixed, or derived only from a validated timestamp."""

    def __init__(self, day, app=False, boot=False, proxy=False):
        self.day = day
        self.app = app
        self.boot = boot
        self.proxy = proxy
        self.issues = Counter()
        self.counts = Counter()
        self.hourly = {}
        self.minutes = {}
        self.rows = self.matched = 0
        self.first = self.last = None
        self.first_signal = {}
        self.last_signal = {}

    def add(self, when, message):
        if when.tzinfo is None:
            self.issues["no_offset"] += 1
            return
        local = when.astimezone(BJ)
        if local.date() != self.day:
            return
        if self.app and PAYLOAD.search(message):
            self.issues["payload_skipped"] += 1
            return
        clock = local.strftime("%H:%M:%S")
        self.rows += 1
        self.first = min(self.first or clock, clock)
        self.last = max(self.last or clock, clock)
        # App transport errors can also refer to sync, SSH or telemetry.
        # Count model-related evidence separately, never label every app error a model error.
        context = None
        if self.app and (handshake := PATTERNS["handshake_failure"].search(message)):
            # A service can also log a specific downstream model call. Preserve
            # that explicit source while keeping generic disconnects separate.
            for key in HANDSHAKE_CONTEXT:
                source = PATTERNS[key].search(message)
                if source and not MODEL_SOURCE.search(message, source.end(), handshake.start()):
                    context = key
                    break
        prefix = ("model_" if not context and MODEL.search(message) else "other_app_") if self.app else ""
        # The HTTP reason phrase does not establish a local transport timeout.
        transport = re.sub(r"\b504 gateway timeout\b", "504", message, flags=re.I) if self.app else message
        if self.boot:
            signals = [key for key in BOOT_SIGNALS if PATTERNS[key].search(message)]
        elif self.proxy and message in PROXY_EXITS:
            signals = [PROXY_EXITS[message]]
        else:
            signals = [key for key in (*SIGNALS, *LINK_SIGNALS) if PATTERNS[key].search(transport)]
            if "handshake_failure" in signals:
                if "tls" in signals:
                    signals.remove("handshake_failure")
                elif context:
                    signals.append(context)
            signals = [prefix + key for key in signals]
        if self.app:
            for key in APP_SIGNALS:
                match = PATTERNS[key].search(message)
                if match:
                    signals.append(prefix + key)
                    if key == "http_5xx":
                        signals.append(prefix + server_error_detail(message, match, prefix == "model_"))
            if not signals and PATTERNS["http_duration_ms"].search(message):
                signals.append("other_app_http_duration_ms")
        if signals:
            self.matched += 1
            self.counts.update(signals)
            self.hourly.setdefault(clock[:2], Counter()).update(signals)
            for key in signals:
                group = minute_group(key)
                if group:
                    self.minutes.setdefault(group, set()).add(local.hour * 60 + local.minute)
                self.first_signal[key] = min(self.first_signal.get(key, clock), clock)
                self.last_signal[key] = max(self.last_signal.get(key, clock), clock)

    def result(self):
        incomplete = set(self.issues) - {"payload_skipped", "outside_day"}
        visibility = ("partial" if incomplete else "observed") if self.rows else "no_evidence"
        return dict(visibility=visibility, issues=self.issues, observed_rows=self.rows,
                    first=self.first, last=self.last, signal_rows=self.matched if self.rows else None,
                    signals=self.counts if self.rows else None, hourly=self.hourly,
                    minutes={k: sorted(v) for k, v in self.minutes.items()},
                    first_signal=self.first_signal, last_signal=self.last_signal)


def journal(name, day):
    start = int(datetime.combine(day, datetime.min.time(), tzinfo=BJ).timestamp())
    command = ["/usr/bin/journalctl", "--system", "--no-pager", "--output=json",
               "--output-fields=__REALTIME_TIMESTAMP,MESSAGE", "--since=@" + str(start),
               "--until=@" + str(start + 86400), "-n", str(MAX_ROWS + 1), *JOURNALS[name]]
    report = Counts(day, boot=name == "boot", proxy=name == "proxy")
    try:
        proc = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                              env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"}, timeout=10)
    except subprocess.TimeoutExpired:
        report.issues["query_timeout"] += 1
        return report.result()
    except OSError:
        report.issues["journal_unavailable"] += 1
        return report.result()
    if proc.stderr.strip():
        report.issues["journal_warning_or_restricted"] += 1
    if proc.returncode and not (name in ("kernel", "boot") and proc.returncode == 1
                                and not proc.stdout and not proc.stderr):
        report.issues["query_failed"] += 1
    rows = proc.stdout.splitlines()
    if not rows and not report.issues:
        report.issues["no_visible_entries"] += 1
    if len(rows) > MAX_ROWS:
        report.issues["row_limit"] += 1
    for raw in rows[-MAX_ROWS:]:
        try:
            obj = json.loads(raw)
            if not isinstance(obj, dict) or not isinstance(obj.get("MESSAGE"), str):
                raise ValueError
            epoch = int(obj["__REALTIME_TIMESTAMP"]) // 1000000
            if start <= epoch < start + 86400:
                report.add(datetime.fromtimestamp(epoch, BJ), obj["MESSAGE"])
        except (TypeError, ValueError, OverflowError, RecursionError, KeyError):
            report.issues["unusable_row"] += 1
    return report.result()


def app_row(report, raw):
    line = ANSI.sub("", raw.decode("utf-8", "replace"))
    stamp = STAMP.match(line)
    if not stamp:
        report.issues["unparsed_lines"] += 1
        return
    try:
        base, _, zone = stamp.groups()
        if not zone or zone in ("-0000", "-00:00"):
            report.issues["no_offset"] += 1
            return
        if zone == "Z":
            zone = "+00:00"
        elif ":" not in zone:
            zone = zone[:3] + ":" + zone[3:]
        when = datetime.fromisoformat(base + zone)
        if when.astimezone(BJ).date() != report.day:
            report.issues["outside_day"] += 1
            return
        report.add(when, line[stamp.end():])
    except (ValueError, OverflowError):
        report.issues["invalid_timestamp"] += 1


def app_logs(home, day, desktop):
    report = Counts(day, app=True)
    # UTC, the workstation's time zone and Beijing can name different date folders.
    dates = [day + timedelta(days=k) for k in (-1, 0, 1)]
    roots = [home / ".codex/log"]
    filenames = TUI_LOG
    if desktop:
        roots = [home / base / "logs" for base in (".config/Codex", ".local/state/Codex",
                                                   ".local/state/codex", ".cache/Codex")]
        filenames = DESKTOP_LOG
    files = []
    for root in roots:
        folders = [root]
        if desktop:
            folders += [root / d.strftime(fmt) for d in dates for fmt in ("%Y/%m/%d", "%Y-%m-%d")]
        for folder in folders:
            try:
                if any(p.is_symlink() for p in (folder, *folder.parents) if p != home and home in p.parents):
                    report.issues["unsafe_directory"] += 1
                    continue
                for path in folder.iterdir():
                    if filenames.fullmatch(path.name):
                        files.append((path.lstat().st_mtime_ns, path))
            except FileNotFoundError:
                continue
            except OSError:
                report.issues["directory_unreadable"] += 1
    if not files:
        report.issues["no_log_files"] += 1
    if len(files) > MAX_FILES:
        report.issues["file_limit"] += 1
    budget = MAX_BYTES
    for _, path in sorted(files, reverse=True)[:MAX_FILES]:
        if budget <= 0:
            report.issues["byte_limit"] += 1
            break
        try:
            if not stat.S_ISREG(path.lstat().st_mode):
                report.issues["unsafe_file"] += 1
                continue
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as source:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                    report.issues["unsafe_file"] += 1
                    continue
                if info.st_size > budget:
                    report.issues["byte_limit"] += 1
                    source.seek(-budget, os.SEEK_END)
                data = source.read(budget)
                budget -= len(data)
                if info.st_size > len(data):
                    data = data.partition(b"\n")[2]
                for raw in data.splitlines():
                    if len(raw) > MAX_LINE:
                        report.issues["line_limit"] += 1
                    elif raw:
                        app_row(report, raw)
        except OSError:
            report.issues["file_unreadable"] += 1
    return report.result()


RUNTIME_COLUMNS = {
    **dict.fromkeys(("id", "ts", "ts_nanos", "line", "estimated_bytes"), "INTEGER"),
    **dict.fromkeys(("level", "target", "feedback_log_body", "module_path", "file",
                    "thread_id", "process_uuid"), "TEXT"),
}
RUNTIME_MODULES = (
    "codex_core::client", "codex_core::client_common", "codex_core::stream_events",
    "codex_api::endpoint::responses", "codex_api::endpoint::responses_websocket",
    "codex_api::sse::responses", "codex_api::sse::chat",
)
RUNTIME_LIMIT = 8192
# Project only constant diagnostic terms into Counts. Neither the message nor
# identifiers are selected into Python. Skip structured payloads before matching.
RUNTIME_EXCLUDE = ("toolcall", "tool_call", "tool call", "tool_result", "tool_output",
                   "tool result", "tool output", "session", "thread", "prompt", "messages",
                   "user_input", "input_text", "output_text", "response_body", "request_body",
                   "response body", "request body", "authorization", "arguments", "{")
RUNTIME_HANDSHAKES = tuple(
    prefix + "handshake " + failure
    for prefix in ("", "tls ", "ssl ", "x509 ", "x.509 ", "certificate ", "ssh ",
                   "remote-control ", "remote_control ", "remote control ", "app-server ", "app_server ")
    for failure in ("failed", "failure", "timeout", "timed out")
)
# These also appear in the file log stream_disconnect pattern. Keep both
# SQLite projections in sync without admitting free-form diagnostic text.
RUNTIME_STREAM_ENDINGS = (
    "stream ended unexpectedly", "stream closed before completion",
    "unexpected end of file", "unexpected end of stream",
)
RUNTIME_TERMS = (
    "stream disconnected", "stream interrupted", "stream closed unexpectedly", "unexpected eof",
    "response.failed", "response.incomplete", "timeout", "timed out", "deadline exceeded",
    "dns error", "dns lookup failed", "failed to lookup", "failed to resolve", "no such host",
    "temporary failure in name resolution", *RUNTIME_HANDSHAKES, "tls error",
    "certificate verify failed", "invalid peer certificate", "connection reset", "connection refused",
    "broken pipe", "no route to host", "network is unreachable", "retrying", "reconnecting",
    "401 unauthorized", "403 forbidden", "429 too many requests", "rate limit exceeded",
    "rate_limit_exceeded",
)


def runtime_logs(home, day):
    report = Counts(day, app=True)
    path = home / ".codex/logs_2.sqlite"
    start = int(datetime.combine(day, datetime.min.time(), tzinfo=BJ).timestamp())
    try:
        if path.parent.is_symlink() or path.is_symlink():
            report.issues["runtime_unsafe"] += 1
            return report.result()
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            report.issues["runtime_unsafe"] += 1
            return report.result()
        wal = path.with_name(path.name + "-wal")
        if wal.is_symlink() or wal.exists():
            report.issues["runtime_wal"] += 1
        # Immutable mode reads only the main database. A normal mode=ro handle
        # may still touch SHM. Never read/replay WAL frames or acquire writer locks.
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True, timeout=0)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA temp_store=MEMORY")
            deadline = time.monotonic() + 5
            db.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)
            table = db.execute("SELECT 1 FROM sqlite_master WHERE name='logs' AND type='table' "
                               "AND sql LIKE 'CREATE TABLE%'").fetchone()
            if not table or {r[1]: r[2] for r in db.execute("PRAGMA table_info('logs')")} != RUNTIME_COLUMNS:
                report.issues["runtime_schema"] += 1
                return report.result()
            targets = " OR ".join("(target=? OR target GLOB ?)" for _ in RUNTIME_MODULES)
            modules = [v for key in RUNTIME_MODULES for v in (key, key + "::*")]
            exclude = " OR ".join("instr(msg, ?)" for _ in RUNTIME_EXCLUDE)
            terms = " || ".join("CASE WHEN instr(transport_msg, ?) THEN ? ELSE '' END" for _ in RUNTIME_TERMS)
            tokens = [v for term in RUNTIME_TERMS for v in (term, " " + term)]
            # Keep "unexpected end of filename" and similar prefixes out.
            for ending in RUNTIME_STREAM_ENDINGS:
                terms += " || CASE WHEN (' ' || transport_msg || ' ') GLOB ? THEN ? ELSE '' END"
                tokens.extend(("*[^a-z0-9_]" + ending + "[^a-z0-9_]*", " " + ending))
            # Project only validated integer statuses, never the surrounding
            # message. In particular do not normalize all server errors to 500.
            status = """
                coalesce((
                    SELECT group_concat(' status ' || CAST(substr(rest,1,3) AS INTEGER),'')
                    FROM (
                        SELECT substr(msg, instr(msg, prefix) + length(prefix), 32) AS rest
                        FROM status_prefix
                        WHERE instr(msg, prefix) > 0
                          AND substr(' ' || msg, instr(msg, prefix), 1) NOT GLOB '[a-z0-9_]'
                    )
                    WHERE (substr(rest,1,3) IN ('401','403','429') OR rest GLOB '5[0-9][0-9]*')
                      AND substr(rest,4,1) NOT GLOB '[a-z0-9_]'
                      AND substr(rest,4,2) NOT GLOB '[.,][0-9]'
                      AND (ltrim(substr(rest,4)) || ' ') NOT GLOB 'ms[^a-z0-9_]*'
                      AND ltrim(substr(rest,4)) NOT GLOB 'msec*'
                      AND ltrim(substr(rest,4)) NOT GLOB 'millisecond*'
                      AND ltrim(substr(rest,4)) NOT GLOB 'byte*'
                ), '')
            """
            # For structured warnings, accept only a leading transport diagnostic
            # or the very first string-valued message/error field. Do not walk a
            # JSON object, search nested fields, or match diagnostic text embedded
            # in a tool, prompt, response, or session payload.
            transport = (
                "stream disconnected", "stream interrupted", "stream closed unexpectedly",
                "unexpected eof", *RUNTIME_STREAM_ENDINGS, "connection reset", "connection refused", "broken pipe",
                "dns error", "dns lookup failed", "failed to resolve", "tls error",
                *RUNTIME_HANDSHAKES, "certificate verify failed",
                "i/o timeout", "deadline exceeded", "network is unreachable", "no route to host",
            )
            prefixes = [opening + '"' + field + '"' + separator + '"'
                        for opening in ("{", "{ ") for field in ("error", "message")
                        for separator in (":", ": ")]
            field_cases = " ".join(f"WHEN head GLOB ? THEN substr(head, {len(p) + 1})" for p in prefixes)
            checks = " ".join("WHEN (diagnostic || ' ') GLOB ? THEN ?" for _ in transport)
            patterns = [v for text in transport for v in (text + '[ :,\".]*', 'codex_api: ' + text)]
            query = f"""
                WITH status_prefix(prefix) AS (
                    VALUES ('status '),('status:'),('status: '),('status='),('status_code='),
                           ('http '),('http/1.1 '),('http/2 '),('http/3 ')
                ), recent AS (
                    SELECT ts, CASE WHEN typeof(feedback_log_body)='text'
                                    AND length(CAST(feedback_log_body AS BLOB)) <= ?
                                    THEN lower(feedback_log_body) END AS msg
                    FROM logs WHERE ts>=? AND ts<? AND typeof(ts)='integer'
                      AND level IN ('WARN','ERROR','warn','error') AND ({targets})
                    ORDER BY id DESC LIMIT ?
                ), heads AS (
                    SELECT ts,msg,substr(ltrim(msg),1,96) AS head FROM recent
                ), diagnostics AS (
                    SELECT ts,msg,replace(msg,'504 gateway timeout','504') AS transport_msg,
                           CASE {field_cases} ELSE head END AS diagnostic FROM heads
                )
                SELECT ts, CASE WHEN msg IS NULL THEN 'line_limit'
                                WHEN instr(msg, '{{') THEN CASE {checks} ELSE 'payload_skipped' END
                                WHEN {exclude} THEN 'payload_skipped'
                                ELSE 'codex_api:' || {terms} || {status} END
                FROM diagnostics
            """
            args = [RUNTIME_LIMIT, start, start + 86400, *modules, MAX_ROWS + 1,
                    *(p + "*" for p in prefixes), *patterns, *RUNTIME_EXCLUDE, *tokens]
            for i, (ts, event) in enumerate(db.execute(query, args)):
                if i >= MAX_ROWS:
                    report.issues["row_limit"] += 1
                    break
                if event in ("payload_skipped", "line_limit"):
                    report.issues[event] += 1
                else:
                    report.add(datetime.fromtimestamp(ts, BJ), event)
            if not report.rows:
                report.issues["runtime_empty"] += 1
    except FileNotFoundError:
        report.issues["runtime_missing"] += 1
    except (OSError, sqlite3.Error, ValueError, OverflowError):
        report.issues["runtime_query"] += 1
    return report.result()


TARGETS = {"api": ("api.openai.com", "/v1/models"), "chatgpt": ("chatgpt.com", "/")}


def command(argv, timeout):
    # No inherited proxies, tokens, netrc option, custom CAs or user curl configuration.
    try:
        proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                              env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
        return proc.returncode, proc.stdout
    except subprocess.TimeoutExpired:
        return 124, b""
    except OSError:
        return 127, b""


def service_state():
    code, out = command(["/usr/bin/systemctl", "show", "linux-agent-network.service",
                         "-p", "LoadState,ActiveState,SubState"], 2)
    if code or b"LoadState=loaded" not in out.splitlines():
        return "unknown"
    if b"ActiveState=active" in out.splitlines() and b"SubState=running" in out.splitlines():
        return "active"
    return "inactive"


def tun_device(address):
    code, out = command(["/usr/bin/ip", "-j", "-4", "route", "get", address], 2)
    if code:
        return "unknown", None
    try:
        routes = json.loads(out)
        if not isinstance(routes, list) or len(routes) != 1:
            return "unknown", None
        dev = routes[0]["dev"]
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", dev) or dev in (".", ".."):
            return "unknown", None
        if dev.lower().startswith("tailscale"):
            return "fail", None
        flags = Path("/sys/class/net") / dev / "tun_flags"
        if not flags.is_file() or not (int(flags.read_text().strip(), 0) & 1):  # IFF_TUN
            return "fail", None
        return "pass", dev
    except (ValueError, KeyError, TypeError, OSError, RecursionError):
        return "unknown", None


def parse_https(result, target, code, out):
    # curl prints only numeric timing/status fields. A valid HTTP rejection
    # proves transport is working but is not the expected anonymous response.
    result["connect"] = "unknown"
    match = re.fullmatch(rb"(\d{3}) (\d{1,2}\.\d{6}) (\d{1,2}\.\d{6}) "
                         rb"(\d{1,2}\.\d{6}) (\d{1,2}\.\d{6}) (\d{1,6})", out.strip())
    if not match:
        return
    status, tcp, tls, first, total, verify = (int(v.replace(b".", b"")) for v in match.groups())
    if ((status and (not 100 <= status <= 599 or not first)) or max(tcp, tls, first) > total
            or (tls and (not tcp or tls < tcp)) or (first and (not tls or first < tls))):
        return
    result["total_ms"] = round(total / 1000)
    if not tcp:
        if code in (7, 28):
            result["connect"] = "fail"
        return
    result.update(connect="pass", connect_ms=round(tcp / 1000), tls="unknown")
    if verify or code in (35, 51, 60, 90, 91) or (code == 28 and not tls):
        result["tls"] = "fail"
        return
    if not tls:
        return
    # Round cumulative boundaries once so that the reported intervals add up.
    # DNS was measured before curl. TTFB starts at curl and includes TCP and TLS.
    tls_end = round(tls / 1000)
    result.update(tls="pass", tls_ms=tls_end - result["connect_ms"], http="unknown")
    if first:
        ttfb = round(first / 1000)
        result.update(ttfb_ms=ttfb, tls_to_first_byte_ms=ttfb - tls_end,
                      after_first_byte_ms=result["total_ms"] - ttfb)
    if status:
        result["http_status"] = status
        expected = status == 401 if target == "api" else 200 <= status < 300
        result["http"] = "pass" if not code and expected else "fail"
    elif code in (28, 52, 55, 56):
        result["http"] = "fail"


def probe_target(target, active):
    result = dict.fromkeys(("dns", "route", "connect", "tls", "http"), "skipped")
    result.update(dict.fromkeys(("dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "tls_to_first_byte_ms",
                                 "after_first_byte_ms", "total_ms", "http_status")))
    if not active:
        return result
    host, path = TARGETS[target]
    start = time.monotonic()
    code, out = command(["/usr/bin/getent", "ahostsv4", host], 4)
    result["dns_ms"] = round((time.monotonic() - start) * 1000)
    result["dns"] = "unknown"
    if code:
        if code in (2, 124):
            result["dns"] = "fail"
        return result
    try:
        ip = ipaddress.IPv4Address(out.split()[0].decode("ascii"))
        if not ip.is_global or ip.is_multicast:
            return result
    except (IndexError, ValueError):
        return result
    result["dns"] = "pass"
    address = str(ip)
    result["route"], dev = tun_device(address)
    if not dev or service_state() != "active":
        return result
    # Validate the ordinary route first. Bind the same TUN so a disappearing
    # interface cannot silently turn this into a direct network probe.
    code, out = command([
        "/usr/bin/curl", "-q", "-4", "--silent", "--proto", "=https", "--noproxy", "*",
        "--connect-timeout", "5", "--max-time", "8", "--max-filesize", "4194304",
        "--resolve", f"{host}:443:{address}", "--interface", "if!" + dev,
        "--output", "/dev/null", "--write-out",
        "%{http_code} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total} %{ssl_verify_result}",
        "https://" + host + path,
    ], 10)
    parse_https(result, target, code, out)
    return result


def probe():
    state = service_state()
    return {"service": state, "targets": {name: probe_target(name, state == "active") for name in TARGETS}}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--date", default=datetime.now(BJ).date().isoformat(),
                        help="Beijing calendar day YYYY-MM-DD (defaults to today)")
    parser.add_argument("--probe", action="store_true",
                        help="Also check current anonymous API and ChatGPT HTTPS through the active TUN")
    args = parser.parse_args()
    try:
        day = date.fromisoformat(args.date)
        if day.isoformat() != args.date or not 2000 <= day.year < 9999:
            raise ValueError
    except ValueError:
        parser.error("expected YYYY-MM-DD")
    if sys.platform != "linux":
        parser.error("run on the Linux workstation")
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    sources = {name: journal(name, day) for name in JOURNALS}
    for name in ("codex_cli", "codex_desktop"):
        sources[name] = app_logs(home, day, name == "codex_desktop")
    sources["codex_runtime"] = runtime_logs(home, day)
    result = dict(day=day.isoformat(), utc_offset="+08:00", sources=sources)
    if args.probe:
        result["probe"] = probe()
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
