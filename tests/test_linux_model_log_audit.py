"""Only isolated fixtures. No real log, network or running services."""
from contextlib import redirect_stdout
from datetime import date, datetime, timezone
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import linux_model_log_audit as audit
from scripts.lib import linux_node_runtime


DAY = date(2027, 1, 1)
START = int(datetime(2026, 12, 31, 16, tzinfo=timezone.utc).timestamp())
PRIVATE = "never-emit-this.invalid"


def journal_rows(*pairs):
    return b"\n".join(json.dumps({"MESSAGE": text, "__REALTIME_TIMESTAMP": str((START + sec) * 1000000)})
                      .encode() for sec, text in pairs)


class LinuxModelAudit(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.assertEqual(self.home.stat().st_mode & 0o777, 0o700)
        self.tui = self.home / ".codex/log/codex-tui.log"
        self.desktop = self.home / ".config/Codex/logs/2026/12/31/codex-desktop-fixture.log"
        patched = patch.object(audit.subprocess, "run", side_effect=AssertionError("unexpected command"))
        self.process = patched.start()
        self.addCleanup(patched.stop)

    def write(self, path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(text)

    def simulate(self, output=b"", error=b"", returncode=0):
        self.process.side_effect = None
        self.process.return_value = subprocess.CompletedProcess([], returncode, output, error)

    def test_offset_boundaries_and_redaction(self):
        self.write(self.tui, "\n".join([
            "2026-12-31T15:59:59.999Z WARN codex_core::client: HTTP 401",
            "\x1b[2m2026-12-31T16:00:00.012345678Z\x1b[0m WARN stream disconnected before completion",
            f"2027-01-01T01:01:11+0900 WARN codex_api: DNS lookup failed {PRIVATE}",
            "2027-01-01T09:30:00+08:00 ERROR codex_core::client: tls handshake timeout",
            "[2027-01-01 23:59:59.999+08:00] ERROR model request status=502",
            "2027-01-02T00:00:00+08:00 ERROR codex_api: HTTP 401",
            "2027-01-01 08:27:00 WARN model request HTTP 429",
            "2027-01-01T08:27:00Z INFO ToolCall: emit HTTP 401",
            '2027-01-01T09:00:00Z INFO prompt="stream disconnected before completion"',
            "2027-01-01T10:00:00Z INFO unrelated metadata",
        ]))
        report = audit.app_logs(self.home, DAY, False)
        self.assertEqual(report["visibility"], "partial")
        self.assertEqual(report["observed_rows"], 5)
        self.assertEqual(report["first"], "00:00:00")
        self.assertEqual(report["last"], "23:59:59")
        self.assertEqual(report["signal_rows"], 4)
        self.assertEqual(report["signals"], dict(model_stream_disconnect=1, model_dns=1,
                                                 model_tls=1, model_timeout=1,
                                                 model_http_5xx=1, model_http_502=1))
        self.assertEqual(report["hourly"]["00"]["model_dns"], 1)
        self.assertEqual(report["issues"], dict(outside_day=2, no_offset=1, payload_skipped=2))
        self.assertNotIn(PRIVATE, json.dumps(report))

    def test_desktop_model_scope_and_missing(self):
        absent = audit.app_logs(self.home, DAY, True)
        self.assertEqual(absent["visibility"], "no_evidence")
        self.assertIsNone(absent["signals"])
        self.write(self.desktop, "\n".join([
            "2026-12-31T23:59:59Z ERROR model request unexpected status 403",
            "2027-01-01T10:00:01Z ERROR /responses 429 Too Many Requests",
            "2027-01-01T10:00:02Z ERROR ssh: connection reset by peer",
            "2027-01-01T10:00:03Z WARN model stream: retrying",
        ]))
        report = audit.app_logs(self.home, DAY, True)
        self.assertEqual(report["visibility"], "observed")
        self.assertEqual(report["signals"], dict(model_http_auth=1, model_rate_limit=1,
                                                 other_app_reset_or_refused=1, model_retry=1))
        self.assertEqual(report["first_signal"]["model_http_auth"], "07:59:59")
        self.assertEqual(report["last_signal"]["model_retry"], "18:00:03")

    def test_handshakes_need_protocol_evidence_and_separate_service_context(self):
        messages = [
            "SSH handshake timed out",
            "remote-control: stream disconnected before completion, handshake failed",
            "app-server handshake failure",
            "handshake failed",
            "model stream handshake timed out",
            "codex_api: TLS handshake timed out",
            "model request SSL handshake failed",
            "model stream x509 handshake failure",
            "model provider certificate verify failed",
            "TLSv1.3 handshake failed",
            'request_body="SSH handshake failed ' + PRIVATE + '"',
            'ToolCall: codex_api: TLS handshake failed',
            "model request handshake timeout=60000",
            "handshake completed",
            "app-server codex_api: TLS handshake failed",
        ]
        self.write(self.desktop, "\n".join(f"2027-01-01T00:{i:02}:01Z WARN {m}"
                                           for i, m in enumerate(messages)))
        report = audit.app_logs(self.home, DAY, True)
        self.assertEqual(report["signals"], dict(
            other_app_handshake_failure=4, other_app_timeout=1, other_app_ssh_handshake_failure=1,
            other_app_remote_control_handshake_failure=1, other_app_app_server_handshake_failure=1,
            other_app_stream_disconnect=1, other_app_tls=1,
            model_handshake_failure=1, model_timeout=2, model_tls=5))
        self.assertEqual(report["signal_rows"], 11)
        self.assertEqual(report["minutes"], {"model_transport": [484, 485, 486, 487, 488, 494]})
        self.assertEqual(report["issues"], {"payload_skipped": 2})
        self.assertNotIn(PRIVATE, json.dumps(report))

    def test_generic_journal_handshake_is_not_tls(self):
        self.simulate(journal_rows((1, "handshake timed out"), (2, "handshake failed"),
                                   (3, "TLS handshake failed"), (4, "SSL handshake timeout")))
        report = audit.journal("proxy", DAY)
        self.assertEqual(report["signals"], dict(handshake_failure=2, timeout=2, tls=2))
        self.assertEqual(report["minutes"], {"transport": [0]})

    def test_desktop_5xx_detail_partitions_errors_without_double_diagnosis(self):
        messages = [
            f"GET https://{PRIVATE}/automations?redacted status=500 Internal Server Error",
            "automation /automations method=GET status=500",
            "POST /automations response 500",
            "GET /automations-other status: 500",
            "GET /automations HTTP/1.1 502 Bad Gateway",
            "remote-control-websocket HTTP/2 503 Service Unavailable",
            "telemetry HTTP 504 Gateway Timeout",
            "status_code=503",
            "504 Gateway Timeout",
            "HTTP 599",
            "codex_core::client: HTTP 500 Internal Server Error",
            "POST /v1/responses 502 Bad Gateway",
            "model request status=503 response 503",
            "model stream 504 Gateway Timeout",
            "model response HTTP 599",
            'request_body="GET /automations status=500"',
        ]
        self.write(self.desktop, "\n".join(f"2027-01-01T00:{i:02}:01Z WARN {m}"
                                           for i, m in enumerate(messages)))
        report = audit.app_logs(self.home, DAY, True)
        self.assertEqual(report["signals"], dict(
            other_app_http_5xx=10, other_app_automation_get_http_500=2, other_app_http_500=2,
            other_app_http_502=1, other_app_telemetry_http_5xx=1, other_app_remote_control_http_5xx=1,
            other_app_http_503=1, other_app_http_504=1, other_app_http_5xx_other=1,
            model_http_5xx=5, model_http_500=1, model_http_502=1, model_http_503=1,
            model_http_504=1, model_http_5xx_other=1))
        self.assertEqual(report["signal_rows"], 15)
        self.assertEqual(report["minutes"], {"model_response": [490, 491, 492, 493, 494]})
        self.assertEqual(report["issues"], {"payload_skipped": 1})
        self.assertNotIn(PRIVATE, json.dumps(report))

    def test_desktop_timings_are_not_http_responses(self):
        messages = ["response 500 ms", "response: 503.5 ms", "HTTP 502ms", "HTTP: 500 bytes",
                    "model response 504 milliseconds", "status 403 ms", "response 429 msec",
                    "model request response 500 ms status=503", "HTTP 5023", "status 500.3"]
        self.write(self.desktop, "\n".join(f"2027-01-01T00:{i:02}:01Z INFO {m}"
                                           for i, m in enumerate(messages)))
        report = audit.app_logs(self.home, DAY, True)
        self.assertEqual(report["signals"], dict(other_app_http_duration_ms=6,
                                                 model_http_5xx=1, model_http_503=1))
        self.assertEqual(report["minutes"], {"model_response": [487]})

    def test_no_sessions_no_symlinks(self):
        fake = self.home / ".codex/sessions/codex-tui.log"
        self.write(fake, "2027-01-01T12:00:00Z ERROR codex_api: HTTP 503")
        self.tui.parent.mkdir()
        self.tui.symlink_to(fake)
        self.desktop.parent.mkdir(parents=True)
        self.desktop.symlink_to(fake)
        for desktop in (True, False):
            with self.subTest(desktop=desktop):
                report = audit.app_logs(self.home, DAY, desktop)
                self.assertIsNone(report["signals"])
                self.assertEqual(report["issues"]["unsafe_file"], 1)

    def test_configuration_values_and_payloads_are_not_errors(self):
        self.write(self.tui, "\n".join([
            "2027-01-01T01:00:00Z INFO model request timeout_ms=10000 timeout: 60",
            "2027-01-01T01:00:02Z INFO model stream closed normally",
            "2027-01-01T01:00:03Z ERROR response.failed status=401",
            "2027-01-01T01:05:00-00:00 ERROR codex_api: timeout",
            '2027-01-01T01:06:00Z INFO response_body="connection refused"',
        ]))
        report = audit.app_logs(self.home, DAY, False)
        self.assertEqual(report["issues"], dict(no_offset=1, payload_skipped=1))
        self.assertEqual(report["signals"], dict(model_response_failure=1, model_http_auth=1))
        self.assertEqual(report["signal_rows"], 1)

    def test_tail_limit_is_explicit(self):
        self.write(self.tui, ("2027-01-01T00:00:00Z WARN codex_api: timeout\n" * 8)
                   + "2027-01-01T01:01:00Z INFO no signal\n")
        with patch.object(audit, "MAX_BYTES", 47):
            report = audit.app_logs(self.home, DAY, False)
        self.assertEqual(report["visibility"], "partial")
        self.assertEqual(report["issues"]["byte_limit"], 1)
        self.assertEqual(report["signal_rows"], 0)

    def test_journal_window_and_network(self):
        self.simulate(journal_rows((-1, "no route to host"), (0, "missing default interface"),
                                   (1, "updated default interface"), (2, "link is down"),
                                   (3, "dns: exchange failed for " + PRIVATE + " i/o timeout"),
                                   (86399, "conntrack: table full, dropping packet"),
                                   (86400, "connection refused")))
        report = audit.journal("kernel", DAY)
        args = self.process.call_args.args[0]
        self.assertEqual(args[0], "/usr/bin/journalctl")
        self.assertIn("_TRANSPORT=kernel", args)
        self.assertNotIn("-k", args)
        self.assertIn("--since=@" + str(START), args)
        self.assertIn("--until=@" + str(START + 86400), args)
        self.assertEqual(report["observed_rows"], 5)
        self.assertEqual(report["signals"], dict(interface_missing=1, interface_change=1,
                                                 link_loss=1, dns=1, timeout=1, kernel_pressure=1))
        self.assertNotIn(PRIVATE, json.dumps(report))

    def test_proxy_journal_recognizes_all_runtime_exit_codes_without_counting_requests(self):
        cases = ((b"permission denied", "permission"), (b"address already in use", "listener_busy"),
                 (b"file exists", "route_exists"), (b"rule-set", "ruleset"),
                 (b"certificate", "tls"), (b"network is unreachable", "network_unreachable"),
                 (b"timeout", "timeout"), (b"unknown", "other"))
        events = [(i * 60, "NETWORK_ERROR:" + linux_node_runtime.error_category(raw))
                  for i, (raw, _) in enumerate(cases)]
        self.simulate(journal_rows(*events))
        report = audit.journal("proxy", DAY)
        self.assertEqual(report["signals"], {"proxy_exit_" + name: 1 for _, name in cases})
        self.assertEqual(report["signal_rows"], 8)
        self.assertEqual(report["minutes"], {"proxy_lifecycle": list(range(8))})
        self.assertEqual(report["first_signal"]["proxy_exit_timeout"], "00:06:00")
        self.assertNotIn("NETWORK_ERROR", json.dumps(report))
        self.assertFalse(audit.journal("links", DAY)["signals"])

    def test_proxy_exit_requires_exact_unit_message(self):
        msg = "NETWORK_ERROR:RUNTIME_TIMEOUT"
        self.simulate(journal_rows(*enumerate((msg + " ", " " + msg, msg.lower(), msg + "\n",
                                               msg + PRIVATE, PRIVATE + msg, "NETWORK_ERROR:UNKNOWN",
                                               "RUNTIME_TIMEOUT"))))
        report = audit.journal("proxy", DAY)
        self.assertFalse(report["signals"])
        self.assertNotIn(PRIVATE, json.dumps(report))
        self.write(self.tui, "2027-01-01T00:00:00Z " + msg)
        self.assertFalse(audit.app_logs(self.home, DAY, False)["signals"])

    def test_boot_source_includes_multiple_boots_in_beijing_day_only(self):
        self.simulate(journal_rows((-1, "Linux version 1"), (1, "Linux version 2 " + PRIVATE),
                                   (30, "Startup finished in 30s."), (600, "Linux version 3"),
                                   (721, "Startup finished in 121s."), (730, "not Linux version 4"),
                                   (780, "connection reset during startup"), (86400, "Linux version 5")))
        report = audit.journal("boot", DAY)
        args = self.process.call_args.args[0]
        self.assertEqual(args[-4:], ["_TRANSPORT=kernel", "+", "_PID=1", "_COMM=systemd"])
        self.assertTrue(any(s.startswith("--grep=^") for s in args))
        self.assertNotIn("-b", args)
        self.assertNotIn("-k", args)
        self.assertEqual(report["signals"], {"boot_kernel": 2, "boot_systemd": 2})
        self.assertEqual(report["first_signal"]["boot_kernel"], "00:00:01")
        self.assertEqual(report["last_signal"]["boot_systemd"], "00:12:01")
        self.assertEqual(report["minutes"], {"boot": [0, 10, 12]})
        self.assertNotIn(PRIVATE, json.dumps(report))
        self.simulate(returncode=1)
        self.assertEqual(audit.journal("boot", DAY)["issues"], {"no_visible_entries": 1})

    def test_journal_unavailable_and_truncated(self):
        self.process.side_effect = subprocess.TimeoutExpired(PRIVATE, timeout=10)
        self.assertEqual(audit.journal("proxy", DAY)["issues"], {"query_timeout": 1})
        self.simulate(error=PRIVATE.encode(), returncode=1)
        empty = audit.journal("resolver", DAY)
        self.assertIsNone(empty["signal_rows"])
        self.assertEqual(empty["issues"]["query_failed"], 1)
        self.assertNotIn(PRIVATE, json.dumps(empty))
        self.simulate(b"invalid\n{}\n" + journal_rows((1, "link is up")), error=PRIVATE.encode())
        with patch.object(audit, "MAX_ROWS", 2):
            rows = audit.journal("links", DAY)
        self.assertEqual(rows["visibility"], "partial")
        self.assertEqual(rows["issues"], dict(journal_warning_or_restricted=1, row_limit=1,
                                               unusable_row=1))
        self.assertEqual(rows["signals"], {"link_up": 1})

    def test_cli_uses_only_journalctl_and_never_echoes_input(self):
        self.write(self.tui, "2027-01-01T10:00:00Z INFO " + PRIVATE)
        self.simulate(journal_rows((0, PRIVATE)))
        out = io.StringIO()
        with patch.object(audit.sys, "platform", "linux"), \
                patch.object(audit.sys, "argv", ["-", "--date", DAY.isoformat()]), \
                patch.object(audit.pwd, "getpwuid") as who, redirect_stdout(out):
            who.return_value.pw_dir = str(self.home)
            audit.main()
        doc = json.loads(out.getvalue())
        self.assertNotIn("probe", doc)
        self.assertNotIn(PRIVATE, out.getvalue())
        self.assertNotIn(str(self.home), out.getvalue())
        self.assertEqual(doc["day"], "2027-01-01")
        self.assertEqual(doc["utc_offset"], "+08:00")
        self.assertEqual(doc["sources"]["codex_cli"]["signal_rows"], 0)
        self.assertEqual(doc["sources"]["codex_desktop"]["signal_rows"], None)
        self.assertEqual(len(self.process.call_args_list), len(audit.JOURNALS))
        for call in self.process.call_args_list:
            self.assertEqual(call.args[0][0], "/usr/bin/journalctl")
            self.assertEqual(call.kwargs["stdin"], subprocess.DEVNULL)

    def test_probe_gate_closed_without_active_service(self):
        self.simulate(b"LoadState=loaded\nActiveState=inactive\nSubState=dead")
        result = audit.probe()
        self.assertEqual(result["service"], "inactive")
        self.assertEqual(self.process.call_count, 1)
        for check in result["targets"].values():
            self.assertEqual(check["dns"], "skipped")
            self.assertIsNone(check["http_status"])
        self.simulate(b"LoadState=not-found\nActiveState=inactive")
        self.assertEqual(audit.probe()["service"], "unknown")

    def make_runtime(self, rows, *, schema=None):
        path = self.home / ".codex/logs_2.sqlite"
        path.parent.mkdir(mode=0o700, exist_ok=True)
        path.touch(mode=0o600)
        db = sqlite3.connect(path)
        try:
            columns = schema or ", ".join(f"{k} {v}" for k, v in audit.RUNTIME_COLUMNS.items())
            db.execute("CREATE TABLE logs (" + columns + ")")
            if rows:
                db.executemany("INSERT INTO logs(id,ts,level,target,feedback_log_body,thread_id) "
                               "VALUES(?,?,?,?,?,?)", [(i, START + sec, level, module, body, PRIVATE)
                                                       for i, (sec, level, module, body) in enumerate(rows)])
            db.commit()
        finally:
            db.close()
        return path

    def test_runtime_metadata_only_and_no_side_effects(self):
        client = "codex_core::client"
        path = self.make_runtime([
            (-1, "WARN", client, "connection refused"), (86400, "ERROR", client, "status 503"),
            (0, "INFO", client, "status 503"), (1, "WARN", "another::client", "status 403"),
            (2, "WARN", client, "ToolCall: timeout"),
            (3, "ERROR", client, "x" * (audit.RUNTIME_LIMIT + 1)),
            (4, "WARN", client, "response_body: status 403"),
            (5, "WARN", client, "stream disconnected before completion " + PRIVATE),
            (86399, "ERROR", "codex_api::endpoint::responses", "unexpected status 429"),
        ])
        before = path.read_bytes()
        report = audit.runtime_logs(self.home, DAY)
        self.assertEqual(report["signals"], dict(model_stream_disconnect=1, model_rate_limit=1))
        self.assertEqual(report["first"], "00:00:05")
        self.assertEqual(report["last"], "23:59:59")
        self.assertEqual(report["issues"], dict(payload_skipped=2, line_limit=1))
        self.assertNotIn(PRIVATE, json.dumps(report))
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(list(path.parent.iterdir()), [path])

    def test_runtime_unknown_schema_missing_unsafe(self):
        self.assertEqual(audit.runtime_logs(self.home, DAY)["issues"], {"runtime_missing": 1})
        path = self.make_runtime([], schema="ts INTEGER, target TEXT")
        self.assertEqual(audit.runtime_logs(self.home, DAY)["issues"], {"runtime_schema": 1})
        path.rename(path.with_suffix(".stub"))
        path.symlink_to(path.with_suffix(".stub"))
        self.assertEqual(audit.runtime_logs(self.home, DAY)["issues"], {"runtime_unsafe": 1})

    def test_runtime_stream_endings_plain_and_leading_field(self):
        client = "codex_core::client"
        diagnostics = ("stream ended unexpectedly", "stream closed before completion",
                       "unexpected end of file", "unexpected end of stream")
        rows = []
        for i, term in enumerate(diagnostics):
            rows.append((60 * i, "WARN", client, "read: " + term.upper() + ": " + PRIVATE))
            rows.append((60 * i, "ERROR", client, json.dumps({"error": term, "detail": PRIVATE})))
        rows.extend([
            (300, "WARN", client, "stream closed normally"),
            (301, "WARN", client, "unexpected end of filename"),
            (302, "WARN", client, '{"message":"stream closed before completionist"}'),
            (303, "WARN", client, '{"detail":{"error":"stream ended unexpectedly"}}'),
            (304, "WARN", client, "output_text: unexpected end of stream"),
            (305, "INFO", client, "unexpected end of file"),
            (306, "ERROR", "unrelated", "stream closed before completion"),
        ])
        path = self.make_runtime(rows)
        before = path.read_bytes()
        report = audit.runtime_logs(self.home, DAY)
        self.assertEqual(report["signals"], {"model_stream_disconnect": 8})
        self.assertEqual(report["minutes"], {"model_transport": [0, 1, 2, 3]})
        self.assertEqual(report["issues"], {"payload_skipped": 3})
        self.assertNotIn(PRIVATE, json.dumps(report))
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(list(path.parent.iterdir()), [path])

    def test_runtime_limit_and_unread_wal(self):
        path = self.make_runtime([(i, "WARN", "codex_core::client", "timeout") for i in range(3)])
        wal = Path(str(path) + "-wal")
        self.write(wal, PRIVATE)
        with patch.object(audit, "MAX_ROWS", 2):
            report = audit.runtime_logs(self.home, DAY)
        self.assertEqual(report["signals"], dict(model_timeout=2))
        self.assertEqual(report["issues"], {"runtime_wal": 1, "row_limit": 1})
        self.assertEqual(report["visibility"], "partial")
        self.assertEqual(wal.read_text(), PRIVATE)
        self.assertFalse(Path(str(path) + "-shm").exists())

    def test_runtime_live_wal_is_marked_and_not_replayed(self):
        path = self.make_runtime([(1, "WARN", "codex_core::client", "connection reset")])
        writer = sqlite3.connect(path)
        try:
            self.assertEqual(writer.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
            writer.execute("INSERT INTO logs(ts, level, target, feedback_log_body) "
                           "VALUES (?, 'WARN', 'codex_core::client', 'timeout')", (START + 2,))
            writer.commit()
            snapshot = {f: f.read_bytes() for f in path.parent.iterdir()}
            report = audit.runtime_logs(self.home, DAY)
            self.assertEqual(report["signals"], {"model_reset_or_refused": 1})
            self.assertEqual(report["issues"], {"runtime_wal": 1})
            self.assertEqual(snapshot, {f: f.read_bytes() for f in path.parent.iterdir()})
        finally:
            writer.close()

    def test_runtime_http_status_requires_adjacent_digits(self):
        self.make_runtime([(i, "WARN", "codex_core::client", message) for i, message in enumerate([
            "status 200 in 429ms", "status 200 duration 503", "http 429ms", "status 4010",
            "bad gateway", "service unavailable", "gateway timeout",
            "unexpected status: 502", "http 403", "status_code=429",
        ])])
        report = audit.runtime_logs(self.home, DAY)
        self.assertEqual(report["signals"], dict(model_timeout=1, model_http_5xx=1, model_http_502=1,
                                                 model_http_auth=1, model_rate_limit=1))

    def test_runtime_status_codes_are_not_normalized_to_500(self):
        self.make_runtime([(i, "WARN", "codex_core::client", message) for i, message in enumerate([
            "http/1.1 500 msg=failed", "status 502", "status: 503", "HTTP/2 504 Gateway Timeout",
            "status_code=599", "status 503.5 ms", "http 500 ms", "notstatus=500",
            "status 503 followed by status_code=503", "response 500 ms", "HTTP 500 bytes",
        ])])
        report = audit.runtime_logs(self.home, DAY)
        self.assertEqual(report["signals"], dict(model_http_5xx=6, model_http_500=1,
                                                 model_http_502=1, model_http_503=2,
                                                 model_http_504=1, model_http_5xx_other=1))
        self.assertEqual(report["signal_rows"], 6)
        self.assertEqual(report["minutes"], {"model_response": [0]})

    def test_runtime_handshakes_project_only_fixed_classifications(self):
        self.make_runtime([(i, "WARN", "codex_core::client", message) for i, message in enumerate([
            "handshake failed " + PRIVATE,
            "SSH handshake failed",
            '{"message":"remote-control handshake failure"}',
            '{"error":"handshake timed out", "detail": "TLS handshake failed"}',
            "TLS handshake timed out",
            '{"message":"SSL handshake failed", "extra": "' + PRIVATE + '"}',
            '{"tool_output":"handshake failed"}',
            "prompt: tls handshake failed",
        ])])
        report = audit.runtime_logs(self.home, DAY)
        self.assertEqual(report["signals"], dict(
            model_handshake_failure=2, model_tls=2, model_timeout=2, other_app_handshake_failure=2,
            other_app_ssh_handshake_failure=1, other_app_remote_control_handshake_failure=1))
        self.assertEqual(report["issues"], {"payload_skipped": 2})
        self.assertNotIn(PRIVATE, json.dumps(report))

    def test_runtime_structured_transport_only_at_start(self):
        self.make_runtime([(i, "WARN", "codex_core::client", message) for i, message in enumerate([
            'stream disconnected before completion: {"response": "status 429"}',
            '{"message": "connection reset by peer", "data": "timeout"}',
            '{ "error":"tls handshake failed: opaque"}',
            '{"message":"ToolCall: stream disconnected"}',
            '{"response":{"message":"connection refused"}}',
            '{"prompt":"stream disconnected before completion"}',
            '{"tool_output":"tls error", "error":"broken pipe"}',
            '{"error":"stream disconnectedness"}',
            '{"message":"status 429 connection refused"}',
            'session_context: {"message":"network is unreachable"}',
        ])])
        report = audit.runtime_logs(self.home, DAY)
        self.assertEqual(report["signals"], dict(model_stream_disconnect=1,
                                                 model_reset_or_refused=1, model_tls=1))
        self.assertEqual(report["issues"], dict(payload_skipped=7))
        self.assertEqual(report["observed_rows"], 3)

    def test_probe_rejects_dns_and_non_tun_routes(self):
        for code, answer, expected in [(2, b"", "fail"), (124, b"", "fail"), (127, b"", "unknown"),
                                       (0, b"127.0.0.1 STREAM fixture", "unknown"),
                                       (0, b"::1 STREAM fixture", "unknown")]:
            with self.subTest(code=code, answer=answer), patch.object(audit, "command",
                                                                     return_value=(code, answer)) as run:
                result = audit.probe_target("api", True)
                self.assertEqual(result["dns"], expected)
                self.assertEqual(result["connect"], "skipped")
                self.assertEqual(run.call_count, 1)
        for device, expected in [("tailscale0", "fail"), ("tailscale12", "fail"),
                                 ("en0", "fail"), ("../bad", "unknown"), ("tap0", "fail")]:
            routes = json.dumps([{"dev": device}]).encode()
            with self.subTest(device=device), patch.object(audit, "command",
                    side_effect=[(0, b"192.0.2.1 STREAM fixture"), (0, routes)]) as run, \
                    patch.object(audit.ipaddress.IPv4Address, "is_global", new=property(lambda _: True)), \
                    patch.object(audit.Path, "is_file", return_value=device == "tap0"), \
                    patch.object(audit.Path, "read_text", return_value="0x1002"):
                result = audit.probe_target("api", True)
                self.assertEqual(result["route"], expected)
                self.assertEqual(result["connect"], "skipped")
                self.assertEqual(run.call_count, 2)

    def test_probe_redacted_unauthenticated_pinned_https(self):
        def run(argv, **kw):
            self.assertEqual(set(kw["env"]), {"PATH", "LC_ALL"})
            self.assertEqual(kw["stdin"], subprocess.DEVNULL)
            if argv[0] == "/usr/bin/systemctl":
                self.assertEqual(argv[1], "show")
                self.assertIn("linux-agent-network.service", argv)
                out = b"LoadState=loaded\nActiveState=active\nSubState=running\n"
            elif argv[0] == "/usr/bin/getent":
                self.assertEqual(argv[1], "ahostsv4")
                out = b"192.0.2.2 STREAM fixture"
            elif argv[0] == "/usr/bin/ip":
                self.assertEqual(argv[1:], ["-j", "-4", "route", "get", "192.0.2.2"])
                out = b'[{"dev":"demo0"}]'
            else:
                self.assertEqual(argv[:2], ["/usr/bin/curl", "-q"])
                self.assertEqual(argv[argv.index("--interface") + 1], "if!demo0")
                self.assertEqual(argv[argv.index("--output") + 1], "/dev/null")
                self.assertEqual(argv[argv.index("--noproxy") + 1], "*")
                self.assertEqual(argv[argv.index("--proto") + 1], "=https")
                self.assertFalse({"-k", "--insecure", "-L", "--location", "--netrc", "--user",
                                  "--data", "--header"}.intersection(argv))
                self.assertIn(argv[-1], ("https://api.openai.com/v1/models", "https://chatgpt.com/"))
                self.assertEqual(argv[argv.index("--resolve") + 1],
                                 argv[-1].split("/")[2] + ":443:192.0.2.2")
                self.assertEqual(argv[argv.index("--write-out") + 1],
                                 "%{http_code} %{time_connect} %{time_appconnect} %{time_starttransfer} "
                                 "%{time_total} %{ssl_verify_result}")
                status = b"401" if argv[-1].endswith("models") else b"200"
                out = status + b" 0.010000 0.035000 0.095000 0.140000 0"
            return subprocess.CompletedProcess(argv, 0, out, PRIVATE.encode())
        self.process.side_effect = run
        with patch.object(audit.ipaddress.IPv4Address, "is_global", new=property(lambda _: True)), \
                patch.object(audit.Path, "is_file", return_value=True), \
                patch.object(audit.Path, "read_text", return_value="0x1001"):
            result = audit.probe()
        self.assertEqual(result["service"], "active")
        for host, status in (("api", 401), ("chatgpt", 200)):
            stats = result["targets"][host]
            self.assertIsInstance(stats["dns_ms"], int)
            self.assertEqual(stats, dict(dns="pass", route="pass", connect="pass", tls="pass",
                                         http="pass", http_status=status, dns_ms=stats["dns_ms"],
                                         connect_ms=10, tls_ms=25, ttfb_ms=95, tls_to_first_byte_ms=60,
                                         after_first_byte_ms=45, total_ms=140))
        self.assertEqual(sum(c.args[0][0] == "/usr/bin/curl" for c in self.process.call_args_list), 2)
        for secret in (PRIVATE, "192.0.2.2", "demo0"):
            self.assertNotIn(secret, json.dumps(result))

    def test_probe_transport_stages(self):
        for code, out, expected in [
                (7, b"000 0.000000 0.000000 0.000000 0.032000 0", ("fail", "skipped", "skipped")),
                (28, b"000 0.015000 0.000000 0.000000 5.000000 0", ("pass", "fail", "skipped")),
                (60, b"000 0.015000 0.000000 0.000000 0.040000 18", ("pass", "fail", "skipped")),
                (0, b"401 0.015000 0.030000 0.032000 0.040000 18", ("pass", "fail", "skipped")),
                (0, b"403 0.015000 0.030000 0.032000 0.040000 0", ("pass", "pass", "fail")),
                (28, b"000 0.015000 0.030000 0.000000 8.000000 0", ("pass", "pass", "fail")),
                (0, PRIVATE.encode(), ("unknown", "skipped", "skipped"))]:
            with self.subTest(code=code):
                result = audit.probe_target("api", False)
                audit.parse_https(result, "api", code, out)
                self.assertEqual((result["connect"], result["tls"], result["http"]), expected)
                if result["http_status"] is None:
                    for key in ("ttfb_ms", "tls_to_first_byte_ms", "after_first_byte_ms"):
                        self.assertIsNone(result[key])
                self.assertNotIn(PRIVATE, json.dumps(result))

    def test_first_byte_boundaries_on_partial_response_and_rounding(self):
        result = audit.probe_target("api", False)
        audit.parse_https(result, "api", 28, b"401 0.010700 0.035100 0.095900 8.000000 0")
        self.assertEqual(result["http"], "fail")
        self.assertEqual(result["ttfb_ms"], 96)
        self.assertEqual(result["tls_to_first_byte_ms"], 61)
        self.assertEqual(result["after_first_byte_ms"], 7904)
        self.assertEqual(result["connect_ms"] + result["tls_ms"], 35)
        result = audit.probe_target("api", False)
        audit.parse_https(result, "api", 0, b"401 0.015000 0.030000 0.030000 0.030000 0")
        self.assertEqual(result["http"], "pass")
        self.assertEqual(result["tls_to_first_byte_ms"], 0)
        self.assertEqual(result["after_first_byte_ms"], 0)

    def test_invalid_first_byte_timing_never_proves_transport(self):
        for out in (b"401 0.010000 0.035000 0.140000 0",
                    b"401 0.010000 0.035000 0.000000 0.140000 0",
                    b"401 0.010000 0.035000 0.034999 0.140000 0",
                    b"401 0.010000 0.035000 0.140001 0.140000 0",
                    b"401 0.010000 0.000000 0.110000 0.140000 0",
                    b"401 0.010000 0.035000 0.110000 0.140000 0 " + PRIVATE.encode()):
            with self.subTest(out=out):
                result = audit.probe_target("api", False)
                audit.parse_https(result, "api", 0, out)
                self.assertEqual(result, dict(audit.probe_target("api", False), connect="unknown"))

    def test_probe_rechecks_service_after_dns(self):
        with patch.object(audit, "command", side_effect=[(0, b"192.0.2.2 STREAM fixture"),
                          (0, b'[{"dev":"demo0"}]'), (0, b"LoadState=loaded\nActiveState=inactive")]) as run, \
                patch.object(audit.ipaddress.IPv4Address, "is_global", new=property(lambda _: True)), \
                patch.object(audit.Path, "is_file", return_value=True), \
                patch.object(audit.Path, "read_text", return_value="0x1001"):
            report = audit.probe_target("api", True)
        self.assertEqual(report["connect"], "skipped")
        self.assertEqual(run.call_count, 3)


if __name__ == "__main__":
    unittest.main()
