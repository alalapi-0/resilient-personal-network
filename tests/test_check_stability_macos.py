"""End-to-end validation of the Mac receiver with no real network or logs."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from scripts import check_stability_macos as check


DAY = "2027-01-01"


def fixture():
    with tempfile.TemporaryDirectory() as root, \
            patch.object(check.audit.sys, "platform", "linux"), \
            patch.object(check.audit.sys, "argv", ["-", "--date", DAY, "--probe"]), \
            patch.object(check.audit.pwd, "getpwuid") as who, \
            patch.object(check.audit.subprocess, "run", side_effect=OSError), \
            contextlib.redirect_stdout(io.StringIO()) as output:
        who.return_value.pw_dir = str(Path(root).resolve())
        check.audit.main()
        return json.loads(output.getvalue())


class ReceiverTests(unittest.TestCase):
    def test_minimal_report_and_private_local_write(self):
        doc = fixture()
        checked = check.checked_report(json.dumps(doc).encode(), DAY)
        self.assertEqual(checked["probe"]["service"], "unknown")
        self.assertIsNone(checked["sources"]["proxy"]["signals"])
        with tempfile.TemporaryDirectory() as temp, patch.object(check, "ROOT", Path(temp)):
            folder = Path(temp) / "logs"
            folder.mkdir(mode=0o700)
            check.save(checked)
            path, = folder.iterdir()
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(path.read_bytes()), checked)

    def test_unknown_fields_not_persistable(self):
        for edit in (
                lambda x: x.update(raw="forbidden"),
                lambda x: x.update(day="2026-12-31"),
                lambda x: x["probe"]["targets"]["api"].update(dns="private"),
                lambda x: x["probe"]["targets"]["api"].update(http_status="private"),
                lambda x: x["probe"]["targets"]["api"].update(ttfb_ms="private"),
                lambda x: x["probe"]["targets"]["api"].update(tls_to_first_byte_ms=True),
                lambda x: x["probe"]["targets"]["api"].update(after_first_byte_ms=-1),
                lambda x: x["sources"]["links"].update(first="private"),
                lambda x: x["sources"]["links"].update(signals={"private": 5}),
                lambda x: x["sources"]["links"].update(hourly={"00": {"private": 1}}),
                lambda x: x["sources"]["links"].update(minutes={"private": [1]}),
                lambda x: x["sources"]["links"].update(minutes={"transport": [1440]}),
                lambda x: x["sources"]["links"].update(minutes={"transport": [True]}),
                lambda x: x["sources"]["links"].update(minutes={"transport": [1, 1]})):
            obj = fixture()
            edit(obj)
            with self.assertRaises(ValueError):
                check.checked_report(json.dumps(obj).encode(), DAY)

    def test_minute_overlap_not_request_count(self):
        doc = fixture()
        when = check.dt.datetime.fromisoformat("2026-12-31T17:03:00+00:00")
        for source, texts in {
                "codex_cli": ["model request timeout", "model stream disconnected before completion"],
                "codex_desktop": ["codex_api: HTTP 429", "SSH: connection reset"],
                "proxy": ["linux-agent-network.service: Scheduled restart job"],
                "resolver": ["DNS timeout"],
                "kernel": ["no signal"]}.items():
            row = check.audit.Counts(when.astimezone(check.audit.BJ).date(), source.startswith("codex_"))
            for message in texts:
                row.add(when, message)
            doc["sources"][source] = row.result()
        report = check.checked_report(json.dumps(doc).encode(), DAY)
        self.assertEqual(report["sources"]["codex_desktop"]["minutes"], {"model_response": [63]})
        self.assertEqual(report["sources"]["proxy"]["minutes"], {"proxy_lifecycle": [63]})
        self.assertEqual(check.coincidence(report), (1, {"proxy": 1, "links": None,
                                                        "resolver": 1, "kernel": 0, "boot": None}))

    def test_legacy_source_set_is_explicit_and_offline_only(self):
        doc = fixture()
        self.assertIn("boot", doc["sources"])
        with self.assertRaises(ValueError):
            check.checked_report(json.dumps(doc).encode(), DAY, legacy=True)
        for target in doc["probe"]["targets"].values():
            for key in ("ttfb_ms", "tls_to_first_byte_ms", "after_first_byte_ms"):
                del target[key]
        previous = json.dumps(doc).encode()
        self.assertEqual(check.checked_report(previous, DAY, legacy=True), doc)
        with self.assertRaises(ValueError):
            check.checked_report(previous, DAY)
        del doc["sources"]["boot"]
        old = json.dumps(doc).encode()
        legacy = check.checked_report(old, DAY, legacy=True)
        self.assertNotIn("boot", check.coincidence(legacy)[1])
        with self.assertRaises(ValueError):
            check.checked_report(old, DAY)
        for raw in (previous, old):
            with patch.object(check.patrol_transport, "ssh_argv", return_value=["mesh"]), \
                    patch.object(check.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, raw, b"")):
                with self.assertRaises(ValueError):
                    check.collect(DAY)
        del doc["sources"]["links"]
        with self.assertRaises(ValueError):
            check.checked_report(json.dumps(doc).encode(), DAY, legacy=True)

    def test_no_mixed_timing_schemas_or_unknown_legacy_fields(self):
        doc = fixture()
        for key in check.FIRST_BYTE_TIMING:
            del doc["probe"]["targets"]["api"][key]
        for legacy in (True, False):
            with self.assertRaises(ValueError):
                check.checked_report(json.dumps(doc).encode(), DAY, legacy=legacy)
        for key in check.FIRST_BYTE_TIMING:
            del doc["probe"]["targets"]["chatgpt"][key]
        doc["probe"]["targets"]["chatgpt"]["unknown"] = "private"
        with self.assertRaises(ValueError):
            check.checked_report(json.dumps(doc).encode(), DAY, legacy=True)

    def test_first_byte_timing_requires_complete_consistent_phases(self):
        doc = fixture()
        item = doc["probe"]["targets"]["api"]
        item.update(dns="pass", route="pass", dns_ms=275)
        check.audit.parse_https(item, "api", 0, b"401 0.010700 0.035100 0.095900 0.140000 0")
        self.assertEqual(check.checked_report(json.dumps(doc).encode(), DAY), doc)
        for invalid in (dict(ttfb_ms=95), dict(after_first_byte_ms=43), dict(tls_to_first_byte_ms=62),
                        dict(tls_ms=None), dict(ttfb_ms=None), dict(tls="fail"), dict(connect="unknown"),
                        dict(after_first_byte_ms=1.25), dict.fromkeys(check.FIRST_BYTE_TIMING)):
            with self.subTest(invalid=invalid):
                doc["probe"]["targets"]["api"] = dict(item, **invalid)
                with self.assertRaises(ValueError):
                    check.checked_report(json.dumps(doc).encode(), DAY)

    def test_new_boot_and_http_detail_signals_pass_receiver(self):
        doc = fixture()
        when = check.dt.datetime.fromisoformat(DAY + "T16:09:00+08:00")
        row = check.audit.Counts(when.date(), boot=True)
        row.add(when, "Linux version 1.0.0")
        doc["sources"]["boot"] = row.result()
        row = check.audit.Counts(when.date(), app=True)
        row.add(when, "model response HTTP 502")
        doc["sources"]["codex_cli"] = row.result()
        checked = check.checked_report(json.dumps(doc).encode(), DAY)
        self.assertEqual(checked["sources"]["boot"]["signals"]["boot_kernel"], 1)
        self.assertEqual(checked["sources"]["codex_cli"]["signals"]["model_http_502"], 1)

    def test_proxy_exits_only_allowed_in_proxy_source(self):
        doc = fixture()
        when = check.dt.datetime.fromisoformat(DAY + "T16:09:00+08:00")
        row = check.audit.Counts(when.date(), proxy=True)
        for message in check.audit.PROXY_EXITS:
            row.add(when, message)
        doc["sources"]["proxy"] = row.result()
        report = check.checked_report(json.dumps(doc).encode(), DAY)
        self.assertEqual(report["sources"]["proxy"]["signal_rows"], 8)
        self.assertEqual(check.coincidence(report)[0], 0)
        for source in ("codex_runtime", "links"):
            doc["sources"][source] = row.result()
            with self.assertRaises(ValueError):
                check.checked_report(json.dumps(doc).encode(), DAY)
            doc["sources"][source] = fixture()["sources"][source]
        for key in ("proxy_exit_unknown", "model_proxy_exit_tls", "NETWORK_ERROR:RUNTIME_TLS"):
            doc["sources"]["proxy"]["signals"] = {key: 1}
            with self.assertRaises(ValueError):
                check.checked_report(json.dumps(doc).encode(), DAY)

    def test_fallback_and_no_retry_on_host_key_error(self):
        raw = json.dumps(fixture()).encode()
        ok = subprocess.CompletedProcess([], 0, raw, b"")
        closed = subprocess.CompletedProcess([], 255, b"", b"Connection closed")
        bad_key = subprocess.CompletedProcess([], 255, b"", b"Host key verification failed")
        with patch.object(check.patrol_transport, "ssh_argv", return_value=["mesh-fixture"]), \
                patch.object(check.patrol_transport, "verified_backup_argv", return_value=["relay-fixture"]), \
                patch.object(check.subprocess, "run") as run, contextlib.redirect_stdout(io.StringIO()):
            run.side_effect = [closed, ok]
            self.assertEqual(check.collect(DAY)["route"], "relay")
            self.assertIn("--probe --date " + DAY, run.call_args.args[0][-1])
            self.assertEqual(run.call_args.kwargs["input"], Path(check.audit.__file__).read_bytes())
            run.reset_mock()
            run.side_effect = [bad_key, ok]
            with self.assertRaises(check.HostKeyError):
                check.collect(DAY)
            run.assert_called_once()
            with self.assertRaises(ValueError):
                check.collect(DAY + " extra")
            run.assert_called_once()
            run.reset_mock()
            run.side_effect = [subprocess.TimeoutExpired([], 1, stderr=b"REMOTE HOST IDENTIFICATION HAS CHANGED"), ok]
            with self.assertRaises(check.HostKeyError):
                check.collect(DAY)
            run.assert_called_once()


def home_fixture():
    now = int(time.time())
    row = dict(time=now, home_wifi="approved", service="adopted", direct_https="ok",
               proxy_egress="match", openai="ok", entry4="up", entry6="unknown",
               family4="not_tested", family6="not_tested")
    return dict(started_at=now-1, completed_at=now, rounds=[row], verdict="healthy", owner="clear")


class FollowUpTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.logs = self.root / "logs"
        self.logs.mkdir(mode=0o700)
        self.doc = {"route": "mesh", "received_at": DAY + "T16:09:00+08:00", "linux": fixture()}
        stack.enter_context(patch.object(check, "ROOT", self.root))
        stack.enter_context(patch.object(check.sys, "platform", "darwin"))
        stack.enter_context(patch.object(check.subprocess, "Popen", side_effect=AssertionError))
        self.collect = stack.enter_context(patch.object(check, "collect", return_value=self.doc))
        self.home = stack.enter_context(patch.object(check.home, "collect", return_value=home_fixture()))
        self.pause = stack.enter_context(patch.object(check.time, "sleep"))
        self.phone = stack.enter_context(patch.object(check.phone, "run"))
        self.stdout = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def run_follow_up(self, *args):
        with patch.object(check.sys, "argv", ["-", "--date", DAY, "--follow-up", *args]):
            return check.main()

    def test_each_sample_saved_before_next_step(self):
        def paused(seconds):
            self.assertGreaterEqual(seconds, 15)
            self.assertEqual(len(list(self.logs.iterdir())), 1)
            self.home.assert_not_called()

        def observe():
            self.pause.assert_called_once()
            self.assertEqual(len(list(self.logs.glob("stability-*.json"))), 2)
            return home_fixture()

        self.pause.side_effect = paused
        self.home.side_effect = observe
        self.assertEqual(self.run_follow_up(), 0)
        self.assertEqual([call.args for call in self.collect.call_args_list], [(DAY,), (DAY,)])
        self.home.assert_called_once_with()
        self.phone.assert_not_called()
        saved, = self.logs.glob("home-stability-*.json")
        check.checked_home_report(json.loads(saved.read_bytes()))
        for path in self.logs.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_bad_home_reports_never_written(self):
        for edit in (lambda d: d.update(nonce="private"),
                     lambda d: d.update(owner="other"),
                     lambda d: d.update(verdict="unknown"),
                     lambda d: d.update(started_at=0),
                     lambda d: d.update(rounds=[]),
                     lambda d: d["rounds"][0].update(openai="private"),
                     lambda d: d["rounds"][0].update(extra="private")):
            report = home_fixture()
            edit(report)
            with self.assertRaises(ValueError):
                check.save(report, home_sample=True)
        self.assertFalse(list(self.logs.iterdir()))

    def test_partial_failure_keeps_successful_samples(self):
        self.collect.side_effect = [TimeoutError("private diagnostic"), self.doc]
        self.assertEqual(self.run_follow_up(), 1)
        self.assertEqual(len(list(self.logs.glob("stability-*.json"))), 1)
        self.assertEqual(len(list(self.logs.glob("home-stability-*.json"))), 1)
        self.assertNotIn("private diagnostic", self.stdout.getvalue())

    def test_home_failure_stops_without_retry_after_both_samples(self):
        self.home.side_effect = ValueError("private diagnostic")
        self.assertEqual(self.run_follow_up(), 1)
        self.home.assert_called_once_with()
        self.assertEqual(len(list(self.logs.glob("stability-*.json"))), 2)
        self.assertFalse(list(self.logs.glob("home-stability-*.json")))
        self.assertNotIn("private diagnostic", self.stdout.getvalue())

    def test_host_identity_error_stops_all_subsequent_checks(self):
        self.collect.side_effect = [self.doc, check.HostKeyError()]
        self.assertEqual(self.run_follow_up(), 1)
        self.assertEqual(len(list(self.logs.iterdir())), 1)
        self.home.assert_not_called()
        self.phone.assert_not_called()

    def test_follow_up_and_phone_are_mutually_exclusive(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.run_follow_up("--phone")
        self.collect.assert_not_called()
        self.home.assert_not_called()
        self.phone.assert_not_called()
