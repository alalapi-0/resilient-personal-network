"""Offline checks of the home collector's challenge, output and side-effect boundaries."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

from scripts import stability_home_check as home
from scripts import check_stability_macos as receiver


class HomeCheckTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)

        def replace(module, name, **kwargs):
            return stack.enter_context(mock.patch.object(module, name, **kwargs))

        self.binding = ({"endpoint": "192.0.2.99"}, "fixture-fingerprint")
        replace(home.vps_registry, "default_root", return_value="fixture")
        replace(home.vps_registry, "root_directory", return_value="fixture")
        self.load = replace(home.vps_registry, "_load", return_value=self.binding)
        self.mesh = replace(home.patrol_transport, "ssh_argv", return_value=["mesh"])
        self.backup = replace(home.patrol_transport, "verified_backup_argv", side_effect=AssertionError)
        self.popen = replace(home.patrol_transport.subprocess, "Popen", side_effect=AssertionError)
        self.nonce = "a" * 32
        replace(home.secrets, "token_hex", return_value=self.nonce)
        self.request = dict(schema=1, nonce=self.nonce,
                            generation=hashlib.sha256(b"192.0.2.99").hexdigest())
        now = int(time.time())
        row = dict(time=now, home_wifi="approved", service="adopted", direct_https="ok",
                   proxy_egress="match", openai="ok", entry4="up", entry6="unknown",
                   family4="not_tested", family6="not_tested")
        self.reply = dict(self.request, host="lab-root", started_at=now-1, completed_at=now,
                          rounds=[row], verdict="healthy")
        self.owner = {"owner": "owner_exit_required"}
        self.rpc = replace(home, "public_json", side_effect=[self.reply, self.owner])

    def tearDown(self):
        self.popen.assert_not_called()
        self.backup.assert_not_called()

    def test_only_two_read_only_mesh_calls_and_redacted_output(self):
        report = home.collect()
        self.assertEqual(self.rpc.call_args_list, [
            mock.call(["mesh", home.HOME_COMMAND], self.request, 125),
            mock.call(["mesh", home.HOME_COMMAND + " owner-status"], None, 25),
        ])
        expected = {k: self.reply[k] for k in ("started_at", "completed_at", "rounds", "verdict")}
        self.assertEqual(json.loads(json.dumps(report)), dict(expected, **self.owner))
        self.assertEqual(self.load.call_count, 2)

    def test_confirmed_failure_is_only_an_observation(self):
        row = self.reply["rounds"][0]
        row.update(proxy_egress="transport_failed", openai="transport_failed",
                   family4="unusable", family6="unusable")
        self.reply.update(started_at=row["time"]-32, rounds=[dict(row, time=row["time"]-31), row],
                          verdict="confirmed_path_failure")
        report = home.collect()
        self.assertEqual(report["verdict"], "confirmed_path_failure")
        self.assertEqual(report["owner"], "owner_exit_required")
        self.assertEqual(len(report["rounds"]), 2)
        self.assertEqual(self.rpc.call_count, 2)
        self.assertEqual(self.rpc.call_args.args[0][-1], home.HOME_COMMAND + " owner-status")

    def test_invalid_or_empty_evidence_stops_before_owner_status(self):
        row = self.reply["rounds"][0]
        for change in ({"nonce": "b"*32}, {"generation": "c"*64}, {"host": "other"},
                       {"verdict": "confirmed_path_failure"}, {"rounds": [], "verdict": "unknown"},
                       {"rounds": [dict(row, entry4="untrusted")]},
                       {"rounds": [dict(row, extra="private")]}, {"started_at": 0}):
            with self.subTest(fields=list(change)):
                self.rpc.reset_mock()
                self.rpc.side_effect = [dict(self.reply, **change)]
                with self.assertRaises(ValueError):
                    home.collect()
                self.assertEqual(self.rpc.call_count, 1)

    def test_owner_reply_and_registry_must_be_verified(self):
        for owner in ({"owner": "other"}, dict(self.owner, detail="private"), {}, None):
            self.rpc.side_effect = [self.reply, owner]
            with self.assertRaises(ValueError):
                home.collect()
        self.rpc.side_effect = [self.reply, self.owner]
        self.load.side_effect = [self.binding, (self.binding[0], "different")]
        with self.assertRaises(ValueError):
            home.collect()

    def test_mesh_failure_does_not_fall_back_or_disclose_diagnostics(self):
        self.mesh.side_effect = TimeoutError("private diagnostic")
        with self.assertRaisesRegex(ValueError, "^home observation not verified$"):
            home.collect()
        self.rpc.assert_not_called()

    def diagnose(self, responses, expected_code=1):
        self.rpc.reset_mock()
        self.rpc.side_effect = responses
        with mock.patch.object(home.sys, "platform", "darwin"), \
                contextlib.redirect_stdout(io.StringIO()) as stream:
            self.assertEqual(home.main(["--diagnose"]), expected_code)
        output = stream.getvalue()
        for forbidden in ("private", self.request["generation"], self.nonce, "lab-root",
                          self.binding[0]["endpoint"], self.binding[1]):
            self.assertNotIn(forbidden, output)
        return json.loads(output)

    def test_diagnostic_checks_identity_and_owner_before_one_probe(self):
        report = self.diagnose([{"attestation": "current"}, self.owner, self.reply], 0)
        self.assertEqual(report["status"], "verified")
        self.assertEqual(report["result"]["verdict"], "healthy")
        self.assertEqual(report["result"]["owner"], self.owner["owner"])
        self.assertEqual(self.rpc.call_args_list, [
            mock.call(["mesh", home.HOME_COMMAND + " attest-service"], self.request, 25),
            mock.call(["mesh", home.HOME_COMMAND + " owner-status"], None, 25),
            mock.call(["mesh", home.HOME_COMMAND], self.request, 125),
        ])
        self.assertEqual(self.load.call_count, 3)

    def test_diagnostic_unconfirmed_binding_collects_status_only(self):
        report = self.diagnose([{"attestation": "unknown"}, self.owner])
        self.assertEqual(report, dict(attestation="unknown", owner="owner_exit_required",
                                      failed_stage="service_binding", status="unverified"))
        self.assertEqual(self.rpc.call_count, 2)

    def test_diagnostic_never_retries_unverified_transport_or_reply(self):
        current = {"attestation": "current"}
        error = TimeoutError("private")
        for stage, replies in (
            ("attest_rpc", [error]),
            ("attest_reply", [dict(current, raw="private")]),
            ("owner_rpc", [current, error]),
            ("owner_reply", [current, {"owner": "private"}]),
            ("probe_rpc", [current, self.owner, error]),
            ("evidence", [current, self.owner, dict(self.reply, host="private")]),
            ("empty_rounds", [current, self.owner, dict(self.reply, verdict="unknown", rounds=[])]),
        ):
            with self.subTest(stage=stage):
                report = self.diagnose(replies)
                self.assertEqual(report["failed_stage"], stage)
                self.assertNotIn("result", report)
                self.assertEqual(report["status"], "timeout" if replies[-1] is error else "unverified")
                self.assertEqual(self.rpc.call_count, len(replies))

    def test_diagnostic_blocks_on_concurrent_registry_change(self):
        self.load.side_effect = [self.binding, (self.binding[0], "different")]
        report = self.diagnose([{"attestation": "current"}, self.owner])
        self.assertEqual(report["failed_stage"], "registry_before_probe")
        self.assertEqual(self.rpc.call_count, 2)

    def test_private_diagnostics_do_not_replace_home_evidence(self):
        valid = self.diagnose([{"attestation": "current"}, self.owner, self.reply], 0)
        failed = self.diagnose([TimeoutError("private")])
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(receiver, "ROOT", Path(temp)):
            logs = Path(temp) / "logs"
            logs.mkdir(mode=0o700)
            for record in (valid, failed):
                home.save_summary(record)
            self.assertEqual(list(logs.glob("*stability-*.json")), [])
            files = list(logs.glob("home-diagnostic-*.json"))
            self.assertEqual(len(files), 2)
            self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in files))
            self.assertCountEqual([json.loads(p.read_bytes())["diagnostic"] for p in files],
                                  [valid, failed])

    def test_save_blocks_unexpected_fields_forged_stage_and_unmatched_owner(self):
        valid = self.diagnose([{"attestation": "current"}, self.owner, self.reply], 0)
        with mock.patch.object(receiver, "save") as save:
            for bad in (dict(valid, raw="private"), dict(valid, owner="clear"),
                        dict(valid, attestation="unknown"), dict(valid, result={}),
                        dict(status="unverified", failed_stage="secret"),
                        dict(status="timeout", failed_stage="mesh", raw="private")):
                with self.assertRaises(ValueError):
                    home.save_summary(bad)
            save.assert_not_called()
