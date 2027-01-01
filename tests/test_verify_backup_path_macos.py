"""Only fake registrations and endpoints. Never contact a host from these tests."""
import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from scripts import verify_backup_path_macos as check
from scripts import rotate_backup_ssh as rotation


class Stages(unittest.TestCase):
    def setUp(self):
        self.steps = check.Steps()
        self.route = Mock(candidate=(Path("/fixture"), dict(schema=1)))
        self.route.login.return_value = ("fixture", "owner", "private")
        self.account = Mock()
        self.account.state.return_value = "listening"
        self.linux = Mock(return_value=dict(status="current", live_exec=True, physical_socket=True, linger=True))
        self.mac = Mock()
        self.mac.preflight.return_value = dict(status="current")
        for name, mock in [("linux_stage", self.linux), ("mac", self.mac)]:
            scope = patch.object(rotation, name, mock)
            scope.start()
            self.addCleanup(scope.stop)

    def run_verify(self):
        self.steps.call("acceptance", check.verify, self.route, self.account, rotation, self.steps)

    def tearDown(self):
        self.account.begin.assert_not_called()
        self.account.commit.assert_not_called()
        self.mac.apply.assert_not_called()
        self.mac.rollback.assert_not_called()
        self.assertNotIn("private", json.dumps(vars(self.steps)))
        for call in self.linux.call_args_list:
            self.assertEqual(call.args, (*self.route.candidate, "verify"))

    def test_all_checks_use_installed_sequence(self):
        self.run_verify()
        self.assertIsNone(self.steps.failed)
        self.assertEqual([row["step"] for row in self.steps.done], [
            "local_adoption", "candidate_guard", "independent_login", "vps_listener", "linux_tunnel",
            "pinned_login", "daily_login", "two_hop_doctor", "candidate_guard", "acceptance"])
        self.assertEqual([call.args[0] for call in self.route.login.call_args_list],
                         ["management", "candidate", "daily"])
        self.account.close.assert_called_once()

    def test_banner_failure_not_replaced_by_outer_error(self):
        self.route.login.side_effect = subprocess.CalledProcessError(
            255, ["private"], stderr=b"private Connection timed out during banner exchange")
        with self.assertRaises(rotation.RotationError):
            self.run_verify()
        self.assertEqual(self.steps.failed["step"], "independent_login")
        self.assertEqual(self.steps.failed["cause"], "banner_timeout")
        self.account.state.assert_not_called()
        self.route.login.assert_called_once()

    def test_identity_mismatch_never_advances(self):
        self.route.login.side_effect = [("a", "b", "private"), ("a", "b", "drift")]
        with self.assertRaises(rotation.RotationError):
            self.run_verify()
        self.assertEqual(self.steps.failed["step"], "pinned_login")
        self.assertEqual(self.steps.failed["cause"], "linux_identity")
        self.route.doctor.assert_not_called()

    def test_listener_missing(self):
        self.account.state.return_value = "current"
        with self.assertRaises(rotation.RotationError):
            self.run_verify()
        self.assertEqual(self.steps.failed["step"], "vps_listener")
        self.linux.assert_not_called()

    def test_linux_not_active(self):
        self.linux.return_value["live_exec"] = False
        with self.assertRaises(rotation.RotationError):
            self.run_verify()
        self.assertEqual(self.steps.failed["step"], "linux_tunnel")
        self.route.login.assert_called_once()

    def test_daily_auth_fails_after_pinned_login(self):
        ident = self.route.login.return_value
        self.route.login.side_effect = [ident, ident, subprocess.CalledProcessError(
            255, ["private"], stderr=b"Permission denied private")]
        with self.assertRaises(rotation.RotationError):
            self.run_verify()
        self.assertEqual(self.steps.failed["step"], "daily_login")
        self.assertEqual(self.steps.failed["cause"], "access_denied")
        self.route.doctor.assert_not_called()

    def test_final_doctor_does_not_invalidate_previous_results(self):
        self.route.doctor.side_effect = subprocess.TimeoutExpired("private", 1)
        with self.assertRaises(rotation.RotationError):
            self.run_verify()
        self.assertEqual(self.steps.failed["step"], "two_hop_doctor")
        self.assertEqual(self.steps.failed["cause"], "deadline")
        self.assertEqual(self.steps.done[-1]["step"], "daily_login")

    def test_reject_missing_gates_despite_positive_summary(self):
        with patch.object(rotation, "rotate", return_value=dict(
                rotation.accepted("verified"), identity_baseline="independent_management")):
            with self.assertRaises(ValueError):
                self.run_verify()
        self.assertEqual(self.steps.failed["step"], "acceptance")

    def test_candidate_guard_drift_after_doctor(self):
        self.route.guard.side_effect = [None, rotation.RotationError("CANDIDATE_CHANGED")]
        with self.assertRaises(rotation.RotationError):
            self.run_verify()
        self.assertEqual(self.steps.failed["step"], "candidate_guard")
        self.assertEqual(self.steps.failed["cause"], "candidate_changed")

    def test_ambiguous_or_private_error(self):
        self.assertEqual(check.cause(ValueError("private")), "unconfirmed")
        self.assertEqual(check.cause(subprocess.CalledProcessError(
            255, ["private"], stderr=b"private")), "connection_unconfirmed")
        self.assertEqual(check.cause(subprocess.CalledProcessError(
            255, ["private"], stderr=b"Host key verification failed")), "host_identity")

    def test_stale_proposal_not_used(self):
        client = Mock()
        reg = client.registry
        reg.load.return_value = (dict(known_hosts_file="/private/key"), "a")
        client.backup_release.current_candidate.return_value = (Path("/fixture"), dict(vps_registry_sha256="a"))
        reg.decode.return_value = {}
        with self.assertRaises(ValueError):
            check.inputs(client)
        client.linux_public_inputs.assert_not_called()

    def test_mutating_argument_never_runs(self):
        with patch.object(sys, "argv", ["check", "apply"]), patch.object(check, "run") as run, \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            check.main()
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
