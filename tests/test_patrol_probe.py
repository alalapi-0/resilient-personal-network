import subprocess
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.lib import patrol_probe as module


class PatrolProbeTests(unittest.TestCase):
    def test_observers_are_independent_and_expect_the_registered_egress(self):
        reference = {"egress_sha256": module.egress_digest("192.0.2.4")}
        path = ["--noproxy", "", "--proxy", "http://127.0.0.1:12345"]
        with patch.object(module, "mac_expected", return_value=reference["egress_sha256"]), \
                patch.object(module, "mac_path", return_value=(path, None)), \
                patch.object(module, "run") as run:
            for retry, body, expected in [
                    (False, b"192.0.2.4\n200", ("pass", "egress_match")),
                    (True, b"192.0.2.9\n200", ("fail", "egress_mismatch")),
                    (True, b"unexpected\n200", ("unknown", "observer_invalid")),
                    (True, b"denied\n403", ("unknown", "observer_invalid"))]:
                run.return_value = subprocess.CompletedProcess([], 0, body)
                self.assertEqual(module.probe("Mac", retry), expected)
                args = run.call_args.args[0]
                self.assertEqual(args[:2], ["/usr/bin/curl", "-q"])
                self.assertIn("http://127.0.0.1:12345", args)
                self.assertEqual(args[-1], "https://" + module.OBSERVERS[int(retry)] + "/")
            self.assertNotEqual(*module.OBSERVERS)

    def test_mac_explicit_reference_and_invalid_reference_never_use_management(self):
        with tempfile.TemporaryDirectory() as folder:
            ref = Path(folder) / "mac-egress.json"
            with patch.object(module, "MAC_REFERENCE", ref), patch.object(module, "linux_egress_reference") as registry:
                registry.return_value = {"egress_sha256": module.egress_digest("192.0.2.1")}
                ref.write_text(json.dumps({"schema": 1, "source": "management-registry"}))
                ref.chmod(0o600)
                self.assertEqual(module.mac_expected(), registry.return_value["egress_sha256"])
                registry.reset_mock()
                adopted = module.egress_digest("192.0.2.2")
                ref.write_text(json.dumps({"schema": 1, "egress_sha256": adopted}))
                self.assertEqual(module.mac_expected(), adopted)
                ref.chmod(0o644)
                self.assertEqual(module.probe("Mac"), ("unknown", "path_unverified"))
                ref.chmod(0o600)
                ref.write_text('{"schema":1,"egress_sha256":"invalid"}')
                self.assertEqual(module.probe("Mac"), ("unknown", "path_unverified"))
                ref.unlink()
                self.assertEqual(module.probe("Mac"), ("unknown", "path_unverified"))
                ref.symlink_to(Path(folder)/"absent")
                self.assertEqual(module.probe("Mac"), ("unknown", "path_unverified"))
                registry.assert_not_called()

    def test_active_service_with_failed_observer_dns_is_proxy_failure(self):
        results = [
            subprocess.CompletedProcess([], 0, b"active\n"),
            subprocess.CompletedProcess([], 2, b"")]
        with patch.object(module, "linux_expected", return_value="0" * 64), \
                patch.object(module, "run", side_effect=results):
            self.assertEqual(module.probe("lab-root"), ("fail", "proxy_https_failed"))
        with patch.object(module, "linux_expected", return_value="0" * 64), \
                patch.object(module, "run", side_effect=[
                    subprocess.CompletedProcess([], 0, b"active\n"),
                    subprocess.TimeoutExpired(["getent"], 4)]):
            self.assertEqual(module.probe("lab-root"), ("fail", "proxy_https_failed"))

    def test_active_service_with_physical_route_never_requests_https(self):
        results = [
            subprocess.CompletedProcess([], 0, b"active\n"),
            subprocess.CompletedProcess([], 0, b"192.0.2.9  STREAM observer\n"),
            subprocess.CompletedProcess([], 0, b'[{"dev":"eth0"}]')]
        with patch.object(module, "linux_expected", return_value="0" * 64), \
                patch.object(module, "run", side_effect=results) as run, \
                patch.object(module.Path, "is_file", return_value=False):
            self.assertEqual(module.probe("lab-root"), ("unknown", "path_unverified"))
            self.assertEqual(run.call_count, 3)

    def test_no_loopback_https_proxy_or_connected_client_is_unknown(self):
        service = b' * (Connected) "Shadowrocket" [com.liguangming.Shadowrocket]'
        settings = b"  HTTPSEnable : 1\n  HTTPSProxy : 192.0.2.4\n  HTTPSPort : 10000\n"
        results = [subprocess.CompletedProcess([], 0, value) for value in (service, settings)]
        with patch.object(module, "run", side_effect=results):
            self.assertEqual(module.mac_path(), (None, ("unknown", "path_unverified")))
        with patch.object(module, "run", return_value=subprocess.CompletedProcess([], 0, b"")):
            self.assertEqual(module.mac_path(), (None, ("unknown", "path_unverified")))


if __name__ == "__main__":
    unittest.main()
