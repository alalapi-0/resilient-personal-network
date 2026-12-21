import json
from pathlib import Path
import tempfile
import unittest

from scripts.lib import patrol_state as patrol


def passing(host, retry=False):
    return "pass", "egress_match"


def failing(host, retry=False):
    return "fail", "proxy_https_failed"


class PatrolStateTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.mac = Path(self.temp.name) / "mac"
        self.linux = Path(self.temp.name) / "linux"
        self.a = patrol.read_state(self.mac, "Mac", "run_01")
        self.b = patrol.read_state(self.linux, "lab-root", "run_01")
        self.sent = []

    def notify(self, event):
        self.sent.append(event["id"])
        return True

    def sample(self, probe, linux=False):
        patrol.sample(self.linux if linux else self.mac, self.b if linux else self.a, probe, delay=0)

    def merge(self, remote):
        return patrol.reconcile(self.mac, self.a, remote, self.notify)

    def test_transient_and_unknown(self):
        self.sample(lambda h, retry: passing(h) if retry else failing(h))
        self.assertEqual(self.a["current"]["status"], "transient")
        self.sample(lambda h, retry: ("unknown", "secret unknown category") if retry else failing(h))
        self.assertEqual(self.a["current"]["status"], "unknown")
        self.assertEqual(self.a["current"]["category"], "observer_invalid")
        self.merge(None)
        self.assertEqual(self.sent, [])

    def test_incident_persists_until_healthy(self):
        self.sample(failing)
        self.sample(lambda h, retry: ("unknown", "path_unverified"))
        self.sample(failing)
        self.sample(failing, linux=True)
        self.assertEqual(self.merge(self.b)["status"], "both_confirmed")
        self.a = patrol.read_state(self.mac, "Mac", "run_01")
        self.merge(self.b)
        self.assertEqual(len(set(self.sent)), 2)
        self.assertEqual(len(self.sent), 2)
        self.sample(passing)
        self.assertEqual(self.merge(self.b)["status"], "linux_only")
        self.sample(failing)
        self.merge(None)
        self.assertEqual(len(self.sent), 3)

    def test_stale_backlog_and_notification_retry(self):
        self.sample(passing)
        self.sample(failing, linux=True)
        self.b["events"][0]["time"] -= 3600
        self.b["current"]["time"] -= 3600
        agg = patrol.reconcile(self.mac, self.a, self.b, lambda ev: False)
        self.assertEqual(agg["peer"], "unknown")
        self.assertEqual(self.merge(None)["status"], "unknown")
        self.assertEqual(len(self.sent), 1)
        self.merge(self.b)
        self.assertEqual(len(self.sent), 1)
        self.b["current"]["time"] += 3000
        agg = self.merge(self.b)
        self.assertEqual(agg["peer"], "confirmed")
        self.assertEqual(agg["status"], "unknown")

    def test_reject_untrusted_remote_values_and_mixed_namespaces(self):
        self.sample(passing)
        self.sample(failing, linux=True)
        self.b["events"][0]["category"] = "untrusted value"
        self.merge(self.b)
        self.assertEqual(self.sent, [])
        self.b["events"][0]["category"] = "request_failed"
        self.b["test_id"] = None
        self.merge(self.b)
        self.assertEqual(self.sent, [])
        self.assertNotIn("untrusted value", (self.mac / "state.json").read_text())
        with self.assertRaises(ValueError):
            patrol.read_state(self.mac, "Mac", None)

    def test_capacity_and_replay_after_eviction(self):
        # Fill remote history, accept it, then evict every remote event on Mac.
        self.sample(passing)
        for _ in range(65):
            self.sample(failing, linux=True)
            self.sample(passing, linux=True)
        self.merge(self.b)
        self.assertEqual(len(self.sent), 64)
        for _ in range(64):
            self.sample(failing)
            self.merge(None)
            self.sample(passing)
        self.merge(self.b)
        self.assertEqual(len(self.sent), 128)
        for directory in (self.mac, self.linux):
            path = directory / "state.json"
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertLessEqual(path.stat().st_size, patrol.MAX_BYTES)
            self.assertEqual(len(json.loads(path.read_bytes())["events"]), 64)

    def test_local_alert_precedes_ssh_and_remains_deduplicated(self):
        self.sample(failing)
        patrol.deliver_pending(self.mac, self.a, self.notify)
        self.assertEqual(self.sent, [self.a["open_event"]])
        self.sample(passing, linux=True)
        self.merge(self.b)
        self.assertEqual(self.sent, [self.a["open_event"]])
        agg = patrol.reconcile(self.mac, self.a, self.b, self.notify, route="verified_backup")
        self.assertEqual((agg["status"], agg["management"]), ("mac_only", "verified_backup"))
        agg = patrol.reconcile(self.mac, self.a, None, self.notify, route="unavailable")
        self.assertEqual((agg["status"], agg["management"]), ("unknown", "unavailable"))

    def test_excludes_overlapping_runs(self):
        with patrol.locked(self.mac) as first:
            self.assertTrue(first)
            with patrol.locked(self.mac) as second:
                self.assertFalse(second)


if __name__ == "__main__":
    unittest.main()
