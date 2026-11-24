from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import vultr_candidate as v

try:
    from .test_vultr_candidate import Catalog, KEY
except ImportError:
    from test_vultr_candidate import Catalog, KEY


class Cloud(Catalog):
    def __init__(self):
        super().__init__()
        self.owner = "fixture-owner"
        self.details = {}
        self.not_found = 404
        self.audit = []
        self.detail_override = {}
        self.hide_old_in_list = False

    def rows(self, path, key, **filters):
        if path == "/users":
            return [dict(email="owner@example.test", id=self.owner)]
        rows = super().rows(path, key, **filters)
        return [r for r in rows if r["id"] != "source"] if path == "/instances" and self.hide_old_in_list else rows

    def request(self, method, path, data=None):
        if method == "GET" and path == "/account":
            return {"account": {"email": "owner@example.test"}}
        if method == "GET" and path.startswith("/instances/"):
            identity = path.rsplit("/", 1)[1]
            if identity in self.detail_override:
                return {"instance": self.detail_override[identity]}
            matches = [i for i in self.instances if i["id"] == identity]
            if not matches:
                raise v.Error("provider_http_" + str(self.not_found))
            return {"instance": matches[0]}
        if method == "GET" and path.startswith("/logs?"):
            return {"logs": self.audit, "meta": {"unreturned_count": 0}}
        if method == "POST" and self.posts:
            self.posts.append(data)
            if self.uncertain:
                raise TimeoutError
            new_id = "next-" + str(len(self.posts))
            self.instances.append(dict(data, id=new_id, status="active", server_status="ok",
                                       power_status="running", main_ip="192.0.2.12", v6_main_ip="2001:db8::12"))
            return {"instance": {"id": new_id, "default_password": "never-retain"}}
        return super().request(method, path, data)


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        for file in ("identity", "hosts"):
            (self.root / file).write_text("fixture")
            (self.root / file).chmod(0o600)
        (self.root / "identity.pub").write_text(KEY)
        self.old = dict(schema=1, endpoint="192.0.2.10", ssh_port=22, username="fixture",
                        identity_file=str(self.root / "identity"), known_hosts_file=str(self.root / "hosts"))
        first = v.registry.register(v.registry.encode(self.old), root=self.root)
        self.api = Cloud()
        plan = v.execute(self.api, self.root, "plan", "current")
        v.execute(self.api, self.root, "create", "current", expected=plan["quote"])
        self.api.instances[-1].update(status="active", power_status="running", server_status="ok",
                                       main_ip="192.0.2.11", v6_main_ip="2001:db8::11")
        self.now = 1_800_000_000
        clock = patch.object(v.time, "time", side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.assertEqual(v.enroll_maintenance(self.api, self.root)["state"], "previous_instance_present")
        self.assertEqual(self.tick()["state"], "candidate_adoption_pending")
        self.reg_hash = v.registry.register(v.registry.encode(dict(self.old, endpoint="192.0.2.11")),
                                            expected=first["sha256"], root=self.root)["sha256"]
        self.now += 120
        self.evidence = dict(incident_id="a" * 64, started_at=self.now-12, confirmed_at=self.now-2,
                             registry_sha256=self.reg_hash, host="lab-root", category="home_proxy_path_confirmed")
        bootstrap = patch.object(v, "initialization_data", return_value="Zml4dHVyZQ==")
        self.init = bootstrap.start()
        self.addCleanup(bootstrap.stop)

    def tick(self, evidence=None, **opts):
        return v.maintenance_tick(self.api, self.root, evidence, **opts)

    def deletion(self):
        self.api.instances = [i for i in self.api.instances if i["id"] != "source"]
        stamp = datetime.fromtimestamp(self.now-20, timezone.utc).isoformat()
        self.api.audit = [dict(resource_id="source", resource_type="instances", timestamp=stamp,
                               log_level="info", message="Delete instance by ID",
                               metadata={"user_id": self.api.owner})]

    def test_current_previous_exists_or_list_incomplete_cannot_buy(self):
        self.assertEqual(self.tick(self.evidence)["state"], "previous_instance_present")
        self.api.hide_old_in_list = True
        self.assertEqual(self.tick(self.evidence)["state"], "previous_instance_present")
        self.api.instances.clear()
        self.assertEqual(self.tick(self.evidence)["state"], "order_uncertain")
        self.assertEqual(len(self.api.posts), 1)
        self.init.assert_not_called()

    def test_require_full_provider_and_owner_deletion_evidence(self):
        self.deletion()
        event = self.api.audit[0]
        for delta in [dict(resource_id="other"), dict(metadata={"user_id": "other"}),
                      dict(log_level="error"), dict(message="Delete instance backup"),
                      dict(metadata={"user_id": self.api.owner, "status_code": 403}),
                      dict(message="Deletion failed"), dict(message="Success")]:
            with self.subTest(delta=delta):
                self.api.audit = [dict(event, **delta)]
                self.assertEqual(self.tick(self.evidence)["state"], "deletion_unverified")
        self.api.audit = [event]
        for status in (401,403,429,500):
            self.api.not_found = status
            with self.assertRaisesRegex(v.Error, "provider_http"):
                self.tick(self.evidence)
        self.api.not_found = 404
        self.api.owner = "changed"
        with self.assertRaisesRegex(v.Error, "account_identity_changed"):
            self.tick(self.evidence)
        self.assertEqual(len(self.api.posts), 1)

    def test_armed_does_not_order_without_fresh_same_generation_home_failure(self):
        self.deletion()
        self.assertEqual(self.tick(inspect_only=True)["state"], "armed")
        self.assertEqual(v.read_receipt(self.root)["maintenance"]["armed_at"], 0)
        self.assertEqual(self.tick()["state"], "armed")
        for delta in [dict(started_at=self.now-30), dict(confirmed_at=self.now+1),
                      dict(host="Mac"), dict(registry_sha256="f"*64), dict(category="unknown"),
                      dict(incident_id="broken")]:
            self.assertEqual(self.tick(dict(self.evidence, **delta))["state"], "fresh_incident_required")
        self.now += 450
        self.assertEqual(self.tick(self.evidence)["state"], "fresh_incident_required")
        self.assertEqual(len(self.api.posts), 1)
        self.init.assert_not_called()

    def test_order_archive_recover_uncertain_and_no_duplicate(self):
        self.deletion()
        self.tick()
        self.api.uncertain = True
        self.assertEqual(self.tick(self.evidence)["state"], "order_uncertain")
        self.assertEqual(self.tick(self.evidence)["state"], "order_uncertain")
        self.assertEqual(len(self.api.posts), 2)
        self.assertEqual(len(list(self.root.glob("rotation-order-*.json"))), 1)
        pending = v.read_receipt(self.root)
        self.assertEqual(pending["maintenance"]["previous_id"], "candidate")
        self.assertNotIn("user_data", pending)
        self.assertNotIn("default_password", pending)
        # Late cloud visibility permits reconciliation but not another POST.
        self.api.instances.append(dict(self.api.posts[-1], id="recovered", status="pending",
                                       main_ip="0.0.0.0", power_status="stopped"))
        self.assertEqual(self.tick()["state"], "order_accepted")
        self.assertEqual(v.read_receipt(self.root)["instance_id"], "recovered")
        self.assertEqual(len(self.api.posts), 2)

    def test_concurrent_and_lost_preparation_do_not_duplicate(self):
        self.deletion()
        self.tick()
        self.init.side_effect = OSError()
        with self.assertRaises(OSError):
            self.tick(self.evidence)
        self.assertEqual(len(self.api.posts), 1)
        self.init.side_effect = None
        def worker(_):
            try:
                return self.tick(self.evidence)["state"]
            except v.Error as exc:
                return str(exc)
        with ThreadPoolExecutor(max_workers=2) as workers:
            self.assertIn("order_accepted", list(workers.map(worker, range(2))))
        self.assertEqual(len(self.api.posts), 2)

    def test_later_generations_require_their_own_deletion_and_new_incident(self):
        self.deletion()
        result = self.tick(self.evidence)
        self.assertEqual(result["state"], "order_accepted")
        receipt = v.read_receipt(self.root)
        self.assertEqual(self.api.posts[-1]["label"], receipt["order_tag"])
        self.assertEqual(receipt["maintenance"]["previous_id"], "candidate")
        self.assertEqual(self.tick()["generation"], result["generation"])
        acting_entry = dict(self.old, endpoint="192.0.2.12")
        next_hash = v.registry.register(v.registry.encode(acting_entry), expected=self.reg_hash,
                                        root=self.root)["sha256"]
        self.now += 300
        self.assertEqual(self.tick(self.evidence)["state"], "previous_instance_present")
        self.assertEqual(len(self.api.posts), 2)
        self.api.instances = [i for i in self.api.instances if i["id"] != "candidate"]
        self.assertEqual(self.tick()["state"], "deletion_unverified")
        new_event = dict(self.api.audit[0], resource_id="candidate",
                         timestamp=datetime.fromtimestamp(self.now-25, timezone.utc).isoformat())
        self.api.audit = [new_event]
        fresh = dict(self.evidence, registry_sha256=next_hash, started_at=self.now-12,
                     confirmed_at=self.now-2)
        self.assertEqual(self.tick(fresh)["state"], "fresh_incident_required")
        self.assertEqual(self.tick(dict(fresh, incident_id="b"*64))["state"], "order_accepted")
        self.assertEqual(len(self.api.posts), 3)
        self.assertEqual(len(list(self.root.glob("rotation-order-*.json"))), 2)

    def test_missing_local_receipt_does_not_bootstrap_automatic_order(self):
        (self.root / v.RECEIPT).unlink()
        self.assertEqual(self.tick(self.evidence)["state"], "enrollment_required")
        self.assertEqual(len(self.api.posts), 1)


if __name__ == "__main__":
    unittest.main()
