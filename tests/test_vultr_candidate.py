import base64
from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import vultr_candidate as v


class Catalog:
    def __init__(self):
        self.instances = [dict(id="source", region="jpn", plan="vhf-1c-1gb", os_id=4,
                               main_ip="192.0.2.10", status="active", power_status="running")]
        self.sku = dict(id="vhf-1c-1gb", type="vhf", deploy_ondemand=True, locations=["jpn"],
                        monthly_cost=5, hourly_cost=".007", location_cost={"jpn": dict(
                            monthly_cost=6, hourly_cost=".009")})
        self.keys = [dict(id="account-key", ssh_key=KEY + " fixture")]
        self.country = "JP"
        self.available = [self.sku["id"]]
        self.posts = []
        self.uncertain = False

    def rows(self, path, key, **filters):
        return {"/os": [dict(id=2, name="Ubuntu 24.04 LTS x64", family="ubuntu", arch="x64"),
                        dict(id=4, name="Ubuntu 22.04 LTS x64", family="ubuntu", arch="x64")],
                "/regions": [dict(id="jpn", country=self.country)], "/plans": [self.sku],
                "/ssh-keys": self.keys, "/instances": self.instances}[path]

    def request(self, method, path, data=None):
        if method == "GET":
            assert path == "/regions/jpn/availability?type=vhf"
            return dict(available_plans=self.available, available_vpc_only_plans=[self.sku["id"]])
        assert method == "POST" and path == "/instances"
        self.posts.append(data)
        self.instances.append(dict(data, id="candidate", power_status="running", main_ip="0.0.0.0"))
        if self.uncertain:
            raise TimeoutError
        return dict(instance=dict(id="candidate", default_password="do-not-store"))


kind = b"ssh-ed25519"
KEY = "ssh-ed25519 " + base64.b64encode(len(kind).to_bytes(4, "big") + kind
                                        + (32).to_bytes(4, "big") + bytes(range(32))).decode()


class CandidateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        for name in ("identity", "hosts"):
            (self.root / name).write_text("fixture-only")
            (self.root / name).chmod(0o600)
        (self.root / "identity.pub").write_text(KEY)
        entry = dict(schema=1, endpoint="192.0.2.10", ssh_port=22, username="fixture",
                     identity_file=str(self.root / "identity"), known_hosts_file=str(self.root / "hosts"))
        v.registry.register(v.registry.encode(entry), root=self.root)
        self.api = Catalog()

    def run_order(self, action, **kwargs):
        return v.execute(self.api, self.root, action, **dict({"region": "current"}, **kwargs))

    def test_quote_location_cost_current_image_key_and_one_instance(self):
        quote = self.run_order("plan")
        self.assertEqual((quote["monthly_usd"], quote["hourly_usd"], quote["image"]),
                         ("6", "0.009", "Ubuntu 22.04 LTS x64"))
        self.assertFalse((self.root / v.RECEIPT).exists())
        with self.assertRaisesRegex(v.Error, "quote_changed"):
            self.run_order("create", expected="wrong")
        self.run_order("create", expected=quote["quote"])
        data, = self.api.posts
        self.assertEqual(data, dict(region="jpn", plan="vhf-1c-1gb", os_id=4, sshkey_id=["account-key"],
                                    enable_ipv6=True, disable_public_ipv4=False, activation_email=False,
                                    backups="disabled", ddos_protection=False, label=v.LABEL, tags=[v.TAG, json.loads(
                                        (self.root / v.RECEIPT).read_bytes())["order_tag"]]))
        receipt = self.root / v.RECEIPT
        self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("do-not-store", receipt.read_text())
        self.assertFalse(self.run_order("reconcile")["ipv4"])

    def test_uncertain_post_is_observed_never_retried(self):
        quote = self.run_order("plan")
        self.api.uncertain = True
        with self.assertRaisesRegex(v.Error, "unconfirmed"):
            self.run_order("create", expected=quote["quote"])
        self.assertEqual(self.run_order("reconcile")["state"], "observed")
        self.api.instances.pop()
        self.assertEqual(self.run_order("reconcile")["state"], "unconfirmed")
        with self.assertRaisesRegex(v.Error, "prior_order"):
            self.run_order("create", expected=quote["quote"])
        self.assertEqual(len(self.api.posts), 1)

    def test_unknown_order_ignores_otherwise_identical_order(self):
        quote = self.run_order("plan")
        self.api.uncertain = True
        with self.assertRaisesRegex(v.Error, "unconfirmed"):
            self.run_order("create", expected=quote["quote"])
        mine = self.api.instances.pop()
        other = dict(mine, id="unrelated", tags=[v.TAG, "rpn-order-" + "f" * 32])
        self.api.instances.append(other)
        self.assertEqual(self.run_order("reconcile")["state"], "unconfirmed")
        self.api.instances.append(mine)
        self.assertEqual(self.run_order("reconcile")["state"], "observed")
        self.assertEqual(v.read_receipt(self.root)["instance_id"], mine["id"])
        self.api.instances.append(dict(mine, id="duplicate"))
        with self.assertRaisesRegex(v.Error, "ambiguous"):
            self.run_order("reconcile")

    def test_legacy_uncertain_receipt_never_adopts_fixed_marker(self):
        quote = self.run_order("plan")
        self.run_order("create", expected=quote["quote"])
        receipt = v.read_receipt(self.root)
        del receipt["order_tag"]
        v.registry.replace(self.root, v.RECEIPT, v.registry.encode(receipt))
        self.assertEqual(self.run_order("reconcile")["state"], "observed")
        del receipt["instance_id"]
        receipt["state"] = "submitting"
        v.registry.replace(self.root, v.RECEIPT, v.registry.encode(receipt))
        self.assertEqual(self.run_order("reconcile")["state"], "legacy_unconfirmed_review_required")
        self.assertEqual(v.read_receipt(self.root), receipt)

    def test_network_never_holds_registry_lock_and_post_sees_durable_order(self):
        def unlocked(func):
            def checked(*args, **kwargs):
                with (self.root / ".vps-registry.lock").open("r+") as fd:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if args[0] == "POST":
                    receipt = v.read_receipt(self.root)
                    self.assertIn(receipt["order_tag"], args[2]["tags"])
                    self.assertEqual(receipt["state"], "submitting")
                return func(*args, **kwargs)
            return checked
        with patch.object(self.api, "request", unlocked(self.api.request)), patch.object(
                self.api, "rows", unlocked(self.api.rows)):
            quote = self.run_order("plan")
            self.run_order("create", expected=quote["quote"])
            self.run_order("reconcile")

    def test_concurrent_clients_submit_once(self):
        quote = self.run_order("plan")
        def submit(_):
            try:
                return self.run_order("create", expected=quote["quote"])["state"]
            except v.Error as exc:
                return str(exc)
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertIn("accepted", list(pool.map(submit, range(2))))
        self.assertEqual(len(self.api.posts), 1)

    def test_price_change_binds_quote_and_checks_actual_target(self):
        quote = self.run_order("plan")
        self.api.sku["location_cost"]["jpn"]["monthly_cost"] = 7
        with self.assertRaisesRegex(v.Error, "quote_changed"):
            self.run_order("create", expected=quote["quote"])
        with self.assertRaisesRegex(v.Error, "above_requested_price"):
            self.run_order("plan", budget="6")
        with self.assertRaisesRegex(v.Error, "must_use_current_plan"):
            self.run_order("plan", requested="vc2-1c-1gb")
        with self.assertRaisesRegex(v.Error, "must_use_current_region"):
            self.run_order("plan", region="other")
        self.api.country = "US"
        with self.assertRaisesRegex(v.Error, "must_be_japan"):
            self.run_order("plan")
        self.assertFalse(self.api.posts)

    def test_availability_and_unique_account_and_source_required(self):
        self.api.available = []
        with self.assertRaisesRegex(v.Error, "unavailable"):
            self.run_order("plan")
        self.api.available = [self.api.sku["id"]]
        self.api.keys *= 2
        with self.assertRaisesRegex(v.Error, "key_match_not_unique"):
            self.run_order("plan")
        self.api.instances *= 2
        with self.assertRaisesRegex(v.Error, "instance_match_not_unique"):
            self.run_order("plan")
        self.assertFalse(self.api.posts)

    def test_untracked_label_requires_reconcile(self):
        self.api.instances.append(dict(id="collision", label=v.LABEL))
        self.assertEqual(self.run_order("reconcile")["state"], "untracked_marker")
        with self.assertRaisesRegex(v.Error, "use_reconcile"):
            self.run_order("create", expected="wrong")

    def test_pagination_cursor_encoded_no_redirect(self):
        api = v.API("fixture")
        with patch.object(api, "request", side_effect=[
                dict(rows=[1], meta=dict(links=dict(next="a+/="))),
                dict(rows=[2], meta=dict(links=dict(next="")))]) as request:
            self.assertEqual(api.rows("/plans", "rows"), [1, 2])
            self.assertIn("cursor=a%2B%2F%3D", request.call_args.args[1])


if __name__ == "__main__":
    unittest.main()
