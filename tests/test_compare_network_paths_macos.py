"""Offline tests. All three hosts are simulated."""
from contextlib import redirect_stdout
import io
import json
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from scripts import compare_network_paths_macos as c


class Comparison(unittest.TestCase):
    def setUp(self):
        self.ts = int(time.time())
        self.q = dict(schema=1, nonce="b"*32, generation="c"*64)
        self.row = dict(time=self.ts, home_wifi="approved", service="adopted", direct_https="ok",
                        proxy_egress="match", openai="ok", entry4="up", entry6="unknown",
                        family4="not_tested", family6="not_tested")
        self.ev = dict(self.q, host="lab-root", started_at=self.ts, completed_at=self.ts,
                       rounds=[self.row], verdict="healthy")
        self.reply = dict(started=self.ts, stage="observed", owner={"owner": "clear"},
                          management=None, evidence=self.ev, timings=dict(service="unknown", targets={
                              name: c.receiver.audit.probe_target(name, False) for name in ("api", "chatgpt")}))

    def test_bounded_single_worker(self):
        calls = []

        def simulate(argv, **kwargs):
            calls.append(argv)
            if argv[0].endswith("systemctl"):
                return subprocess.CompletedProcess(argv, 0, stdout=b"LoadState=loaded\nActiveState=inactive\n")
            data = {"attest-service": {"attestation": "current"}, "owner-status": {"owner": "clear"}}
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(data.get(argv[-1], self.ev)).encode())

        with patch.object(subprocess, "run", side_effect=simulate), patch.object(c.sys, "stdin") as stream, \
                redirect_stdout(io.StringIO()) as output:
            stream.buffer.read.return_value = json.dumps(self.q).encode()
            exec(compile(c.worker_source(), "<test>", "exec"), {})
        report = c.verify_home(json.loads(output.getvalue()), self.q, self.ts)
        self.assertEqual(report["home"]["verdict"], "healthy")
        self.assertEqual(report["timings"]["service"], "inactive")
        self.assertNotIn(self.q["generation"], json.dumps(report))
        self.assertEqual([a[-1] for a in calls if a[0].endswith("python3")],
                         ["attest-service", "owner-status", calls[3][-1], "attest-service"])
        self.assertTrue(calls[3][-1].endswith("/rotation_home_probe.py"))

    def test_strict_receipt(self):
        for extra in [dict(management={"running": True, "restarts": "sensitive"}),
                      dict(evidence=dict(self.ev, nonce="a"*32)), dict(private="private"),
                      dict(timings={"service": "active"}), dict(stage="attest")]:
            with self.assertRaises((ValueError, KeyError)):
                c.verify_home(dict(self.reply, **extra), self.q, self.ts)
        for stage in ("attest", "owner", "timings", "business", "recheck"):
            self.assertEqual(c.verify_home(dict(started=self.ts, stage=stage), self.q, self.ts),
                             {"stage": stage})

    def test_isolated_pair_with_stub_publication(self):
        ns = {}
        exec(compile(c.worker_source(True).rsplit("\nhome_worker()", 1)[0], "<fixture>", "exec"), ns)
        with tempfile.TemporaryDirectory() as tmp:
            base = c.Path(tmp).resolve()
            dest = base / ".local/lib/rpn-rotation"
            dest.mkdir(parents=True, mode=0o700)

            def private(path, data):
                path.write_bytes(data)
                path.chmod(0o600)

            raw = json.dumps({"profiles": {"ipv6": {}}, "addresses": ["192.0.2.10", "2001:db8::1"]}).encode()
            txn = ns["digest"](raw)
            folder = base / ".local/state/rpn-home-node" / txn
            (folder / "reply").mkdir(parents=True, mode=0o700)
            private(folder / "plan.json", raw)
            private(folder / "reply/status", b"confirmed-ipv6")
            binding = dict(transaction=txn, schema=1, generation=self.q["generation"],
                           service_sha256="d"*64, proxy_port=3000)
            private(dest / "home-binding.json", json.dumps(binding).encode())
            for name in ns["REVIEWED"]:
                private(dest / name, b"placeholder")
                ns["REVIEWED"][name] = ns["digest"](b"placeholder")
            pins = {p.name: ns["digest"](p.read_bytes()) for p in dest.iterdir()}
            private(dest / "home-install.json", json.dumps(pins).encode())
            ns["protected_root_bytes"] = lambda _: b"{}"
            ns["isolated_family"] = lambda _b, _g, v, _s, _t: "usable" if v == 6 else "unknown"
            proc = subprocess.CompletedProcess([], 0, stdout=b"0 0 local [2001:db8::1]:3000")
            with patch.object(subprocess, "run", return_value=proc), patch.object(time, "sleep"):
                summary = ns["family_review"](base, self.q, self.ev)
                self.assertEqual(summary["rounds"], [["unknown", "usable"]] * 2)
                self.assertEqual((summary["enrolled"], summary["sockets"]), ("ipv6", "ipv6"))
                ns["REVIEWED"]["rotation_home_probe.py"] = "0"*64
                self.assertEqual(ns["family_review"](base, self.q, self.ev)["rounds"], [])
            checked = c.verify_home(dict(self.reply, families=summary), self.q, self.ts)
            self.assertNotIn("2001:db8", json.dumps(checked))
            summary["extra"] = "private"
            with self.assertRaises(ValueError):
                c.verify_home(dict(self.reply, families=summary), self.q, self.ts)

    def test_ssh_no_retry_no_raw_output(self):
        with patch.object(c.home.patrol_transport, "ssh_argv", return_value=["mesh"]), \
                patch.object(c.subprocess, "run", side_effect=TimeoutError("private")) as rpc:
            self.assertEqual(c.bounded(c.linux_sample, "c"*64), {"status": "timeout"})
            self.assertEqual(rpc.call_count, 1)
            self.assertNotIn("c"*64, rpc.call_args.args[0][-1])
        p = subprocess.CompletedProcess([], 255, stderr=b"Host key verification failed. private")
        with patch.object(subprocess, "run", return_value=p) as runner:
            self.assertEqual(c.bounded(c.vps_sample, c.Path("/fixture")), {"status": "identity_unverified"})
            self.assertEqual(runner.call_count, 1)

    def test_pinned_routes(self):
        for raw, category in [(b"Connection timed out during banner exchange", "banner_timeout"),
                              (b"connection refused", "refused"), (b"connection reset", "closed"),
                              (b"some private error", "ssh_exit"), (b"host key verification failed", None)]:
            proc = subprocess.CompletedProcess([], 255, stderr=raw)
            with patch.object(c.home.patrol_transport, "ssh_argv", return_value=["mesh"]), \
                    patch.object(c.home.patrol_transport, "verified_backup_argv", return_value=[
                        "ssh", "-F", "fixture", "-o", "StrictHostKeyChecking=yes", "lab-linux-backup"]), \
                    patch.object(subprocess, "run", return_value=proc) as run:
                m, l = c.inspect_management("c"*64)
                if category is None:
                    self.assertEqual((l["status"], m["status"], run.call_count), ("identity_unverified", "skipped", 1))
                elif category == "ssh_exit":
                    self.assertEqual((l["result"]["stage"], m["status"], run.call_count), (category, "skipped", 1))
                else:
                    self.assertEqual((m["result"]["stage"], l["route"], run.call_count), (category, "relay", 2))
                    self.assertIn("ClearAllForwardings=yes", run.call_args.args[0])
                self.assertNotIn("private", json.dumps([m, l]))

    def test_enrolled_budget_keeps_pins_and_ignores_only_the_export_override(self):
        args = ["ssh", "-F", "fixture", "-o", "StrictHostKeyChecking=yes",
                "-o", "ConnectTimeout=10", "lab-linux-backup"]
        with patch.object(c.home.patrol_transport, "verified_backup_argv", return_value=args):
            actual = c.relay_argv()
            self.assertNotIn("ConnectTimeout=10", actual)
            self.assertIn("ConnectTimeout=10", args)
            self.assertIn("StrictHostKeyChecking=yes", actual)
            self.assertIn("ForwardAgent=no", actual)
            fields = (b"connecttimeout 30\nstricthostkeychecking true\nbatchmode yes\n"
                      b"clearallforwardings yes\nforwardagent no\ncontrolmaster false\n"
                      b"updatehostkeys false\nconnectionattempts 1\n")
            with patch.object(c.subprocess, "run") as run:
                run.return_value.stdout = fields
                self.assertEqual(c.relay_login_limit(actual), 45)
                self.assertEqual(run.call_args.args[0][-2:], ["-G", args[-1]])
                for bad in (fields.replace(b"30", b"none"), fields.replace(b"30", b"121"),
                            fields.replace(b"true", b"false"), fields + b"controlpath other\n"):
                    run.return_value.stdout = bad
                    with self.assertRaises(ValueError):
                        c.relay_login_limit(actual)
            args[-2] = "ConnectTimeout=99"
            with self.assertRaises(ValueError):
                c.relay_argv()

    def test_slow_relay_keeps_latency_warning_and_does_not_retry(self):
        reply = subprocess.CompletedProcess([], 0, stdout=b"verified", stderr=b"")
        with patch.object(c, "linux_sample", return_value={"stage": "observed"}), \
                patch.object(c, "relay_argv", return_value=["ssh", "fixture"]), \
                patch.object(c, "relay_login_limit", return_value=45), \
                patch.object(c.subprocess, "run", return_value=reply) as run, \
                patch.object(c.time, "monotonic", side_effect=[0, 1, 2, 3, 15, 16]):
            relay, linux = c.inspect_management("c"*64)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.kwargs["timeout"], 45)
        self.assertEqual(linux["route"], "mesh")
        self.assertEqual(c.disposition("other_login", relay), "login_slow")

    def sample_set(self):
        def received(**fields):
            return dict(status="received", result=fields)

        service = dict(active=True, listening=True)
        targets = {name: dict.fromkeys(c.receiver.PHASES, "pass") for name in ("api", "chatgpt")}
        return dict(vps=received(proxy=service, ssh=service, openai=dict(status="response", http=401),
                                 chatgpt=dict(status="response", http=200)),
                    mac=received(path="matched", targets=targets),
                    linux=received(stage="observed", home=self.ev, timings=dict(service="active", targets=targets)),
                    other_login=received(stage="login_verified"))

    def test_receipt_is_not_a_healthy_probe(self):
        data = self.sample_set()
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(c.summarize(data), 0)
            self.row.update(proxy_egress="transport_failed", openai="transport_failed",
                            family4="unknown", family6="usable")
            self.ev["verdict"] = "unknown"
            self.assertEqual(c.summarize(data), 1)
            data["other_login"]["result"]["stage"] = "banner_timeout"
            self.assertEqual(c.summarize(data), 1)
        self.assertIn("linux transport_failure_observed", output.getvalue())
        self.assertIn("other_login banner_timeout", output.getvalue())
        self.assertNotIn(self.q["nonce"], output.getvalue())
        self.assertEqual(self.ev["verdict"], "unknown")

    def test_login_and_optional_evidence_remain_independent(self):
        data = self.sample_set()
        with redirect_stdout(io.StringIO()) as output:
            data["other_login"]["result"]["stage"] = "banner_timeout"
            self.assertEqual(c.summarize(data), 1)
            data["other_login"]["result"]["stage"] = "login_verified"
            self.assertEqual(c.summarize(data, True), 1)
            review = dict(helper="verified", manifest="unreadable", rounds=[["usable", "usable"]] * 2)
            data["linux"]["result"]["families"] = review
            self.assertEqual(c.summarize(data, True), 1)
            review["manifest"] = "match"
            self.assertEqual(c.summarize(data, True), 0)
            review["rounds"] = [["unknown", "usable"], ["usable", "usable"]]
            self.assertEqual(c.summarize(data, True), 1)
        self.assertIn("system_manifest unreadable", output.getvalue())
        self.assertIn("isolated_families probe_pass", output.getvalue())
        self.assertIn("linux probe_pass", output.getvalue())

    def test_partial_or_unknown_results_are_not_success(self):
        data = self.sample_set()
        data["vps"]["result"]["openai"]["http"] = 500
        data["mac"]["result"]["targets"]["api"]["http"] = "fail"
        data["linux"]["result"]["timings"]["service"] = "inactive"
        data["other_login"]["result"]["stage"] = "sensitive"
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(c.summarize(data), 1)
        self.assertIn("vps https_unverified", output.getvalue())
        self.assertIn("mac https_unverified", output.getvalue())
        self.assertIn("linux service_unverified", output.getvalue())
        self.assertNotIn("sensitive", output.getvalue())

    def test_change_during_observation_blocks_save(self):
        with patch.object(c.sys, "platform", "darwin"), patch.object(c.sys, "argv", ["test"]), \
                patch.object(c, "registry") as registry, patch.object(c, "bounded", return_value={}), \
                patch.object(c.receiver, "save") as save:
            registry._load.side_effect = [({"endpoint": "192.0.2.1"}, "old"), ({}, "changed")]
            with self.assertRaises(ValueError):
                c.main()
            save.assert_not_called()

    def test_legacy_office_observations_do_not_change_remote_results(self):
        data = self.sample_set()
        local = data.pop("mac")
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(c.summarize(data), 0)
            for entry in (local, {"status": "timeout"}, {"status": "received"}, None):
                self.assertEqual(c.summarize(dict(data, mac=entry)), 0)
            for missing in ("linux", "vps"):
                partial = dict(data, mac=local)
                del partial[missing]
                self.assertEqual(c.summarize(partial), 1)
                self.assertEqual(c.summarize(partial, review=True), 1)
            self.assertEqual(c.summarize({"mac": local}), 1)
            with self.assertRaises(ValueError):
                c.summarize(dict(data, unexpected={"status": "timeout"}))
            self.assertEqual(c.summarize(dict(data, mac=local, linux={"status": "timeout"})), 1)
            self.assertEqual(c.summarize(dict(data, mac=local, vps={"status": "unverified"})), 1)
        self.assertIn("legacy excluded: mac timeout", output.getvalue())
        self.assertIn("linux unverified", output.getvalue())
        self.assertIn("vps unverified", output.getvalue())

    def test_mac_only_coordinates_remote_checks(self):
        from scripts import observe_three_devices_macos as observe
        data = self.sample_set()
        for managed in (False, True):
            argv = ["compare"] + (["--compare-management"] if managed else [])
            with self.subTest(managed=managed), patch.object(c.sys, "platform", "darwin"), \
                    patch.object(c.sys, "argv", argv), patch.object(c, "registry") as registry, \
                    patch.object(observe, "mac_sample", side_effect=AssertionError) as local, \
                    patch.object(c, "vps_sample", return_value=data["vps"]["result"]) as vps, \
                    patch.object(c, "linux_sample", return_value=data["linux"]["result"]) as linux, \
                    patch.object(c, "inspect_management", return_value=(data["other_login"], data["linux"])) as both, \
                    patch.object(c.receiver, "save") as save, redirect_stdout(io.StringIO()) as output:
                registry._load.return_value = ({"endpoint": "192.0.2.1"}, "current")
                self.assertEqual(c.main(), 0)
                local.assert_not_called()
                vps.assert_called_once()
                self.assertEqual(linux.call_count, int(not managed))
                self.assertEqual(both.call_count, int(managed))
                save.assert_called_once()
                self.assertEqual(set(save.call_args.args[0]["samples"]),
                                 {"vps", "linux", "other_login"} if managed else {"vps", "linux"})
                self.assertNotIn("mac ", output.getvalue())
