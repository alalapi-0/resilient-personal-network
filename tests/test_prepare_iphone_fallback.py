"""Offline tests with a private, synthetic device release and a stubbed checker."""
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from scripts import prepare_iphone_fallback as trial
from scripts import refresh_device_profiles as devices
from scripts.lib import vps_registry as registry


ENDPOINT = "192.0.2.12"


def fixture():
    # Deliberately put the proxied resolver first and the VLESS outbound last.
    return {
        "inbounds": [{"type": "tun", "auto_route": True, "dns_mode": "hijack"}],
        "outbounds": [
            {"type": "direct", "tag": "local"},
            {"type": "vless", "tag": "proxy", "server": ENDPOINT, "uuid": "placeholder",
             "tls": {"enabled": True, "reality": {"enabled": True, "public_key": "placeholder"}}},
        ],
        "dns": {"final": "remote", "strategy": "ipv4_only", "servers": [
            {"type": "https", "tag": "remote", "detour": "proxy", "server": "192.0.2.23"},
            {"type": "https", "tag": "near", "server": "192.0.2.24"},
        ]},
        "route": {"auto_detect_interface": True, "final": "proxy",
                  "rules": [{"ip_is_private": True, "outbound": "local"}]},
    }


class CandidateTests(unittest.TestCase):
    def test_only_proxy_and_direct_doh_gain_the_two_dial_fields(self):
        source = fixture()
        expected = fixture()
        for target in (expected["outbounds"][1], expected["dns"]["servers"][1]):
            target.update(network_strategy="fallback", fallback_delay="1s")
        result = trial.candidate(source, ENDPOINT)
        self.assertEqual(result, expected)
        self.assertEqual(source, fixture())
        self.assertEqual(trial.candidate(source, ENDPOINT), result)
        with self.assertRaises(ValueError):
            trial.candidate(result, ENDPOINT)

    def test_rejects_incompatible_bindings_and_existing_policies(self):
        for key in ("network_strategy", "network_type", "fallback_network_type", "fallback_delay",
                    "bind_interface", "inet4_bind_address", "inet6_bind_address", "detour",
                    "tcp_fast_open", "tcp_multi_path"):
            for index in (0, 1):
                with self.subTest(field=key, target=index), self.assertRaises(ValueError):
                    doc = fixture()
                    (doc["outbounds"][1], doc["dns"]["servers"][1])[index][key] = "existing"
                    trial.candidate(doc, ENDPOINT)
        for key in ("default_interface", "default_network_strategy", "default_network_type",
                    "default_fallback_network_type", "default_fallback_delay"):
            with self.subTest(field=key), self.assertRaises(ValueError):
                doc = fixture()
                doc["route"][key] = "existing"
                trial.candidate(doc, ENDPOINT)

    def test_rejects_drifted_source_or_ambiguous_targets(self):
        for edit in (
            lambda d: d["route"].update(auto_detect_interface=False),
            lambda d: d["route"].update(final="local"),
            lambda d: d["inbounds"].clear(),
            lambda d: d["outbounds"].append(d["outbounds"][1]),
            lambda d: d["outbounds"][1].update(server="192.0.2.99"),
            lambda d: d["outbounds"][1]["tls"].update(enabled=False),
            lambda d: d["outbounds"][1]["tls"]["reality"].update(enabled=False),
            lambda d: d["dns"].update(final="near"),
            lambda d: d["dns"]["servers"][0].update(detour="local"),
            lambda d: d["dns"]["servers"][1].update(type="udp"),
            lambda d: d["dns"]["servers"][1].update(tag="remote"),
        ):
            doc = fixture()
            edit(doc)
            with self.subTest(line=edit.__code__.co_firstlineno), self.assertRaises(ValueError):
                trial.candidate(doc, ENDPOINT)

    def test_rejects_non_ipv4_even_when_registration_matches(self):
        for endpoint in ("2001:db8::12", "fixture.invalid"):
            doc = fixture()
            doc["outbounds"][1]["server"] = endpoint
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                trial.candidate(doc, endpoint)

    def test_delta_guard_catches_changes_outside_allowlist(self):
        source = fixture()
        for edit in (
            lambda d: d["outbounds"][1].update(uuid="other"),
            lambda d: d["inbounds"][0].update(mtu=1200),
            lambda d: d["dns"]["servers"][0].update(network_strategy="fallback"),
            lambda d: d["dns"]["servers"][1].update(fallback_delay="2s"),
            lambda d: d["route"]["rules"].clear(),
            lambda d: d["outbounds"][0].update(network_strategy="fallback"),
        ):
            changed = trial.candidate(source, ENDPOINT)
            edit(changed)
            with self.subTest(line=edit.__code__.co_firstlineno), self.assertRaises(ValueError):
                trial.verify_delta(source, changed, ENDPOINT)


class StagingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="rpn-iphone-test-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.directory = self.root / "device-profiles"
        self.directory.mkdir(mode=0o700)
        self.trials = self.directory / "trials"
        for name in ("identity", "known_hosts"):
            devices.write_new(self.root / name, b"placeholder\n")
        registration = dict(schema=1, endpoint=ENDPOINT, ssh_port=22, username="fixture",
                            identity_file=str(self.root / "identity"),
                            known_hosts_file=str(self.root / "known_hosts"))
        registry.register(registry.encode(registration), root=self.root)
        devices.write_new(self.directory / ".publish.lock", b"")
        self.files = {trial.NAME: devices.encode(fixture()), "iphone-singbox-ipv6.json": b"{}\n",
                      "client-reference.json": b"{}\n", "vless-ipv4.txt": b"placeholder\n",
                      "vless-ipv6.txt": b"placeholder\n"}
        devices.publish(self.directory, self.files)
        self.release = devices.current_release(self.directory)
        self.stdout = io.StringIO()
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(contextlib.redirect_stdout(self.stdout))
        stack.enter_context(mock.patch.object(registry, "default_root", return_value=self.root))
        self.invoke = stack.enter_context(mock.patch.object(subprocess, "run"))
        self.ok = subprocess.CompletedProcess([], 0, stdout=b"")
        self.version = subprocess.CompletedProcess(
            [], 0, stdout=("sing-box version " + devices.PHONE_VERSION + "\n").encode())

    def test_default_memory_only_and_staging_requires_check(self):
        self.invoke.return_value = self.ok
        trial.run()
        self.invoke.assert_called_once()
        self.assertEqual(self.invoke.call_args.args[0], ["/usr/bin/jq", "empty"])
        with self.assertRaises(ValueError):
            trial.run(save=True)
        self.assertFalse(self.trials.exists())
        self.assertIn("NOT CHECKED", self.stdout.getvalue())

    def test_dns_window_keeps_both_earlier_profiles_and_checks_exact_delta(self):
        self.invoke.side_effect = [self.ok, self.version, self.ok, self.ok] * 3
        trial.run(True, True)
        old, = self.trials.glob("*/" + trial.OUTPUT)
        raw = old.read_bytes()
        trial.run(True, True, dns_window=True)
        new, = self.trials.glob("*/" + trial.DNS_OUTPUT)
        restored = json.loads(new.read_bytes())
        self.assertEqual(restored["dns"].pop("optimistic"), {"enabled": True, "timeout": "30s"})
        self.assertEqual(devices.encode(restored), raw)
        self.assertEqual([c.kwargs["input"] for c in self.invoke.call_args_list[-2:]], [raw, new.read_bytes()])
        inode = new.stat().st_ino
        trial.run(True, True, dns_window=True)
        self.assertEqual(new.stat().st_ino, inode)
        self.assertEqual(old.read_bytes(), raw)
        self.assertEqual(devices.current_release(self.directory), self.release)

    def test_dns_window_refuses_drift_or_existing_cache_policy(self):
        with self.assertRaises((ValueError, OSError)):
            trial.run(True, True, dns_window=True)
        for field in ("optimistic", "disable_cache", "disable_expire"):
            prior = trial.candidate(fixture(), ENDPOINT)
            prior["dns"][field] = True
            trial.stage(self.directory, devices.encode(prior))
            with self.assertRaises(ValueError):
                trial.dns_candidate(self.directory, prior)
        trial.stage(self.directory, devices.encode(trial.candidate(fixture(), ENDPOINT)))
        for f in self.trials.glob("*/" + trial.OUTPUT):
            f.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            trial.run(True, True, dns_window=True)
        self.invoke.assert_not_called()
        self.assertFalse(list(self.trials.glob("*/" + trial.DNS_OUTPUT)))

    def test_any_failed_check_blocks_staging(self):
        failure = subprocess.CompletedProcess([], 1, stdout=b"private diagnostic")
        wrong_version = subprocess.CompletedProcess([], 0, stdout=b"sing-box version 0.0.0\n")
        for sequence in ([failure], [self.ok, wrong_version], [self.ok, self.version, failure],
                         [self.ok, self.version, self.ok, failure]):
            with self.subTest(step=len(sequence)), self.assertRaises(ValueError):
                self.invoke.side_effect = sequence
                trial.run(check_vps=True, save=True)
            self.assertFalse(self.trials.exists())
        self.assertNotIn("private diagnostic", self.stdout.getvalue())

    def test_success_reuses_immutable_trial_and_preserves_current(self):
        self.invoke.side_effect = [self.ok, self.version, self.ok, self.ok] * 2
        trial.run(check_vps=True, save=True)
        target, = self.trials.iterdir()
        path = target / trial.OUTPUT
        self.assertEqual(registry.root_directory(target), target)
        self.assertEqual(registry.check_file(path), path)
        self.assertEqual(json.loads(path.read_bytes()), trial.candidate(fixture(), ENDPOINT))
        for call, expected in zip(self.invoke.call_args_list[2:], (self.files[trial.NAME], path.read_bytes())):
            self.assertIn("StrictHostKeyChecking=yes", call.args[0])
            self.assertEqual(call.args[0][-1], devices.CORE + " check -c stdin")
            self.assertEqual(call.kwargs["input"], expected)
        before = path.stat()
        trial.run(check_vps=True, save=True)
        self.assertEqual([target], list(self.trials.iterdir()))
        self.assertEqual(path.stat().st_ino, before.st_ino)
        self.assertEqual(path.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertEqual(devices.current_release(self.directory), self.release)
        self.assertEqual({f.name: f.read_bytes() for f in self.release.iterdir()}, self.files)
        for marker in (ENDPOINT, "placeholder", str(self.root)):
            self.assertNotIn(marker, self.stdout.getvalue())

    def test_source_digest_membership_and_lock_are_checked_before_commands(self):
        extra = self.release / "unexpected"
        devices.write_new(extra, b"placeholder")
        with self.assertRaises(ValueError):
            trial.run(True, True)
        extra.unlink()
        with (self.directory / ".publish.lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                trial.run(True, True)
        (self.release / "vless-ipv6.txt").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            trial.run(True, True)
        self.invoke.assert_not_called()
        self.assertFalse(self.trials.exists())

    def test_source_change_during_check_aborts_before_staging(self):
        def changed(*args):
            files = {**self.files, "client-reference.json": b'{"other":true}\n'}
            devices.publish(self.directory, files)

        self.invoke.return_value = self.ok
        with mock.patch.object(trial, "check_core", side_effect=changed), self.assertRaises(ValueError):
            trial.run(check_vps=True, save=True)
        self.assertFalse(self.trials.exists())

    def test_registration_change_during_check_aborts_before_staging(self):
        binding, fingerprint = registry._load(self.root)
        self.invoke.return_value = self.ok
        with mock.patch.object(registry, "_load", side_effect=[
            (binding, fingerprint), (binding, "different"),
        ]), mock.patch.object(trial, "check_core"), self.assertRaises(ValueError):
            trial.run(check_vps=True, save=True)
        self.assertFalse(self.trials.exists())

    def test_private_inputs_reject_hard_links_oversize_and_symlinked_output_parent(self):
        source = self.release / trial.NAME
        alias = self.root / "second-link"
        os.link(source, alias)
        with self.assertRaises(ValueError):
            trial.read_private(source)
        alias.unlink()
        with source.open("r+b") as output:
            output.truncate(4 * 1024 * 1024 + 1)
        with self.assertRaises(ValueError):
            trial.read_private(source)
        self.trials.symlink_to(self.release)
        with self.assertRaises(ValueError):
            trial.stage(self.directory, b"placeholder")
        self.assertEqual({p.name for p in self.release.iterdir()}, set(self.files))

    def test_existing_trial_rejects_unexpected_files_tampering_and_symlinks(self):
        data = devices.encode(trial.candidate(fixture(), ENDPOINT))
        trial.stage(self.directory, data)
        target, = self.trials.iterdir()
        path = target / trial.OUTPUT
        extra = target / "unexpected"
        devices.write_new(extra, b"placeholder")
        with self.assertRaises(ValueError):
            trial.stage(self.directory, data)
        extra.unlink()
        path.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            trial.stage(self.directory, data)
        self.assertEqual(path.read_bytes(), b"changed")
        path.unlink()
        path.symlink_to(self.release / trial.NAME)
        with self.assertRaises(ValueError):
            trial.stage(self.directory, data)
        self.assertEqual((self.release / trial.NAME).read_bytes(), self.files[trial.NAME])
