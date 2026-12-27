import io
import ipaddress
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import rotation_home_probe as probe
from scripts import rotation_home_install as install


NONCE = "a" * 32
GEN = "b" * 64


def bad_round(t):
    return dict(time=t, home_wifi="approved", service="adopted", direct_https="ok",
                proxy_egress="transport_failed", openai="transport_failed", entry4="unreachable", entry6="unreachable", family4="unusable", family6="unusable")


def record(rounds):
    return dict(schema=1, nonce=NONCE, generation=GEN, host="lab-root", started_at=900,
                completed_at=950, rounds=rounds, verdict=probe.verdict(rounds))


class HomeProbeTests(unittest.TestCase):
    def test_two_distinct_rounds_with_only_known_failures(self):
        result = record([bad_round(900), bad_round(930)])
        self.assertEqual(probe.validate_evidence(result, NONCE, GEN, 951), "confirmed_path_failure")
        for field, neutral in [("family4", "usable"), ("family6", "unknown"), ("direct_https", "failed"),
                               ("openai", "ok"), ("proxy_egress", "different"), ("home_wifi", "unknown"),
                               ("service", "unknown")]:
            for i in range(2):
                rounds = [bad_round(900), bad_round(930)]
                rounds[i][field] = neutral
                with self.subTest(field=field, sample=i):
                    self.assertNotEqual(probe.validate_evidence(record(rounds), NONCE, GEN, 951), "confirmed_path_failure")

    def test_transient_and_single_sample_never_qualify(self):
        first = bad_round(900)
        recovered = dict(first, time=934, proxy_egress="match", openai="ok", entry6="up")
        self.assertEqual(probe.validate_evidence(record([first, recovered]), NONCE, GEN, 951), "healthy")
        self.assertEqual(probe.validate_evidence(record([first]), NONCE, GEN, 951), "unknown")

    def test_reject_replay_staleness_forged_verdict_malformed_and_clock_regression(self):
        good = record([bad_round(900), bad_round(930)])
        for updated in [dict(nonce="0"*32), dict(generation="1"*64), dict(completed_at=9999),
                        dict(started_at=500), dict(rounds=[bad_round(900),bad_round(929)]),
                        dict(rounds=[dict(bad_round(900), extra="unexpected"),bad_round(930)]),
                        dict(rounds=[dict(bad_round(900), home_wifi=True),bad_round(930)]),
                        dict(rounds=[dict(bad_round(900), family4="usable"),bad_round(930)]),
                        dict(host="Mac"), dict(schema=True)]:
            with self.subTest(keys=list(updated)):
                with self.assertRaises(ValueError):
                    probe.validate_evidence(dict(good, **updated), NONCE, GEN, 951)
        with self.assertRaises(ValueError):
            probe.validate_evidence(good, NONCE, GEN, 1021)

    def test_direct_or_ambiguous_proxy_route_prevents_network_request(self):
        with patch.object(probe, 'resolve', return_value=ipaddress.ip_address('198.51.100.2')), \
                patch.object(probe, 'route',return_value='tailscale0'), patch.object(probe, 'https') as https:
            self.assertEqual(probe.safe(probe.proxy_check,'api.openai.com','/v1/models'), 'unknown')
            https.assert_not_called()

    def test_adoption_drift_prevents_billing_evidence(self):
        challenge = probe.request(dict(schema=1,nonce=NONCE,generation=GEN))
        binding = dict(schema=1,transaction="e"*64, generation=GEN, proxy_port=12345, service_sha256="f"*64)
        addresses = [ipaddress.ip_address("192.0.2.1"),ipaddress.ip_address("2001:db8::1")]
        with patch.object(probe, 'home_stage',return_value=(addresses,'wlan0')), \
                patch.object(probe,'approved_wifi',return_value=True), \
                patch.object(probe,'active_service',return_value='1'*32), \
                patch.object(probe,'stage_plan',return_value={"runtime_sha":"2"*64}), \
                patch.object(probe,'service_components',return_value=[["unit","a"*64],["program","2"*64]]), \
                patch.object(probe,'entry') as port:
            result = probe.collect(challenge,Path('/unused'),binding)
            self.assertEqual(result['verdict'],'unknown')
            port.assert_not_called()

    def test_installer_uses_matching_private_pair_only(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(sys.modules, {"rotation_home_probe":probe}):
            target=Path(folder).resolve()
            ips=["192.0.2.17","2001:db8::f"]
            for n,addr in zip((4,6),ips):
                literal=addr if n==4 else '['+addr+']'
                path=target/f'IPv{n}-node.txt'
                path.write_text(f'vless://fixture@{literal}:28970?type=tcp&security=reality&flow=xtls-rprx-vision#fixture-IPv{n}\n')
                path.chmod(0o600)
            self.assertEqual(install.bundle_expected(target,ips),28970)
            path.write_text(path.read_text().replace(':28970?',':28971?'))
            with self.assertRaises(ValueError):
                install.bundle_expected(target,ips)

    def test_session_gate_never_invokes_shutdown_or_receives_untested_input(self):
        with patch.object(probe,"owner_process_state",return_value="owner_exit_required"), \
                patch.object(probe,"command",side_effect=AssertionError("unexpected command")):
            self.assertEqual(probe.owner_gate('owner-status',Path("/unused")), "owner_exit_required")
        stdin=type("Input",(),{"buffer":io.BytesIO(b"{}")})()
        with patch.object(sys,"stdin",stdin), patch.object(probe,"owner_process_state") as state, \
                patch.object(probe,"file_bytes", return_value=json.dumps({"generation":GEN}).encode()):
            with self.assertRaises((KeyError,ValueError)):
                probe.owner_gate("owner-normal-quit",Path("/unused"))
            state.assert_not_called()

    def test_one_failure_subsequent_exception_is_unknown(self):
        ch=dict(schema=1,generation=GEN,nonce=NONCE)
        binding=dict(schema=1,transaction="e"*64,generation=GEN,proxy_port=12345,service_sha256="f"*64)
        with patch.object(probe,"active_service",return_value="1"*32), patch.object(probe,"sample",side_effect=[bad_round(900),RuntimeError("changed")]), \
                patch.object(probe.time,"sleep"), patch.object(probe.time,"time",return_value=900):
            self.assertEqual(probe.collect(ch,Path("unused"),binding)["verdict"],"unknown")


if __name__ == "__main__":
    unittest.main()
