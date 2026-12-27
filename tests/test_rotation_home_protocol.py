import ipaddress
import json
import sys
import unittest
from unittest.mock import patch

from scripts import rotation_home_probe as home

# The same two standalone workers run from their private installed directory on Linux.
with patch.dict(sys.modules, {"rotation_home_probe": home}):
    from scripts import rotation_home_protocol as protocol


class HomeProtocolTests(unittest.TestCase):
    def test_diagnosis_rejects_stale_metadata_or_swapped_code_before_executing_adapter(self):
        source = b"raise AssertionError('unexpected execution')"
        original = "4"*64
        components = [["unit","9"*64], ["program",home.digest(source)]]
        with patch.dict(home.BOOT_BUILDS, {original:home.digest(source)}), \
             patch.object(home, 'home_stage', return_value=(('first','second'),'device')), \
             patch.object(home, 'stage_plan', return_value={'runtime_sha':original}), \
             patch.object(home, 'service_components', return_value=components), \
             patch.object(home, 'approved_wifi', return_value=True), \
             patch.object(home, 'route', return_value='device'), \
             patch.object(home, 'file_bytes') as read, patch.object(home, 'protected_root_bytes') as program:
            binding, prior, _ = home.binding_options("1"*64, 12345, "7"*64, original, components)
            job = dict(binding=binding, generation=binding["generation"], family=4, second=False, tcp="up")
            read.return_value = json.dumps(prior).encode()
            with self.assertRaises(ValueError):
                protocol.diagnose(job)
            program.assert_not_called()
            read.return_value = json.dumps(binding).encode()
            program.return_value = source + b"\n"
            with self.assertRaises(ValueError):
                protocol.diagnose(job)
            program.return_value = source
            with self.assertRaisesRegex(AssertionError, 'unexpected execution'):
                protocol.diagnose(job)

    def test_tcp_open_and_handshake_failure_is_confirmed_only_with_physical_attempt(self):
        self.assertEqual(protocol.assess("transport_failed", "transport_failed", True, "up", True), "unusable")
        self.assertEqual(protocol.assess("transport_failed", "transport_failed", False, "up", True), "unknown")
        self.assertEqual(protocol.assess("ok", "transport_failed", True, "up", True), "unknown")
        self.assertEqual(protocol.assess("unknown", "transport_failed", True, "unreachable", True), "unknown")
        self.assertEqual(protocol.assess("transport_failed", "transport_failed", True, "up", False), "unknown")
        self.assertEqual(protocol.assess("ok", "ok", True, "up", True), "usable")

    def test_generated_client_has_exactly_one_vless_egress_and_loopback_inbound(self):
        addr = ipaddress.ip_address("2001:db8::1")
        resolver = {"type": "https", "tag": "resolver", "server": "1.1.1.1", "detour": "proxy"}
        node = {"type": "vless", "tag": "old", "server": str(addr), "server_port": 53215,
                "flow": "xtls-rprx-vision", "tls": {"enabled": True, "reality": {
                    "enabled": True, "public_key": "dummy", "short_id": "00"}}}
        original = {"inbounds": [{"type": "tun"}], "outbounds": [{"type": "direct"}, node],
                    "dns": {"servers": [resolver, {"type": "local"}]}}
        cfg = protocol.isolated_profile(original, addr, 53215, "testwifi", 12345)
        self.assertEqual(cfg["inbounds"], [{"type":"mixed", "listen":"127.0.0.1", "listen_port":12345}])
        self.assertEqual([o["type"] for o in cfg["outbounds"]], ["vless"])
        self.assertEqual(cfg["route"]["final"], cfg["outbounds"][0]["tag"])
        self.assertEqual(cfg["dns"]["servers"], [resolver])
        self.assertEqual(cfg["outbounds"][0]["bind_interface"], "testwifi")
        self.assertNotIn("rules", cfg["route"])
        self.assertNotIn("bind_interface", node)
        with self.assertRaises(ValueError):
            protocol.isolated_profile(original, addr, 22, "testwifi", 12345)

    def test_production_check_does_not_exhaust_the_half_hour_probe(self):
        # A normal production sample never starts the two diagnostic clients.
        binding = dict(schema=1, generation="c"*64, service_sha256="f"*64, transaction="a"*64, proxy_port=23456)
        generation = "c"*64
        addrs = tuple(map(ipaddress.ip_address, ("192.0.2.1", "2001:db8::1")))
        with patch.object(home, "home_stage", return_value=(addrs, "testwifi")), \
             patch.object(home, "approved_wifi", return_value=True), \
             patch.object(home, "active_service", return_value="fresh invocation"), \
             patch.object(home, "service_matches", return_value=True), \
             patch.object(home, "addresses_on", return_value=set()), \
             patch.object(home, "direct_check", return_value="ok"), \
             patch.object(home, "proxy_check", side_effect=lambda h,p,g,d:"match" if g else "ok"), \
             patch.object(home, "entry", return_value="up"), patch.object(home,"isolated_family") as clients:
            sample=home.sample(None,binding,generation,False)
        self.assertEqual(home.round_result(sample),"healthy")
        self.assertEqual(sample["family4"],"not_tested")
        clients.assert_not_called()

    def test_service_change_between_rounds_invalidates_older_correlated_failures(self):
        req={"schema":1,"nonce":"0"*32,"generation":"1"*64}
        binding=dict(schema=1,generation="1"*64,transaction="2"*64,proxy_port=23456,service_sha256="f"*64)
        r={"time":100, "home_wifi":"approved", "service":"adopted", "direct_https":"ok",
           "proxy_egress":"transport_failed", "openai":"transport_failed","entry4":"up","entry6":"up",
           "family4":"unusable","family6":"unusable"}
        with patch.object(home,"sample",side_effect=[r,dict(r,time=130)]), \
             patch.object(home,"active_service",side_effect=["before","after"]), \
             patch.object(home.time,"time",return_value=130), patch.object(home.time,"sleep"):
            self.assertEqual(home.collect(req,None,binding)["verdict"],"unknown")


if __name__ == "__main__":
    unittest.main()
