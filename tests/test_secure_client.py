import base64
import copy
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("secure_client", ROOT / "scripts/lib/secure_client.py")
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)


def node():
    return {"schema": "rpn.node.v1", "host": "192.0.2.10", "port": 443,
            "uuid": str(uuid.UUID(int=1, version=4)), "flow": "xtls-rprx-vision",
            "server_name": "www.example.com", "public_key": base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("="),
            "short_id": "00" * 8, "name": "fixture-node"}


class Store:
    def __init__(self):
        self.items = {}
    def add(self, name, payload):
        if name in self.items:
            raise client.ClientError("Keychain item already exists; not overwritten")
        self.items[name] = payload
    def read(self, name):
        return self.items[name]


class SecureClientTests(unittest.TestCase):
    def test_derived_fields_and_link_match_node(self):
        n = node()
        bundle = client.derive_profiles(n)
        self.assertEqual(bundle["activation"], "inactive-prepared")
        for kind in ("singbox-macos-mixed", "singbox-linux-tun", "singbox-mixed-test"):
            outbound = next(x for x in bundle["profiles"][kind]["outbounds"] if x["type"] == "vless")
            self.assertEqual(outbound["uuid"], n["uuid"])
            self.assertEqual(outbound["server"], n["host"])
            self.assertEqual(outbound["tls"]["reality"]["public_key"], n["public_key"])
            self.assertEqual(outbound["tls"]["reality"]["short_id"], n["short_id"])
        link = bundle["profiles"]["vless-link"]
        self.assertTrue(link.startswith("vless://"))
        self.assertIn(n["uuid"], link)
        self.assertIn("pbk=" + n["public_key"], link)
        self.assertEqual(len(link.splitlines()), 1)
        self.assertIn("username=" + n["uuid"], bundle["profiles"]["shadowrocket-macos"])

    def test_test_profile_has_no_direct_bypass(self):
        test = client.derive_profiles(node())["profiles"]["singbox-mixed-test"]
        self.assertEqual([x["type"] for x in test["outbounds"]], ["vless"])
        self.assertEqual(test["route"]["final"], "proxy")
        self.assertNotIn("rules", test["route"])
        self.assertNotIn("rule_set", test["route"])
        self.assertTrue(all(x["detour"] == "proxy" for x in test["dns"]["servers"]))
        self.assertEqual(test["inbounds"][0]["listen"], "127.0.0.1")
        self.assertTrue(test["log"]["disabled"])

    def test_shadowrocket_default_uses_builtin_proxy_and_keeps_domestic_rules(self):
        profile = client.derive_profiles(node())["profiles"]["shadowrocket-macos"]
        rules = profile.split("[Rule]", 1)[1]
        rules = [line.strip() for line in rules.splitlines()
                 if line.strip() and not line.lstrip().startswith(("#", ";"))]
        self.assertEqual([line for line in rules if line.startswith("FINAL,")], ["FINAL,PROXY"])
        self.assertEqual(rules[-1], "FINAL,PROXY")
        for domain in ("baidu.com", "bdstatic.com", "bdimg.com"):
            self.assertIn("DOMAIN-SUFFIX," + domain + ",direct", rules)
        self.assertIn("GEOIP,CN,direct", rules)

    def test_shadowrocket_checker_rejects_unsafe_default_with_ai_rules_intact(self):
        profile = client.derive_profiles(node())["profiles"]["shadowrocket-macos"]
        # AI rules remain intact: checking them alone missed the live incident.
        lines = profile.splitlines()
        final = next(line for line in lines if line.startswith("FINAL,"))
        cases = {
            "direct": profile.replace(final, "FINAL,DIRECT"),
            "missing": profile.replace(final, ""),
            "duplicate": profile.replace(final, "FINAL,PROXY\nFINAL,DIRECT"),
            "not_last": profile.replace(final, "FINAL,PROXY\nDOMAIN-SUFFIX,example.net,direct"),
        }
        with tempfile.TemporaryDirectory(prefix="rpn-shadowrocket-check-") as folder:
            path = Path(folder) / "fixture.conf"
            for label, content in cases.items():
                with self.subTest(case=label):
                    path.write_text(content)
                    path.chmod(0o600)
                    result = subprocess.run(
                        ["bash", str(ROOT / "scripts/check_shadowrocket_macos.sh")],
                        env={**os.environ, "CONFIG_FILE": str(path)}, capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(b"FINAL", result.stdout + result.stderr)

    def test_shadowrocket_checker_accepts_prepared_profile(self):
        with tempfile.TemporaryDirectory(prefix="rpn-shadowrocket-check-") as folder:
            path = Path(folder) / "fixture.conf"
            path.write_text(client.derive_profiles(node())["profiles"]["shadowrocket-macos"])
            path.chmod(0o600)
            result = subprocess.run(
                ["bash", str(ROOT / "scripts/check_shadowrocket_macos.sh")],
                env={**os.environ, "CONFIG_FILE": str(path)}, capture_output=True)
            self.assertEqual(result.returncode, 0)

    def test_ipv4_dns_with_dual_stack_capture_and_management_exclusions(self):
        profiles = client.derive_profiles(node())["profiles"]
        tun = profiles["singbox-linux-tun"]["inbounds"][0]
        self.assertEqual(tun["address"], ["172.18.0.1/30", "fdfe:dcba:9876::1/126"])
        self.assertEqual(tun["route_exclude_address"], ["100.64.0.0/10", "fd7a:115c:a1e0::/48"])
        self.assertNotIn("route_exclude_address", profiles["singbox-macos-mixed"]["inbounds"][0])
        for name in ("singbox-macos-mixed", "singbox-linux-tun", "singbox-mixed-test"):
            self.assertEqual(profiles[name]["dns"]["strategy"], "ipv4_only")
        rules = profiles["singbox-linux-tun"]["route"]["rules"]
        self.assertTrue(any("openai.com" in rule.get("domain_suffix", []) and rule["outbound"] == "proxy" for rule in rules))
        self.assertTrue(any("100.64.0.0/10" in rule.get("ip_cidr", []) and rule["outbound"] == "direct" for rule in rules))
        self.assertIn("ipv6 = false", profiles["shadowrocket-macos"])

    def test_input_not_mutated(self):
        n = node()
        before = copy.deepcopy(n)
        client.derive_profiles(n)
        self.assertEqual(n, before)

    def test_missing_and_secret_unknown_fields_rejected(self):
        for field in node():
            n = node()
            del n[field]
            with self.assertRaises(client.ClientError):
                client.derive_profiles(n)
        n = node()
        n["private_key"] = "DO_NOT_STORE_PRIVATE_KEY"
        with self.assertRaises(client.ClientError):
            client.derive_profiles(n)

    def test_rejects_parser_injection_without_value_in_error(self):
        for field in ("host", "uuid", "flow", "server_name", "public_key", "short_id", "name"):
            n = node()
            marker = 'SECRET_SENTINEL\n[Proxy]\nmalicious = direct'
            n[field] = marker
            with self.assertRaises(client.ClientError) as caught:
                client.derive_profiles(n)
            self.assertNotIn("SECRET_SENTINEL", str(caught.exception))

    def test_rejects_bad_types_versions_and_ranges(self):
        for field, value in (("port", True), ("port", 0), ("port", 65536), ("schema", "other"),
                             ("host", "::1"), ("host", "127.0.0.1"), ("name", "a,b"),
                             ("short_id", "a"), ("public_key", "x" * 43), ("flow", None)):
            n = node()
            n[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(client.ClientError):
                client.derive_profiles(n)
        with self.assertRaises(client.ClientError):
            client.derive_profiles(node(), mixed_port=22)

    def test_store_roundtrip_and_no_overwrite(self):
        store = Store()
        client.save_keychain(node(), store)
        before = store.items["fixture-node"]
        with self.assertRaises(client.ClientError):
            client.save_keychain(node(), store)
        self.assertEqual(store.items["fixture-node"], before)
        self.assertEqual(client.load_keychain("fixture-node", store)["node"], node())

    def test_store_failure_does_not_fallback_to_files(self):
        class Denied(Store):
            def add(self, name, payload):
                raise client.ClientError("Keychain write failed")
        with self.assertRaises(client.ClientError):
            client.save_keychain(node(), Denied())

    def test_read_rederives_instead_of_trusting_stored_profile(self):
        store = Store()
        client.save_keychain(node(), store)
        saved = json.loads(store.items["fixture-node"])
        saved["profiles"]["singbox-mixed-test"]["outbounds"] = [{"type": "direct"}]
        store.items["fixture-node"] = json.dumps(saved).encode()
        result = client.load_keychain("fixture-node", store)
        self.assertEqual(result["profiles"]["singbox-mixed-test"]["outbounds"][0]["type"], "vless")

    def test_read_rejects_account_mismatch(self):
        store = Store()
        client.save_keychain(node(), store)
        store.items["other"] = store.items["fixture-node"]
        with self.assertRaises(client.ClientError):
            client.load_keychain("other", store)

    def test_cli_fixed_output_and_malformed_redaction(self):
        command = [sys.executable, str(ROOT / "scripts/lib/secure_client.py"), "check"]
        result = subprocess.run(command, input=json.dumps(node()).encode(), capture_output=True)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"[ok] inactive profiles prepared\n")
        for raw in (b'SECRET_SENTINEL', b'{"private_key":"SECRET_SENTINEL"}', b'x' * (client.MAX_INPUT + 1)):
            result = subprocess.run(command, input=raw, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"SECRET_SENTINEL", result.stdout + result.stderr)
            self.assertNotIn(b"Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
