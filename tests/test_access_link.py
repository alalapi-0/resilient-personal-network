import json
import unittest

from scripts import check_access_link as access


class AccessLinkTest(unittest.TestCase):
    def inspect(self, curl_results=(True, False), associated=True, route_verified=True):
        calls = []
        def fixture(cmd, timeout=4):
            calls.append(cmd)
            if cmd[:3] == ["nmcli", "radio", "wifi"]:
                return 0, "enabled", ""
            if cmd[0] == "iw":
                return 0, "Connected to withheld" if associated else "Not connected.", ""
            if cmd[0] == "nmcli":
                self.assertEqual(cmd[-2:], ["--rescan", "no"])
                return 0, "*:private-network\n:private-network\n:private-other\n:not-authorized", ""
            if cmd[:5] == ["ip", "-6", "-j", "address", "show"]:
                return 0, '[{"addr_info":[{"family":"inet6","local":"2001:db8::2"}]}]', ""
            if cmd[:5] == ["ip", "-6", "-j", "route", "show"]:
                return 0, "[]", ""
            if cmd[:5] == ["ip", "-4", "-j", "route", "show"]:
                return 0, '[{"dev":"fixture0"}]', ""
            if cmd[:5] == ["ip", "-4", "-j", "address", "show"]:
                return 0, '[{"addr_info":[{"family":"inet","local":"192.0.2.12"}]}]', ""
            if cmd[0] == "ip":
                return 0, json.dumps([{"dev": "fixture0" if route_verified else "tun0"}]), ""
            self.assertEqual(cmd[0], "curl")
            self.assertIn("if!fixture0", cmd)
            self.assertIn("--resolve", cmd)
            host = cmd[-1].split("/")[2]
            idx = [h for _, h, _ in access.TARGETS].index(host)
            if curl_results[idx]:
                return 0, "192.0.2.12 " + access.TARGETS[idx][2] + " 301", ""
            return 28, "", "irrelevant raw address"
        report = access.inspect(["fixture0"], ("PRIVATE-",), fixture)
        self.assertEqual(report["physical_ipv4_https_order"],
                         ["mainland_control_alidns", "international_control_google"])
        self.assertEqual(report["adapters"][0]["cached_approved_ssid_count"], 2)
        self.assertIs(report["adapters"][0]["global_scope_ipv6"], True)
        self.assertIs(report["adapters"][0]["main_ipv6_default"], False)
        serialized = json.dumps(report)
        for raw in ("fixture0", "192.0.2.12", "private-", "2001:db8", "irrelevant"):
            self.assertNotIn(raw, serialized)
        return report["adapters"][0], calls

    def test_independent_targets(self):
        results = [(True, True, "both_https_reachable"), (True, False, "one_https_reachable"),
                   (False, True, "one_https_reachable"),
                   (False, False, "both_https_attempts_failed")]
        for first, second, expected in results:
            with self.subTest(expected):
                adapter, _ = self.inspect((first, second))
                self.assertEqual(adapter["physical_ipv4_result"], expected)
                self.assertEqual(adapter["physical_ipv4_https"], [
                    "tls_http_response" if reachable else "https_attempt_failed" for reachable in (first, second)])

    def test_no_probe_without_association_or_matching_bound_route(self):
        for associated, route in [(False, True), (True, False)]:
            adapter, calls = self.inspect(associated=associated, route_verified=route)
            self.assertEqual(adapter["physical_ipv4_result"], "unknown")
            self.assertFalse(any(cmd[0] == "curl" for cmd in calls))

    def test_ordinary_sites_bind_each_dns_answer_and_distinguish_http(self):
        def call(cmd, timeout=4):
            if cmd[0] == "ping":
                self.assertEqual(cmd[-3:], ["-I", "wifi0", "192.0.2.1"])
                return 1, "", ""
            if cmd[0] == "getent":
                return 0, "1.2.3.4 STREAM private-data", ""
            if cmd[0] == "ip":
                self.assertEqual(cmd[-3:], ["1.2.3.4", "oif", "wifi0"])
                return 0, '[{"dev":"wifi0"}]', ""
            host = cmd[-1].split("/")[2]
            self.assertNotIn("--head", cmd)
            self.assertNotIn("-k", cmd)
            self.assertEqual(cmd[cmd.index("--resolve")+1], host + ":443:1.2.3.4")
            self.assertEqual(cmd[cmd.index("--interface")+1], "if!wifi0")
            self.assertEqual(cmd[cmd.index("--noproxy")+1], "*")
            return 0, "192.0.2.12 1.2.3.4 " + ("301" if host == "www.qq.com" else "403"), ""
        data = access.ordinary_sites("wifi0", {"192.0.2.12"}, [
            {"dev":"wifi0","gateway":"192.0.2.2","metric":100},
            {"dev":"wifi0","gateway":"192.0.2.1","metric":50}], call)
        self.assertEqual(data["gateway_icmp"], "no_reply")
        self.assertEqual(data["sites"]["baidu"], {"dns": "public_ipv4_resolved", "https": "https_4xx"})
        self.assertEqual(data["sites"]["tencent"], {"dns": "public_ipv4_resolved", "https": "https_3xx"})
        for sensitive in ("private-data", "wifi0", "192.0.2", "1.2.3.4"):
            self.assertNotIn(sensitive, json.dumps(data))

    def test_ordinary_sites_cannot_confirm_invalid_path(self):
        def call(cmd, timeout=4):
            if cmd[0] == "getent":
                return (0, "198.18.0.2 STREAM synthetic", "") if cmd[-1] == "www.qq.com" else (2, "", "")
            self.fail("unexpected lookup")
        data = access.ordinary_sites("wifi0", {"192.0.2.12"}, [], call)
        self.assertEqual(data["gateway_icmp"], "gateway_unverified")
        self.assertEqual(data["sites"]["baidu"], {"dns": "unavailable", "https": "not_run"})
        self.assertEqual(data["sites"]["tencent"], {"dns": "only_nonpublic_ipv4", "https": "not_run"})
        def wrong_socket(cmd, timeout=4):
            if cmd[0] == "ip":
                return 0, '[{"dev":"wifi0"}]', ""
            return 0, "192.0.2.199 1.2.3.4 200", ""
        self.assertEqual(access.probe_target("wifi0", {"192.0.2.12"}, "test.example", "1.2.3.4",
                                             wrong_socket, ordinary=True), "path_unverified")

    def test_history_counts_without_raw_message(self):
        def query(cmd, timeout):
            record = {"__REALTIME_TIMESTAMP": "200000000", "MESSAGE": "Activation: failed for private-network"}
            return 0, json.dumps(record), ""
        report = access.history(100, 300, query, True)
        self.assertEqual(report["network_manager"]["categories"]["device_activation_failed"]["count"], 1)
        self.assertNotIn("private", json.dumps(report))

    def test_journal_failures_distinct_from_normal_transitions(self):
        nm = [
            "<info> [123.00] dhcp4 (wlan0): beginning transaction (timeout in 45 seconds)",
            "<info> [124.00] dhcp4 (wlan0): state changed new lease, address=withheld",
            "dhcp4 (wlan0): state changed no lease",
            "dhcp4 (other0): request timed out",
            "rfkill: radio is unblocked",
            "device (wlan0): supplicant interface state: associated -> completed",
            "device (wlan0): supplicant interface state: inactive -> disconnected",
            "device (wlan0): state change: activated -> deactivating (reason 'new-activation')",
            "device (other0): state change: activated -> deactivating (reason 'user-requested')",
            'audit: op="connection-activate" name="private"',
        ]
        kernel = ["rfkill: input handler disabled", "rfkill: radio is unblocked",
                  "rfkill: hard blocked: no", "rfkill: radio is blocked",
                  "wlan0: deauthenticating from private by local choice (Reason: 3=DEAUTH_LEAVING)",
                  "wlan0: associated"]
        def query(cmd, timeout):
            messages = nm if "-u" in cmd else kernel
            return 0, "\n".join(json.dumps({"__REALTIME_TIMESTAMP": "200000000", "MESSAGE": m})
                                for m in messages), ""
        report = access.history(100, 300, query, True, wifi_devices=("wlan0",))
        nm = report["network_manager"]["categories"]
        self.assertEqual(nm["ip_configuration_failed"]["count"], 1)
        self.assertIn("other_or_unverified_interface", nm["ip_configuration_failed"]["device_scopes"])
        self.assertIn("current_physical_wifi", nm["dhcp_transaction_started"]["device_scopes"])
        self.assertIn("current_physical_wifi", nm["dhcp_lease_acquired"]["device_scopes"])
        self.assertEqual(nm["dhcp_no_lease_seen"]["count"], 1)
        self.assertNotIn("rfkill_blocked_seen", nm)
        self.assertNotIn("radio_disabled", nm)
        self.assertIn("unspecified", nm["activation_request_audited"]["device_scopes"])
        self.assertEqual(nm["wifi_supplicant_completed"]["count"], 1)
        self.assertNotIn("wifi_association_lost", nm)
        self.assertIn("other_or_unverified_interface", nm["user_requested_reason_seen"]["device_scopes"])
        self.assertIn("current_physical_wifi", nm["new_activation_reason_seen"]["device_scopes"])
        kernel = report["kernel"]["categories"]
        self.assertEqual(kernel["rfkill_unblocked_seen"]["count"], 2)
        self.assertEqual(kernel["rfkill_blocked_seen"]["count"], 1)
        self.assertIn("current_physical_wifi", kernel["local_deauthentication_seen"]["device_scopes"])
        self.assertIn("current_physical_wifi", kernel["wireless_associated"]["device_scopes"])
        for identifier in ("wlan0", "other0", "private"):
            self.assertNotIn(identifier, json.dumps(report))

    def test_zero_permissions_and_query_failure(self):
        for visible, rc, err, expected in [
            (True, 1, "", "no_matches_in_readable_retained_journal"),
            (False, 1, "", "permissions_or_journal_visibility_unknown"),
            (False, 1, "permission denied reading private", "permission_or_query_unavailable"),
        ]:
            with self.subTest(expected):
                report = access.history(100, 300, lambda *a, **kw: (rc, "", err), visible)
                self.assertEqual(report["kernel"]["coverage"], expected)
                self.assertNotIn("private", json.dumps(report))

    def test_history_partial(self):
        record = json.dumps({"__REALTIME_TIMESTAMP": "200000000", "MESSAGE": "deauthenticated from private"})
        report = access.history(100, 300, lambda *a, **kw: (0, (record + "\n") * 257, ""), True)
        self.assertEqual(report["kernel"]["coverage"], "partial")
        self.assertEqual(report["kernel"]["categories"]["wireless_disconnected"]["count"], 256)


if __name__ == "__main__":
    unittest.main()
