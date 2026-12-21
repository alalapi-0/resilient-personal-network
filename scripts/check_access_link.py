#!/usr/bin/env python3
"""Inspect Linux Wi-Fi locally. Print only classified evidence, never connection identifiers."""
import argparse
from datetime import datetime, timedelta
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
# Fixed public HTTPS endpoints operated by distinct organisations, independent of VPS data.
# Labels describe the control service, not the geolocation of its anycast responder.
# AliDNS publishes both the IPv4 address and TLS name at https://alidns.com/.
TARGETS = (("mainland_control_alidns", "dns.alidns.com", "223.5.5.5"),
           ("international_control_google", "dns.google", "8.8.8.8"))
ORDINARY_SITES = (("baidu", "www.baidu.com"), ("tencent", "www.qq.com"))
MAX_ROWS = 256
IFACE = re.compile(r"[a-zA-Z0-9_.-]{1,15}\Z")


def run(argv, timeout=4):
    binary = shutil.which(argv[0], path=PATH)
    if not binary:
        return 127, "", ""
    try:
        p = subprocess.run([binary, *argv[1:]], stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=timeout, encoding="utf-8", errors="replace",
                           env={"PATH": PATH, "LC_ALL": "C"})
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired):
        return 124, "", ""


def rows(cmd, call):
    code, out, _ = call(cmd)
    try:
        data = json.loads(out)
        if code == 0 and isinstance(data, list) and all(isinstance(x, dict) for x in data):
            return data
    except ValueError:
        pass
    return None


def interfaces():
    return sorted(p.name for p in Path("/sys/class/net").iterdir() if IFACE.fullmatch(p.name)
                  and (p / "device").exists() and ((p / "wireless").exists() or (p / "phy80211").exists()))


def probe_target(dev, addrs, host, addr, call, ordinary=False):
    route = rows(["ip", "-4", "-j", "route", "get", addr, "oif", dev], call)
    if not route or len(route) != 1 or route[0].get("dev") != dev:
        return "path_unverified"
    args = ["curl", "-q", "-4", "--silent", "--noproxy", "*", "--proto", "=https",
            "--max-time", "5", "--connect-timeout", "3", "--interface", "if!" + dev,
            "--resolve", f"{host}:443:{addr}", *([] if ordinary else ["--head"]), "--output", "/dev/null",
            "--write-out", "%{local_ip} %{remote_ip} %{http_code}", f"https://{host}/"]
    rc, out, _ = call(args, timeout=6)
    if ordinary and rc in (7, 28, 35, 60):
        return {7: "connection_failed", 28: "request_timed_out",
                35: "tls_handshake_failed", 60: "tls_certificate_failed"}[rc]
    if rc in (7, 28, 35, 52, 55, 56, 60):
        return "https_attempt_failed"
    fields = out.split()
    if (rc == 0 and len(fields) == 3 and fields[0] in addrs and fields[1] == addr
            and re.fullmatch("[1-5][0-9]{2}", fields[2])):
        return "https_" + fields[2][0] + "xx" if ordinary else "tls_http_response"
    return "path_unverified"


def gateway_icmp(dev, routes, call):
    entries = [r for r in routes if r.get("dev") == dev]
    if not entries:
        return "gateway_unverified"
    best = min(r.get("metric", 0) for r in entries)
    choices = {r.get("gateway") for r in entries if r.get("metric", 0) == best}
    try:
        if len(choices) != 1:
            return "gateway_unverified"
        gateway = str(ipaddress.IPv4Address(choices.pop()))
    except (TypeError, ValueError):
        return "gateway_unverified"
    rc, _, _ = call(["ping", "-4", "-n", "-c", "1", "-W", "2", "-I", dev, gateway], timeout=3)
    if rc == 0:
        return "reply"
    return "no_reply" if rc == 1 else "unavailable"


def ordinary_sites(dev, addrs, defaults, call):
    data = {"gateway_icmp": gateway_icmp(dev, defaults, call), "resolver": "system_ipv4_nss", "sites": {}}
    for label, host in ORDINARY_SITES:
        item = {"dns": "unavailable", "https": "not_run"}
        data["sites"][label] = item
        rc, out, _ = call(["getent", "ahostsv4", host], timeout=5)
        if rc != 0:
            continue
        ips = []
        for line in out.splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[1] == "STREAM":
                try:
                    ips.append(ipaddress.IPv4Address(fields[0]))
                except ValueError:
                    continue
        if ips:
            # A synthetic or private answer cannot validate public physical Internet.
            public = next((ip for ip in ips if ip.is_global and not ip.is_multicast), None)
            if public is not None:
                item["dns"] = "public_ipv4_resolved"
                item["https"] = probe_target(dev, addrs, host, str(public), call, ordinary=True)
            else:
                item["dns"] = "only_nonpublic_ipv4"
    return data


def inspect(devices, prefixes, call=run, with_ordinary_sites=False):
    code, val, _ = call(["nmcli", "radio", "wifi"])
    radio = val.strip() if code == 0 and val.strip() in ("enabled", "disabled") else "unknown"
    defaults = rows(["ip", "-4", "-j", "route", "show", "table", "main", "default"], call)
    defaults6 = rows(["ip", "-6", "-j", "route", "show", "table", "main", "default"], call)
    prefix_keys = tuple(prefix.casefold() for prefix in prefixes)
    adapters = []
    system_dns = "untested_may_depend_on_proxy"
    for dev in devices:
        rc, output, _ = call(["iw", "dev", dev, "link"])
        association = "unknown"
        if rc == 0:
            if output.lstrip().startswith("Connected to "):
                association = "associated"
            elif output.strip() == "Not connected.":
                association = "disconnected"
        candidates = None
        if prefixes or association == "unknown":
            rc, output, _ = call(["nmcli", "-t", "-e", "no", "-f", "IN-USE,SSID",
                                  "device", "wifi", "list", "ifname", dev, "--rescan", "no"])
            if rc == 0:
                aps = [line.partition(":") for line in output.splitlines()]
                if association == "unknown" and any(mark == "*" and sep for mark, sep, _ in aps):
                    association = "associated"
                if prefixes:
                    candidates = len({ssid for _, sep, ssid in aps if sep and ssid.casefold().startswith(prefix_keys)})
        info = rows(["ip", "-4", "-j", "address", "show", "dev", dev, "scope", "global"], call)
        addrs = {a["local"] for i in (info or []) for a in i.get("addr_info", [])
                 if a.get("family") == "inet" and "local" in a}
        default = None if defaults is None else any(r.get("dev") == dev for r in defaults)
        info6 = rows(["ip", "-6", "-j", "address", "show", "dev", dev, "scope", "global"], call)
        ipv6 = None if info6 is None else any(
            a.get("family") == "inet6" and "local" in a and not a.get("tentative") and not a.get("dadfailed")
            for item in info6 for a in item.get("addr_info", []))
        default6 = None if defaults6 is None else any(r.get("dev") == dev for r in defaults6)
        tests = []
        if association == "associated" and default and addrs:
            tests = [probe_target(dev, addrs, host, addr, call) for _, host, addr in TARGETS]
        if tests.count("tls_http_response") == 2:
            verdict = "both_https_reachable"
        elif "tls_http_response" in tests:
            verdict = "one_https_reachable"
        elif tests.count("https_attempt_failed") == 2:
            verdict = "both_https_attempts_failed"
        else:
            verdict = "unknown"
        adapters.append({"association": association, "global_scope_ipv4": bool(addrs) if info is not None else None,
                         "main_ipv4_default": default, "global_scope_ipv6": ipv6, "main_ipv6_default": default6,
                         "cached_approved_ssid_count": candidates,
                         "physical_ipv4_https": tests, "physical_ipv4_result": verdict})
        if with_ordinary_sites:
            if association == "associated" and default and addrs:
                adapters[-1]["ordinary_sites"] = ordinary_sites(dev, addrs, defaults, call)
                system_dns = "system_nss_tested_may_depend_on_proxy"
            else:
                adapters[-1]["ordinary_sites"] = {"status": "physical_ipv4_path_unverified"}
    return {"radio": radio, "physical_wifi_count": len(adapters), "adapters": adapters,
            "physical_ipv4_https_order": [label for label, _, _ in TARGETS],
            "system_dns": system_dns}


RFKILL_PATTERNS = {
    "rfkill_blocked_seen": r"\brfkill\b.{0,100}\b(?:(?:is|now) blocked|(?:soft|hard)[ -]blocked:\s*yes)\b",
    "rfkill_unblocked_seen": r"\brfkill\b.{0,100}\b(?:unblocked|(?:soft|hard)[ -]blocked:\s*no)\b",
}


PATTERNS = {
    "network_manager": {
        **RFKILL_PATTERNS,
        "wifi_association_lost": r"supplicant interface state: (?:completed|associated|4way_handshake|group_handshake) -> disconnected\b",
        "wifi_ssid_not_found": r"ssid-not-found",
        "wifi_association_timeout": r"supplicant-timeout|association took too long",
        "ip_configuration_failed": r"\bip-config-unavailable\b|\bdhcp[46]?\b.{0,180}\b(?:timed out|lease acquisition failed|timeout expired)\b",
        "dhcp_transaction_started": r"\bdhcp[46]?\b.{0,120}\bbeginning transaction\b",
        "dhcp_lease_acquired": r"\bdhcp[46]?\b.{0,120}\bstate changed (?:new lease|bound)\b",
        "dhcp_no_lease_seen": r"\bdhcp[46]?\b.{0,120}\bstate changed no lease\b",
        "wifi_supplicant_completed": r"supplicant interface state: \S+ -> completed\b",
        "user_requested_reason_seen": r"\breason 'user-requested'",
        "new_activation_reason_seen": r"\breason 'new-activation'",
        "activation_request_audited": r'\baudit: op="connection-activate"',
        "deactivation_request_audited": r'\baudit: op="connection-deactivate"',
        "device_activation_failed": r"[Aa]ctivation: failed|state change: .* -> failed",
        "device_activated": r"[Aa]ctivation: successful|state change: .* -> activated",
        "radio_disabled": r"Wi-Fi (?:is |now )?disabled by (?:radio killswitch|software|hardware|state file)",
        "radio_enabled": r"Wi-Fi (?:is |now )?enabled by (?:radio killswitch|software|hardware|state file)",
        "manager_stopping": r"caught SIGTERM|NetworkManager is exiting|stopping network manager",
        "manager_starting": r"NetworkManager .* is starting",
        "manager_sleep": r"manager: sleep: (sleep|wake) requested",
    },
    "kernel": {
        "kernel_start_seen": r"^Linux version ",
        "host_restart_seen": r"^reboot: Restarting system",
        "kernel_panic_seen": r"^Kernel panic - not syncing",
        "wireless_disconnected": r"deauthenticat|disassociated from|connection to .* lost",
        "local_deauthentication_seen": r"\b(?:deauthenticating|disassociating) from .* by local choice\b|\blocally_generated=1\b",
        "wireless_associated": r"^[a-zA-Z0-9_.-]{1,15}: associated\s*$",
        **RFKILL_PATTERNS,
        "firmware_fault": r"(iwlwifi|ath[0-9a-z_]*|brcmfmac|rtw[0-9a-z_]*|mt76).*?(firmware.*(crash|error|fail)|microcode sw error)",
    },
}


def journal_access():
    # --system may silently hide journals from unprivileged accounts.
    visible = []
    try:
        machine = Path("/etc/machine-id").read_text().strip()
        if not re.fullmatch(r"[a-f0-9]{32}", machine):
            return False
        for root in (Path("/run/log/journal") / machine, Path("/var/log/journal") / machine):
            if root.exists():
                for p in root.iterdir():
                    if re.fullmatch(r"system(?:@[^/]*)?\.journal", p.name):
                        visible.append(os.access(p, os.R_OK))
    except OSError:
        return False
    return bool(visible) and all(visible)


def stamp(epoch):
    return datetime.fromtimestamp(epoch).astimezone().isoformat(timespec="seconds")


def device_scope(source, message, wifi_devices):
    if source == "network_manager":
        prefix = (r"^\s*(?:<[a-z]+>\s*)?(?:\[[0-9.]+\]\s*)?"
                  r"(?:device|dhcp[46]) \(([a-zA-Z0-9_.-]{1,15})\):")
        match = re.match(prefix, message, re.I)
        if match:
            return "current_physical_wifi" if match[1] in wifi_devices else "other_or_unverified_interface"
    elif message.partition(":")[0] in wifi_devices:
        return "current_physical_wifi"
    return "unspecified"


def record_time(bucket, moment):
    value = stamp(moment)
    bucket["count"] = bucket.get("count", 0) + 1
    bucket["first"] = min(bucket.get("first", value), value)
    bucket["last"] = max(bucket.get("last", value), value)


def history(start, end, call=run, accessible=None, wifi_devices=()):
    if accessible is None:
        accessible = journal_access()
    result = {"since": stamp(start), "until": stamp(end), "system_files_readable": accessible}
    for source, patterns in PATTERNS.items():
        # -k implies current boot. Use _TRANSPORT=kernel to include previous boots.
        selector = ["-u", "NetworkManager.service"] if source == "network_manager" else ["_TRANSPORT=kernel"]
        match = "|".join(patterns.values())
        cmd = ["journalctl", "--system", "--no-pager", "-o", "json",
               "--output-fields=__REALTIME_TIMESTAMP,MESSAGE", "--since", "@" + str(int(start)),
               "--until", "@" + str(int(end)), "-n", str(MAX_ROWS + 1),
               "--case-sensitive=no", "--grep", match, *selector]
        rc, out, err = call(cmd, timeout=10)
        # systemd journalctl --grep returns 1 for no matches on supported versions.
        no_matches = rc == 1 and not err.strip() and not out.strip()
        if rc and not no_matches or err.strip():
            result[source] = {"coverage": "permission_or_query_unavailable"}
            continue
        lines = out.splitlines()
        counts = {}
        valid = True
        for line in lines[-MAX_ROWS:]:
            try:
                row = json.loads(line)
                message = row["MESSAGE"]
                moment = float(row["__REALTIME_TIMESTAMP"]) / 1000000
                if not isinstance(message, str) or not start - 1 <= moment <= end + 1:
                    raise ValueError()
            except (TypeError, KeyError, ValueError):
                valid = False
                continue
            for category, regex in patterns.items():
                if re.search(regex, message, re.I):
                    bucket = counts.setdefault(category, {"device_scopes": {}})
                    record_time(bucket, moment)
                    scope = device_scope(source, message, wifi_devices)
                    record_time(bucket["device_scopes"].setdefault(scope, {}), moment)
        if not accessible:
            coverage = "permissions_or_journal_visibility_unknown"
        elif not valid or len(lines) > MAX_ROWS:
            coverage = "partial"
        elif not counts:
            coverage = "no_matches_in_readable_retained_journal"
        else:
            coverage = "matching_retained_records"
        result[source] = {"coverage": coverage, "categories": counts}
    return result


def proxy_result():
    # An optional read-only observation via the already installed production probe.
    import importlib.util
    path = Path.home() / ".local/lib/rpn-patrol/lib/patrol_probe.py"
    if not path.is_file() or path.is_symlink():
        return "unavailable"
    try:
        sys.dont_write_bytecode = True
        spec = importlib.util.spec_from_file_location("installed_patrol_probe", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        verdict, category = module.probe("lab-root")
        if verdict in ("pass", "fail", "unknown") and category in (
                "egress_match", "egress_mismatch", "proxy_https_failed", "proxy_inactive",
                "path_unverified", "observer_invalid"):
            return {"verdict": verdict, "category": category}
    except (ImportError, AttributeError, ValueError, OSError):
        pass
    return "unavailable"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approved-prefix", action="append", default=[], metavar="PREFIX",
                        help="count unique names in the existing AP cache matching these owner-approved prefixes")
    parser.add_argument("--since", metavar="ISO8601", help="start of retained journal window, include UTC offset")
    parser.add_argument("--until", metavar="ISO8601", help="end of journal window (defaults to now)")
    parser.add_argument("--ordinary-sites", action="store_true", help="check Wi-Fi gateway, system IPv4 resolution and direct HTTPS GET to two mainland sites")
    parser.add_argument("--with-proxy", action="store_true", help="also run the installed proxy observation once")
    parser.add_argument("--fixture", choices=["radio-off"], help="use a synthetic offline adapter, no host operations")
    args = parser.parse_args()
    if args.until and not args.since:
        parser.error("--until requires --since")
    if any(not p or len(p) > 32 or not p.isprintable() for p in args.approved_prefix):
        parser.error("invalid prefix")
    since = until = None
    if args.since:
        try:
            def parse(value):
                dt = datetime.fromisoformat(value)
                if dt.utcoffset() is None:
                    raise ValueError()
                return dt.timestamp()
            since = parse(args.since)
            until = parse(args.until) if args.until else time.time()
            if not 0 < until - since <= timedelta(days=2).total_seconds():
                raise ValueError()
        except (OverflowError, ValueError):
            parser.error("use timezone-aware ISO8601 timestamps and a window of up to 48 hours")
    if args.fixture:
        if args.with_proxy or args.since:
            parser.error("fixture supports current Wi-Fi evidence only")
        def offline(cmd, timeout=4):
            if cmd[:3] == ["nmcli", "radio", "wifi"]:
                return 0, "disabled", ""
            if cmd[0] == "iw":
                return 0, "Not connected.", ""
            return 0, "[]" if cmd[0] == "ip" else "", ""
        data = inspect(["fixture0"], tuple(args.approved_prefix), offline, args.ordinary_sites)
    else:
        if sys.platform != "linux" or os.geteuid() == 0:
            parser.error("run live checks on Linux as an ordinary user")
        devices = interfaces()
        data = inspect(devices, tuple(args.approved_prefix), with_ordinary_sites=args.ordinary_sites)
        if since is not None:
            data["journal"] = history(since, until, wifi_devices=devices)
        if args.with_proxy:
            data["proxy_observation"] = proxy_result()
    print(json.dumps({"fixture": bool(args.fixture), "observed_at": stamp(time.time()), **data}, indent=2))


if __name__ == "__main__":
    main()
