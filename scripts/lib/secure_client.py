#!/usr/bin/env python3
"""Derive inactive profiles in memory; persist only in the native macOS Keychain.

This module never starts a client or exports a secret on stdout. API callers must
keep returned objects in memory and must not print them or write ordinary files.
"""
import argparse
import base64
import copy
import ctypes
import ipaddress
import json
import platform
import re
import sys
import uuid
from pathlib import Path

SERVICE = "resilient-personal-network"
MAX_INPUT = 64 * 1024
ROOT = Path(__file__).resolve().parents[2]
NODE_FIELDS = {"schema", "host", "port", "uuid", "flow", "server_name", "public_key", "short_id", "name"}


class ClientError(Exception):
    """Fixed, non-sensitive diagnostic only."""


class ExistingKeychainItem(ClientError):
    """The named item exists; its content has not been verified."""


def validate_node(node):
    if not isinstance(node, dict) or set(node) != NODE_FIELDS or node.get("schema") != "rpn.node.v1":
        raise ClientError("invalid node schema")
    if any(not isinstance(node[k], str) for k in NODE_FIELDS - {"port"}):
        raise ClientError("invalid node field type")
    if type(node["port"]) is not int or not 1 <= node["port"] <= 65535:
        raise ClientError("invalid node port")
    try:
        address = ipaddress.IPv4Address(node["host"])
        if address.is_unspecified or address.is_loopback or address.is_multicast:
            raise ValueError()
        if str(uuid.UUID(node["uuid"])) != node["uuid"]:
            raise ValueError()
    except ValueError:
        raise ClientError("invalid node address or identifier") from None
    if node["flow"] != "xtls-rprx-vision":
        raise ClientError("unsupported flow")
    domain = node["server_name"]
    if len(domain) > 253 or "." not in domain or not all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in domain.split(".")
    ):
        raise ClientError("invalid server name")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", node["public_key"]):
        raise ClientError("invalid public key")
    raw_key = base64.urlsafe_b64decode(node["public_key"] + "=")
    if len(raw_key) != 32 or base64.urlsafe_b64encode(raw_key).decode().rstrip("=") != node["public_key"]:
        raise ClientError("invalid public key")
    if not re.fullmatch(r"(?:[0-9a-f]{2}){1,8}", node["short_id"]):
        raise ClientError("invalid short id")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", node["name"]):
        raise ClientError("invalid node name")
    return dict(node)


def _substitute(content, values, json_strings=False):
    names = set(re.findall(r"\$\{([A-Z0-9_]+)\}", content))
    if not names or not names.issubset(values):
        raise ClientError("invalid profile template")
    for name in names:
        value = str(values[name])
        if json_strings and name != "NODE_PORT":
            value = json.dumps(value)[1:-1]
        content = content.replace("${" + name + "}", value)
    if "${" in content:
        raise ClientError("invalid profile template")
    return content


def derive_profiles(node, mixed_port=2080, template_root=None):
    """Return credentials/profiles in memory; none are installed or activated."""
    node = validate_node(node)
    if type(mixed_port) is not int or not 1024 <= mixed_port <= 65535:
        raise ClientError("invalid local test port")
    templates = Path(template_root) if template_root else ROOT / "templates"
    values = {
        "NODE_HOST": node["host"], "NODE_PORT": node["port"], "NODE_NAME": node["name"],
        "XRAY_UUID": node["uuid"], "XRAY_FLOW": node["flow"], "XRAY_SERVER_NAME": node["server_name"],
        "XRAY_REALITY_PUBLIC_KEY": node["public_key"], "XRAY_REALITY_SHORT_ID": node["short_id"],
        "CLIENT_FINGERPRINT": "chrome", "SINGBOX_LOG_LEVEL": "error",
    }
    try:
        normal = json.loads(_substitute((templates / "singbox_client_template.json").read_text(), values, True))
        normal["dns"]["strategy"] = "ipv4_only"
        # Keep the template's dual-stack capture even though the VPS transport
        # and DNS prefer IPv4; cached AAAA destinations must not bypass TUN.
        normal["inbounds"][0]["route_exclude_address"] = [
            "100.64.0.0/10", "fd7a:115c:a1e0::/48",
        ]
        nodes = [out for out in normal["outbounds"] if out.get("type") == "vless"]
        if len(nodes) != 1:
            raise ClientError("invalid profile template")
        # A test must have exactly one egress and no rules/direct fallback. This
        # differs intentionally from the normal split-routing profile above.
        test_node = copy.deepcopy(nodes[0])
        test_node["tag"] = "proxy"
        test = {
            "log": {"disabled": True},
            "dns": {"servers": [{"type": "https", "tag": "proxied-dns", "server": "1.1.1.1",
                                    "path": "/dns-query", "detour": "proxy"}],
                    "final": "proxied-dns", "strategy": "ipv4_only"},
            "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": mixed_port}],
            "outbounds": [test_node],
            "route": {"default_domain_resolver": "proxied-dns", "final": "proxy", "auto_detect_interface": True},
        }
        mixed = copy.deepcopy(normal)
        mixed["inbounds"] = copy.deepcopy(test["inbounds"])
        for rule in mixed["route"]["rules"]:
            if rule.get("inbound") == "tun-in":
                rule["inbound"] = "mixed-in"
        shadowrocket = _substitute((templates / "shadowrocket_macos_ai_workflow.conf.template").read_text(), values)
        shadowrocket = shadowrocket.replace("ipv6 = true", "ipv6 = false")
        link_lines = [line for line in (templates / "client_link_template.txt").read_text().splitlines() if line.startswith("vless://")]
        if len(link_lines) != 1:
            raise ClientError("invalid link template")
        link = _substitute(link_lines[0], values)
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        raise ClientError("profile generation failed") from None
    return {"schema": "rpn.client-store.v1", "node": node, "profiles": {
        "singbox-macos-mixed": mixed, "singbox-linux-tun": normal,
        "singbox-mixed-test": test, "shadowrocket-macos": shadowrocket, "vless-link": link,
    }, "activation": "inactive-prepared"}


class MacKeychain:
    """Native SecItem API; values never pass through a shell or command line."""
    def __init__(self, service=SERVICE):
        self.service = service
        if platform.system() != "Darwin":
            raise ClientError("native Keychain unavailable")
        try:
            self.cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
            self.sec = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
            p = ctypes.c_void_p
            self.cf.CFStringCreateWithCString.argtypes = [p, ctypes.c_char_p, ctypes.c_uint32]
            self.cf.CFStringCreateWithCString.restype = p
            self.cf.CFDataCreate.argtypes = [p, p, ctypes.c_long]
            self.cf.CFDataCreate.restype = p
            self.cf.CFDictionaryCreateMutable.argtypes = [p, ctypes.c_long, p, p]
            self.cf.CFDictionaryCreateMutable.restype = p
            self.cf.CFDictionarySetValue.argtypes = [p, p, p]
            self.cf.CFRelease.argtypes = [p]
            self.cf.CFDataGetLength.argtypes = [p]
            self.cf.CFDataGetLength.restype = ctypes.c_long
            self.cf.CFDataGetBytePtr.argtypes = [p]
            self.cf.CFDataGetBytePtr.restype = p
            self.cf.CFGetTypeID.argtypes = [p]
            self.cf.CFGetTypeID.restype = ctypes.c_ulong
            self.cf.CFDataGetTypeID.restype = ctypes.c_ulong
            for method in ("SecItemAdd", "SecItemCopyMatching"):
                getattr(self.sec, method).argtypes = [p, ctypes.POINTER(p)]
                getattr(self.sec, method).restype = ctypes.c_int32
        except (OSError, AttributeError, ValueError):
            raise ClientError("native Keychain unavailable") from None

    def constant(self, name):
        return ctypes.c_void_p.in_dll(self.sec, name).value

    def _query(self, account, payload=None):
        if not isinstance(account, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", account):
            raise ClientError("invalid node name")
        owned = []
        query = None
        try:
            callbacks = [ctypes.addressof((ctypes.c_byte * 1).in_dll(self.cf, name))
                         for name in ("kCFTypeDictionaryKeyCallBacks", "kCFTypeDictionaryValueCallBacks")]
            query = self.cf.CFDictionaryCreateMutable(None, 0, *callbacks)
            if not query:
                raise ClientError("Keychain operation failed")
            def put(key, value):
                self.cf.CFDictionarySetValue(query, self.constant(key), value)
            def string(value):
                obj = self.cf.CFStringCreateWithCString(None, value.encode(), 0x08000100)
                if not obj:
                    raise ClientError("Keychain operation failed")
                owned.append(obj)
                return obj
            put("kSecClass", self.constant("kSecClassGenericPassword"))
            put("kSecAttrService", string(self.service))
            put("kSecAttrAccount", string(account))
            put("kSecAttrSynchronizable", ctypes.c_void_p.in_dll(self.cf, "kCFBooleanFalse").value)
            put("kSecUseAuthenticationUI", self.constant("kSecUseAuthenticationUIFail"))
            if payload is None:
                put("kSecReturnData", ctypes.c_void_p.in_dll(self.cf, "kCFBooleanTrue").value)
                put("kSecMatchLimit", self.constant("kSecMatchLimitOne"))
            else:
                value = self.cf.CFDataCreate(None, ctypes.c_char_p(payload), len(payload))
                if not value:
                    raise ClientError("Keychain operation failed")
                owned.append(value)
                put("kSecValueData", value)
            return query
        except Exception:
            if query:
                self.cf.CFRelease(query)
            raise ClientError("Keychain operation failed") from None
        finally:
            for obj in owned:
                self.cf.CFRelease(obj)

    def add(self, account, payload):
        query = self._query(account, payload)
        try:
            result = self.sec.SecItemAdd(query, None)
            if result == -25299:
                raise ExistingKeychainItem("Keychain item already exists; not overwritten")
            if result != 0:
                raise ClientError("Keychain write failed; unlock or authorize the native Keychain")
        finally:
            self.cf.CFRelease(query)

    def read(self, account):
        query = self._query(account)
        data = ctypes.c_void_p()
        try:
            if self.sec.SecItemCopyMatching(query, ctypes.byref(data)) != 0 or not data.value:
                raise ClientError("Keychain read failed; unlock or authorize the native Keychain")
            if self.cf.CFGetTypeID(data) != self.cf.CFDataGetTypeID():
                raise ClientError("invalid Keychain item")
            size = self.cf.CFDataGetLength(data)
            if not 0 < size <= 512 * 1024:
                raise ClientError("invalid Keychain item")
            return ctypes.string_at(self.cf.CFDataGetBytePtr(data), size)
        finally:
            if data.value:
                self.cf.CFRelease(data)
            self.cf.CFRelease(query)


def save_keychain(node, store=None):
    bundle = derive_profiles(node)
    payload = json.dumps(bundle, separators=(",", ":")).encode()
    (store if store is not None else MacKeychain()).add(bundle["node"]["name"], payload)


def load_keychain(name, store=None):
    """Read only this project's named item into memory, never stdout."""
    try:
        bundle = json.loads((store if store is not None else MacKeychain()).read(name))
        if bundle.get("schema") != "rpn.client-store.v1" or bundle.get("activation") != "inactive-prepared":
            raise ValueError()
        node = validate_node(bundle["node"])
        if node["name"] != name:
            raise ValueError()
        # Re-derive from the authoritative stored node rather than execute an
        # arbitrary stored profile or stale template version.
        return derive_profiles(node)
    except (ValueError, KeyError, TypeError):
        raise ClientError("invalid Keychain item") from None


def main(argv=None):
    parser = argparse.ArgumentParser(description="Prepare inactive profiles without plaintext files or proxy changes")
    parser.add_argument("command", choices=("check", "save-keychain"))
    args = parser.parse_args(argv)
    try:
        if sys.stdin.isatty():
            raise ClientError("node input must arrive through a protected pipe")
        raw = sys.stdin.buffer.read(MAX_INPUT + 1)
        if len(raw) > MAX_INPUT:
            raise ClientError("node input exceeds limit")
        node = json.loads(raw)
        if args.command == "check":
            derive_profiles(node)
        else:
            save_keychain(node)
        print("[ok] inactive profiles prepared" if args.command == "check" else "[ok] inactive profiles saved in native Keychain")
        return 0
    except ClientError as exc:
        print("[error] " + str(exc), file=sys.stderr)
    except Exception:
        print("[error] secure client operation failed", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
