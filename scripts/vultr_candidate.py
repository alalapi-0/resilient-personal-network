#!/usr/bin/env python3
"""Quote and order one fresh Vultr candidate. Never changes the active VPS registry."""
import argparse
import base64
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import getpass
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import subprocess
import sys
import time
import warnings
from urllib.parse import urlencode

if __package__:
    from .lib import vps_registry as registry
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from lib import vps_registry as registry


LABEL = "rpn-home-candidate"
TAG = "rpn-home-candidate-v1"
RECEIPT = "vultr-home-candidate.json"
KEYCHAIN_SERVICE = "rpn.vultr.api"
LIMIT = 4 * 1024 * 1024


class Error(ValueError):
    pass


def check(ok, code):
    if not ok:
        raise Error(code)


def save_api_key():
    check(sys.platform == "darwin" and sys.stdin.isatty(), "请在 Mac 本机的交互式终端运行。")
    print("请打开 Vultr 网页的 API Access，准备复制 API 密钥。这两次都填网页密钥。", flush=True)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            value = getpass.getpass("第 1 次：请粘贴 Vultr API 密钥（隐藏输入），按回车：")
            check(re.fullmatch(r"[!-~]+", value), "输入为空或含有空白等无效字符，未保存。")
            confirmation = getpass.getpass("第 2 次：请再次粘贴同一份 Vultr API 密钥，按回车：")
    except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        raise Error("输入已取消或终端无法隐藏输入，未保存。") from None
    check(value == confirmation, "两次输入不一致，未保存。")
    account = pwd.getpwuid(os.getuid()).pw_name
    # With no controlling terminal, security reads both confirmations from this private pipe.
    result = subprocess.run(
        ["/usr/bin/security", "add-generic-password", "-U", "-a", account, "-s", KEYCHAIN_SERVICE, "-w"],
        input=(value + "\n" + confirmation + "\n").encode("ascii"), start_new_session=True,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120, check=False)
    check(result.returncode == 0, "写入钥匙串失败，请检查 Mac 登录钥匙串是否已解锁。")
    print("Vultr API 密钥已保存到当前 Mac 用户的登录钥匙串。")


def token():
    value = os.environ.get("VULTR_API_KEY")
    if not value and sys.platform == "darwin":
        result = subprocess.run(
            ["/usr/bin/security", "find-generic-password", "-a", pwd.getpwuid(os.getuid()).pw_name,
             "-s", KEYCHAIN_SERVICE, "-w"], stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=20, check=False)
        if result.returncode == 0:
            value = result.stdout.decode("ascii").rstrip("\r\n")
    check(value and value.isascii() and re.fullmatch(r"[!-~]+", value), "credential_unavailable")
    return value


class API:
    def __init__(self, credential):
        self.credential = credential

    def request(self, method, path, data=None):
        if sys.platform == "darwin":
            if __package__:
                from .lib.rotation_cloud_network import PhysicalHTTPS
            else:
                from lib.rotation_cloud_network import PhysicalHTTPS
            connection = PhysicalHTTPS("api.vultr.com", timeout=15)
        else:
            connection = http.client.HTTPSConnection("api.vultr.com", timeout=15)
        try:
            headers = {"Authorization": "Bearer " + self.credential, "Content-Type": "application/json"}
            connection.request(method, "/v2" + path, None if data is None else json.dumps(data), headers)
            response = connection.getresponse()
            check(200 <= response.status < 300, "provider_http_" + str(response.status))
            raw = response.read(LIMIT + 1)
            check(len(raw) <= LIMIT, "response_too_large")
            return json.loads(raw, parse_float=Decimal)
        finally:
            connection.close()

    def rows(self, path, key, **filters):
        cursor = ""
        seen = set()
        result = []
        for _ in range(100):
            params = dict(filters, per_page=100)
            if cursor:
                params["cursor"] = cursor
            page = self.request("GET", path + "?" + urlencode(params))
            check(isinstance(page[key], list), "invalid_page")
            result.extend(page[key])
            cursor = page["meta"]["links"]["next"]
            if cursor in (None, ""):
                return result
            check(isinstance(cursor, str) and cursor not in seen, "invalid_pagination")
            seen.add(cursor)
        raise Error("too_many_pages")


def public_key(value):
    fields = value.strip().split()
    check(len(fields) >= 2 and fields[0].startswith(("ssh-", "ecdsa-", "sk-")), "invalid_public_key")
    blob = base64.b64decode(fields[1], validate=True)
    kind = fields[0].encode("ascii")
    check(blob.startswith(len(kind).to_bytes(4, "big") + kind) and len(blob) > 4 + len(kind),
          "invalid_public_key")
    return kind, blob


def local_public_key(entry):
    path = registry.safe_path(Path(entry["identity_file"] + ".pub"))
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        info = os.fstat(src.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
              and not info.st_mode & 0o022 and 0 < info.st_size <= 16384, "unsafe_public_key_file")
        return public_key(src.read(16385).decode("utf-8"))


def money(value):
    price = Decimal(str(value))
    check(price.is_finite() and price > 0, "invalid_price")
    return price


def choose_plan(api, region, requested, budget):
    family = requested.split("-", 1)[0]
    check(family in {"vc2", "vhf", "vhp"} and re.fullmatch(
        r"(?:vc2|vhf|vhp)-\d+c-\d+(?:\.\d+)?gb(?:-(?:amd|intel))?", requested),
          "unsupported_current_public_compute_sku")
    available = api.request("GET", "/regions/" + region + "/availability?type=" + family)["available_plans"]
    check(isinstance(available, list) and requested in available, "current_plan_unavailable")
    options = [p for p in api.rows("/plans", "plans", type=family)
               if p["id"] == requested and p["type"] == family and p["deploy_ondemand"]
               and region in p["locations"]]
    check(len(options) == 1, "current_plan_unavailable")
    rates = options[0]["location_cost"].get(region, options[0])
    monthly, hourly = money(rates["monthly_cost"]), money(rates["hourly_cost"])
    check(budget is None or monthly <= budget, "current_plan_above_requested_price")
    return monthly, hourly, requested


def account_key(api, expected):
    matches = []
    for key in api.rows("/ssh-keys", "ssh_keys"):
        try:
            same = public_key(key["ssh_key"]) == expected
        except (ValueError, UnicodeError):
            continue
        if same:
            matches.append(key["id"])
    check(len(matches) == 1, "account_public_key_match_not_unique")
    return matches[0]


def address(text, version=None):
    try:
        addr = ipaddress.ip_address(text)
        return addr if version is None or addr.version == version else None
    except ValueError:
        return None


def quote(api, entry, registry_hash, instances, region, requested, budget):
    endpoint = address(entry["endpoint"])
    check(endpoint, "registry_numeric_endpoint_required")
    active = [i for i in instances if endpoint in (address(i["main_ip"]), address(i.get("v6_main_ip")))
              and i["status"] == "active" and i["power_status"] == "running"]
    check(len(active) == 1, "registered_active_instance_match_not_unique")
    source = active[0]
    check(region in ("current", source["region"]), "must_use_current_region")
    region = source["region"]
    check(re.fullmatch(r"[a-z0-9-]{1,32}", region), "invalid_region")
    locations = [r for r in api.rows("/regions", "regions") if r["id"] == region]
    check(len(locations) == 1 and locations[0]["country"] == "JP", "current_region_must_be_japan")
    check(requested in (None, "current", source["plan"]), "must_use_current_plan")
    monthly, hourly, sku = choose_plan(api, region, source["plan"], budget)
    systems = [s for s in api.rows("/os", "os") if s["family"] == "ubuntu" and s["arch"] == "x64"
               and re.fullmatch(r"Ubuntu (22|24|26)\.04 LTS x64", s["name"])]
    check(systems, "no_supported_ubuntu_lts")
    system = max(systems, key=lambda s: (s["id"] == source["os_id"], "24.04" in s["name"], s["name"]))
    key_id = account_key(api, local_public_key(entry))
    payload = dict(region=region, plan=sku, os_id=system["id"], sshkey_id=[key_id], enable_ipv6=True,
                   disable_public_ipv4=False, backups="disabled", ddos_protection=False,
                   activation_email=False, label=LABEL, tags=[TAG])
    summary = dict(region=region, plan=sku, image=system["name"], monthly_usd=str(monthly),
                   hourly_usd=str(hourly))
    raw = registry.encode([registry_hash, source["id"], payload, summary])
    return payload, dict(summary, quote=hashlib.sha256(raw).hexdigest())


def read_receipt(root):
    path = root / RECEIPT
    if not path.exists() and not path.is_symlink():
        return None
    receipt = json.loads(registry.read_public(path))
    check(isinstance(receipt, dict) and receipt.get("state") in ("submitting", "accepted")
          and re.fullmatch(r"[0-9a-f]{64}", receipt.get("quote", "")), "invalid_receipt")
    if "order_tag" in receipt:
        check(re.fullmatch(r"rpn-order-[a-f0-9]{32}", receipt["order_tag"]), "invalid_receipt")
    return receipt


def record_accepted(root, receipt, identity):
    observed = dict(receipt, state="accepted", instance_id=identity)
    with registry.locked(root):
        current = read_receipt(root)
        if current != observed:
            check(current == receipt, "receipt_changed_use_reconcile")
            registry.replace(root, RECEIPT, registry.encode(observed))


def order_label(receipt):
    return receipt["order_tag"] if (receipt.get("maintenance") or {}).get("incident_id") else LABEL


def reconcile(root, instances, receipt, markers):
    if not receipt:
        return {"state": "untracked_marker" if markers else "no_order", "matches": len(markers)}
    order_tag = receipt.get("order_tag")
    identity = receipt.get("instance_id")
    if not order_tag and not identity:
        return {"state": "legacy_unconfirmed_review_required"}
    if order_tag:
        matches = [i for i in instances if order_tag in (i.get("tags") or [])]
    else:
        matches = [i for i in instances if i["id"] == identity]
    if not matches:
        return {"state": "unconfirmed", "matches": 0}
    check(len(matches) == 1, "ambiguous_candidate")
    candidate = matches[0]
    check(candidate.get("label") == order_label(receipt) and TAG in (candidate.get("tags") or [])
          and (not identity or candidate["id"] == identity)
          and all(candidate[k] == receipt[k] for k in ("region", "plan", "os_id")),
          "candidate_identity_mismatch")
    record_accepted(root, receipt, candidate["id"])
    return dict(state="observed", running=candidate.get("power_status") == "running",
                ipv4=bool((a := address(candidate.get("main_ip"), 4)) and a.is_global),
                ipv6=bool((a := address(candidate.get("v6_main_ip"), 6)) and a.is_global))


def execute(api, root, action, region=None, requested=None, budget=None, expected=None):
    with registry.locked(root):
        entry, registry_hash = registry._load(root)
        receipt = read_receipt(root)
    check(action in ("plan", "create", "reconcile"), "invalid_action")
    if receipt and action != "reconcile":
        raise Error("candidate_or_prior_order_exists_use_reconcile")
    instances = api.rows("/instances", "instances")
    markers = [i for i in instances if i.get("label") == LABEL or TAG in (i.get("tags") or [])]
    if action == "reconcile":
        return reconcile(root, instances, receipt, markers)
    check(not markers, "candidate_or_prior_order_exists_use_reconcile")
    payload, summary = quote(api, entry, registry_hash, instances, region, requested,
                             money(budget) if budget is not None else None)
    if action == "plan":
        return summary
    check(expected == summary["quote"], "quote_changed_or_missing")
    order_tag = "rpn-order-" + secrets.token_hex(16)
    payload["tags"].append(order_tag)
    receipt = dict(state="submitting", quote=expected, order_tag=order_tag,
                   **{k: payload[k] for k in ("region", "plan", "os_id")})
    # Reserve the single order durably before any POST. No provider I/O under the registry lock.
    with registry.locked(root):
        _, current_hash = registry._load(root)
        check(current_hash == registry_hash, "registry_changed")
        check(read_receipt(root) is None, "candidate_or_prior_order_exists_use_reconcile")
        registry.replace(root, RECEIPT, registry.encode(receipt))
    try:
        response = api.request("POST", "/instances", payload)
        candidate_id = response["instance"]["id"]
        check(isinstance(candidate_id, str) and re.fullmatch(r"[A-Za-z0-9-]{1,80}", candidate_id),
              "invalid_instance_receipt")
    except Exception:
        raise Error("order_outcome_unconfirmed_use_reconcile") from None
    record_accepted(root, receipt, candidate_id)
    return {"state": "accepted", "next": "reconcile"}


def identity(value):
    check(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9-]{1,80}", value),
          "invalid_resource_identity")
    return value


def sha(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def owner_principal(api):
    account = api.request("GET", "/account")["account"]
    email = account["email"].strip().casefold()
    check(email, "account_identity_unavailable")
    matches = [u for u in api.rows("/users", "users") if u.get("email", "").strip().casefold() == email]
    check(len(matches) == 1, "account_identity_unavailable")
    return sha(identity(matches[0]["id"]))


def cas_receipt(root, before, after, registry_hash):
    with registry.locked(root):
        check(registry._load(root)[1] == registry_hash, "registry_changed")
        check(read_receipt(root) == before, "maintenance_receipt_changed")
        registry.replace(root, RECEIPT, registry.encode(after))


def unique_candidate(instances, receipt):
    tag = receipt.get("order_tag")
    check(tag, "maintenance_order_tag_required")
    matches = [i for i in instances if tag in (i.get("tags") or [])]
    check(len(matches) <= 1, "ambiguous_candidate")
    if not matches:
        return None
    candidate = matches[0]
    check((not receipt.get("instance_id") or receipt["instance_id"] == candidate["id"])
          and candidate.get("label") == order_label(receipt) and TAG in candidate["tags"]
          and all(candidate[k] == receipt[k] for k in ("region", "plan", "os_id")),
          "candidate_identity_mismatch")
    identity(candidate["id"])
    return candidate


def instance_at(instances, entry):
    target = address(entry["endpoint"])
    check(target, "registry_numeric_endpoint_required")
    matches = [i for i in instances if target in (address(i.get("main_ip")), address(i.get("v6_main_ip")))]
    check(len(matches) == 1, "registry_instance_not_unique")
    return matches[0]


def enroll_maintenance(api, root, previous_registry=None):
    """Bind the previously verified manual order to its predecessor; never submit an order."""
    with registry.locked(root):
        entry, registry_hash = registry._load(root)
        receipt = read_receipt(root)
    check(receipt and receipt["state"] == "accepted" and receipt.get("instance_id"),
          "verified_order_required")
    if "maintenance" in receipt:
        return maintenance_tick(api, root, inspect_only=True)
    if previous_registry is None:
        previous, previous_hash = entry, registry_hash
    else:
        raw = registry.read_public(previous_registry)
        previous, previous_hash = registry.decode(raw), registry.digest(raw)
    instances = api.rows("/instances", "instances")
    candidate = unique_candidate(instances, receipt)
    old = instance_at(instances, previous)
    check(candidate and candidate["id"] != old["id"], "previous_instance_not_matched")
    # The actual purchase quote binds the predecessor ID and checked management
    # registry hash. Merely pointing to another live machine cannot enroll it.
    _, quoted = quote(api, previous, previous_hash, instances, "current", "current", None)
    check(quoted["quote"] == receipt["quote"], "historical_order_source_not_proven")
    check(instance_at(instances, entry)["id"] in (old["id"], candidate["id"]), "registry_not_in_generation")
    gate = dict(previous_id=identity(old["id"]), owner_sha256=owner_principal(api),
                enrolled_at=int(time.time()), armed_at=0, incident_id=None)
    cas_receipt(root, receipt, dict(receipt, maintenance=gate), registry_hash)
    return {"state": "previous_instance_present"}


def previous_present(api, previous_id):
    try:
        instance = api.request("GET", "/instances/" + identity(previous_id))["instance"]
    except Error as exc:
        if str(exc) == "provider_http_404":
            return False
        raise
    check(instance["id"] == previous_id, "instance_detail_mismatch")
    return True


def owner_deletion_time(api, gate, now):
    # The logs API caps retention and uses a time cursor, unlike /instances.
    # Query only the protected resource, ignore incomplete/unknown records.
    start = max(gate["enrolled_at"], now - 30 * 86400)
    if start >= now:
        return None
    fmt = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    end = fmt(now)
    seen = set()
    for _ in range(10):
        args = dict(start_time=fmt(start), end_time=end, resource_id=gate["previous_id"])
        page = api.request("GET", "/logs?" + urlencode(args))
        for row in page["logs"]:
            meta = row.get("metadata") or {}
            actor = meta.get("user_id")
            if (row.get("resource_id") != gate["previous_id"] or not isinstance(actor, str)
                    or sha(actor) != gate["owner_sha256"] or row.get("log_level") not in ("debug", "info")
                    or row.get("resource_type") not in ("instances", "instance", "account")):
                continue
            # Exact operation descriptions only. An unrelated edit/delete-key,
            # failed or denied request, or vague "success" cannot open the gate.
            if any(str(meta.get(k, "")).lower() in {"failed", "failure", "denied", "error", "forbidden"}
                   for k in ("result", "status", "outcome")) or meta.get("error"):
                continue
            http_codes = [meta[k] for k in ("status_code", "http_status", "response_code") if k in meta]
            if any(not re.fullmatch(r"2[0-9]{2}", str(code)) for code in http_codes):
                continue
            action = str(row.get("message", "")).strip().lower().rstrip(".")
            action = action.replace(gate["previous_id"].lower(), "<id>")
            if not re.fullmatch(r"(?:(?:delete|destroy|remove|deleted|destroyed|removed) "
                                r"(?:an? )?(?:cloud )?(?:instance|server|vps)(?: by (?:id|uuid)| <id>)?|"
                                r"(?:instance|server|vps)(?: <id>)? (?:was )?(?:deleted|destroyed|removed))"
                                r"(?: successfully)?", action):
                continue
            stamp = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
            if stamp.tzinfo is not None and start <= int(stamp.timestamp()) <= now:
                return int(stamp.timestamp())
        pagination = page.get("meta") or {}
        if not pagination.get("unreturned_count"):
            return None
        cursor = pagination.get("continue_time")
        if not isinstance(cursor, str) or cursor in seen or cursor == end:
            return None
        seen.add(cursor)
        end = cursor
    return None


def fresh_evidence(evidence, receipt, registry_hash, armed, now):
    if not isinstance(evidence, dict):
        return False
    incident = evidence.get("incident_id")
    start, confirmed = evidence.get("started_at"), evidence.get("confirmed_at")
    return (evidence.get("host") == "lab-root" and evidence.get("category") == "home_proxy_path_confirmed"
            and evidence.get("registry_sha256") == registry_hash and isinstance(incident, str)
            and re.fullmatch(r"[a-f0-9]{64}", incident) is not None
            and incident != receipt["maintenance"]["incident_id"]
            and type(start) is int and type(confirmed) is int and armed < start <= confirmed <= now
            and now - confirmed <= 300)


def initialization_data(root, order_tag):
    if __package__:
        from .rotation_deploy_trust import prepare_order
    else:
        from rotation_deploy_trust import prepare_order
    return prepare_order(root, order_tag)


def maintenance_tick(api, root, evidence=None, *, inspect_only=False):
    """Advance one generation. No evidence means no POST. Never deletes a resource."""
    with registry.locked(root):
        entry, registry_hash = registry._load(root)
        receipt = read_receipt(root)
    if not receipt or "maintenance" not in receipt:
        return {"state": "enrollment_required"}
    gate = receipt["maintenance"]
    check(isinstance(gate, dict) and re.fullmatch(r"[a-f0-9]{64}", gate["owner_sha256"])
          and type(gate["enrolled_at"]) is int and type(gate["armed_at"]) is int
          and gate["enrolled_at"] > 0 and (not gate["armed_at"] or gate["armed_at"] >= gate["enrolled_at"]),
          "invalid_maintenance_receipt")
    generation = sha(receipt["order_tag"])
    instances = api.rows("/instances", "instances")
    candidate = unique_candidate(instances, receipt)
    if candidate is None:
        return dict(state="order_uncertain", generation=generation)
    if receipt["state"] == "submitting":
        if not inspect_only:
            accepted = dict(receipt, state="accepted", instance_id=candidate["id"])
            cas_receipt(root, receipt, accepted, registry_hash)
            receipt = accepted
    active = instance_at(instances, entry)
    if active["id"] != candidate["id"]:
        check(active["id"] == gate["previous_id"], "registry_not_in_generation")
        if not gate["incident_id"]:
            return dict(state="candidate_adoption_pending", generation=generation)
        ready = (candidate.get("status") == "active" and candidate.get("server_status") == "ok"
                 and candidate.get("power_status") == "running"
                 and all(a and a.is_global for a in (address(candidate.get("main_ip"), 4),
                                                      address(candidate.get("v6_main_ip"), 6))))
        return dict(state="candidate_ready" if ready else "order_accepted", generation=generation)

    # A positive resource GET on the predecessor has priority even when the
    # cached armed state or an incomplete provider listing suggests deletion.
    if previous_present(api, gate["previous_id"]):
        return dict(state="previous_instance_present", generation=generation)
    if any(i["id"] == gate["previous_id"] for i in instances):
        return dict(state="deletion_unverified", generation=generation)
    check(api.request("GET", "/instances/" + identity(candidate["id"]))["instance"]["id"] == candidate["id"]
          and owner_principal(api) == gate["owner_sha256"], "provider_account_identity_changed")
    now = int(time.time())
    armed = gate["armed_at"]
    if not armed:
        armed = owner_deletion_time(api, gate, now)
        if not armed:
            # The predecessor is already absent from both the instance GET and
            # the account listing. A missing audit line must not keep the
            # account locked when only the current generation remains.
            armed = gate["enrolled_at"]
        if not inspect_only:
            updated = dict(receipt, maintenance=dict(gate, armed_at=armed))
            cas_receipt(root, receipt, updated, registry_hash)
            receipt = updated
    if inspect_only or evidence is None:
        return dict(state="armed", generation=generation)
    if not fresh_evidence(evidence, receipt, registry_hash, armed, now):
        return dict(state="fresh_incident_required", generation=generation)
    others = [i for i in instances if i["id"] != candidate["id"] and
              (i.get("label") == LABEL or TAG in (i.get("tags") or []))]
    check(not others, "untracked_candidate_requires_review")
    payload, summary = quote(api, entry, registry_hash, instances, "current", "current", None)
    check(payload["region"] == receipt["region"] and payload["plan"] == receipt["plan"],
          "approved_instance_spec_changed")
    incident = evidence["incident_id"]
    order_tag = "rpn-order-" + sha(receipt["order_tag"] + incident)[:32]
    payload["label"] = order_tag
    payload["tags"].append(order_tag)
    # Bootstrap trust is local-only before a purchase. It is idempotent for
    # this generation. Recheck evidence after potentially slow cloud quoting.
    payload["user_data"] = initialization_data(root, order_tag)
    check(isinstance(payload["user_data"], str) and payload["user_data"], "initialization_unavailable")
    with registry.locked(root):
        check(registry._load(root)[1] == registry_hash and read_receipt(root) == receipt,
              "generation_changed")
        check(fresh_evidence(evidence, receipt, registry_hash, armed, int(time.time())),
              "incident_expired_before_submission")
        name = "rotation-order-" + generation + ".json"
        if (root / name).exists() or (root / name).is_symlink():
            check(registry.read_public(root / name) == registry.encode(receipt), "order_archive_changed")
        else:
            registry.replace(root, name, registry.encode(receipt))
        new_gate = dict(previous_id=candidate["id"], owner_sha256=gate["owner_sha256"],
                        enrolled_at=int(time.time()), armed_at=0, incident_id=incident)
        pending = dict(state="submitting", order_tag=order_tag, quote=summary["quote"],
                       maintenance=new_gate, **{k: payload[k] for k in ("region", "plan", "os_id")})
        registry.replace(root, RECEIPT, registry.encode(pending))
    existing_ids = {i["id"] for i in instances}
    try:
        next_id = identity(api.request("POST", "/instances", payload)["instance"]["id"])
        check(next_id not in existing_ids, "provider_returned_existing_instance")
    except Exception:
        return dict(state="order_uncertain", generation=sha(order_tag))
    record_accepted(root, pending, next_id)
    return dict(state="order_accepted", generation=sha(order_tag))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("plan", "create"):
        cmd = commands.add_parser(action)
        cmd.add_argument("--region", default="current", help="current Japanese region (or its exact code)")
        cmd.add_argument("--plan", default="current", help="current SKU (or its exact ID)")
        cmd.add_argument("--max-monthly-usd", help="optional base compute monthly price ceiling")
        if action == "create":
            cmd.add_argument("--expected-quote", required=True)
    commands.add_parser("reconcile")
    commands.add_parser("maintenance-transport-check", help="test physical API reachability without credentials")
    commands.add_parser("maintenance-inspect", help="read-only cloud gate status")
    enroll = commands.add_parser("maintenance-enroll", help="bind the adopted manual purchase to its predecessor")
    enroll.add_argument("--previous-registry", type=Path, help="private checked registry preimage at initial purchase")
    commands.add_parser("save-api-key", help="用中文提示在 Mac 钥匙串中保存或覆盖 Vultr API 密钥")
    args = parser.parse_args()
    try:
        if args.action == "save-api-key":
            save_api_key()
            return 0
        if args.action == "maintenance-transport-check":
            check(sys.platform == "darwin", "mac_physical_transport_required")
            from lib.rotation_cloud_network import inspect
            print(json.dumps(inspect(), sort_keys=True))
            return 0
        api, root = API(token()), registry.default_root()
        if args.action == "maintenance-enroll":
            result = enroll_maintenance(api, root, args.previous_registry)
        elif args.action == "maintenance-inspect":
            result = maintenance_tick(api, root, inspect_only=True)
        else:
            result = execute(api, root, args.action, getattr(args, "region", None),
                             getattr(args, "plan", None), getattr(args, "max_monthly_usd", None),
                             getattr(args, "expected_quote", None))
    except (Error, registry.RegistryError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, InvalidOperation, http.client.HTTPException,
            subprocess.SubprocessError):
        print("request_or_local_validation_failed", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
