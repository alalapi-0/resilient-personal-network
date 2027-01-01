#!/usr/bin/python3
"""Read-only, single-pass diagnostics for the installed two-hop SSH verifier.

Run on the owner's Mac with python3 -I -B. Import only the verified installed
release. No alternative host, login, registration, or mutation option is exposed.
"""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


def require(value):
    if not value:
        raise ValueError()


def installed():
    # Keep workspace imports out of the installed verifier's interpreter.
    script = ("import sys;sys.path.insert(0,sys.argv[1]);"
              "from install_rotation_maintenance import installed_entry;"
              "print(installed_entry().parent)")
    proc = subprocess.run([sys.executable, "-I", "-B", "-c", script, str(Path(__file__).resolve().parent)],
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=12, check=True)
    base = Path(proc.stdout.decode().rstrip("\n"))
    require(base.is_absolute() and base.resolve(strict=True) == base)
    return base


def cause(exc):
    """Return constants only. An SSH code 255 is not proof of authentication failure."""
    if len(exc.args) == 1 and type(exc.args[0]) is str and exc.args[0] in {
        "LINUX_IDENTITY", "PHYSICAL_ROUTE", "CANDIDATE_CHANGED", "DOCTOR_TWO_HOP",
        "linux_operation_unconfirmed", "linux_identity_mismatch", "linux_runtime_or_config_drift",
        "linux_target_not_running", "linux_socket_not_verified", "linux_family_socket_unverified",
        "linux_family_transaction_pending", "linux_credential_reference_unverified",
        "VPS_AUDIT_LISTENER_SCOPE", "VPS_AUDIT_EFFECTIVE_POLICY", "VPS_AUDIT_SERVICE_IDENTITY",
    }:
        return exc.args[0].lower()
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
        return "deadline"
    if isinstance(exc, subprocess.CalledProcessError):
        raw = exc.stderr if isinstance(exc.stderr, bytes) else b""
        msg = raw.lower()
        if any(k in msg for k in (b"host key", b"host identification has changed")):
            return "host_identity"
        if b"banner exchange" in msg or b"waiting for identification" in msg:
            return "banner_timeout" if b"timed out" in msg or b"timeout" in msg else "banner_failure"
        if b"permission denied" in msg:
            return "access_denied"
        if b"connection refused" in msg:
            return "refused"
        if b"timed out" in msg:
            return "timeout"
        return "connection_unconfirmed" if exc.returncode == 255 else "command_failed"
    if isinstance(exc, PermissionError):
        return "local_access"
    if isinstance(exc, KeyboardInterrupt):
        return "interrupted"
    return "unconfirmed"


class Steps:
    def __init__(self):
        self.done = []
        self.failed = None

    def call(self, name, fn, *args):
        start = time.monotonic()
        try:
            result = fn(*args)
        except (Exception, KeyboardInterrupt) as exc:
            if self.failed is None:
                self.failed = dict(step=name, cause=cause(exc), ms=round((time.monotonic() - start) * 1000))
            raise
        self.done.append(dict(step=name, ms=round((time.monotonic() - start) * 1000)))
        return result


def verify(route, account, client, steps):
    """Delegate all checks to the installed rotate(..., 'verify') branch."""
    baseline = None
    labels = {"management": "independent_login", "candidate": "pinned_login", "daily": "daily_login"}

    class ReadRoute:
        candidate = route.candidate

        def guard(self):
            return steps.call("candidate_guard", route.guard)

        def login(self, role):
            def checked():
                nonlocal baseline
                result = route.login(role)
                if role == "management":
                    baseline = result
                else:
                    if baseline is None or result != baseline:
                        raise ValueError("LINUX_IDENTITY")
                return result

            return steps.call(labels[role], checked)

        def doctor(self):
            return steps.call("two_hop_doctor", route.doctor)

    class ReadAccount:
        def state(self):
            def listening():
                state = account.state()
                require(state == "listening")
                return state
            return steps.call("vps_listener", listening)

        def close(self):
            account.close()

    def linux(folder, generation, action):
        def current():
            require(action == "verify" and (folder, generation) == route.candidate)
            result = client.linux_stage(folder, generation, "verify")
            require(result["status"] == "current" and all(result.get(k) is True for k in
                                                         ("live_exec", "physical_socket", "linger")))
            return result
        return steps.call("linux_tunnel", current)

    # Do not infer a current Mac adoption from a valid candidate alone.
    def adopted():
        require(client.mac.preflight(route.candidate)["status"] == "current")

    steps.call("local_adoption", adopted)
    result = client.rotate(ReadRoute(), ReadAccount(), linux, "verify")
    require(all(result[key] == "verified" for key in
                ("status", "linux_tunnel", "mac_daily_login", "vps_account_listener")))
    require(result["identity_baseline"] == "independent_management" and result["route"] == "physical-direct")
    checkpoints = {"candidate_guard", *labels.values(), "two_hop_doctor", "linux_tunnel", "vps_listener"}
    require([s["step"] for s in steps.done if s["step"] in checkpoints] == [
        "candidate_guard", "independent_login", "vps_listener", "linux_tunnel",
        "pinned_login", "daily_login", "two_hop_doctor", "candidate_guard",
    ])


def inputs(client):
    reg = client.registry
    entry, revision = reg.load()
    candidate = client.backup_release.current_candidate()
    require(candidate[1]["vps_registry_sha256"] == revision)
    directory = Path(entry["known_hosts_file"]).parent
    require(reg.decode(reg.read_public(directory / "proposed-vps.json")) == entry)
    spec = json.loads(reg.read_public(directory / "backup-adoption-spec.json"))
    require(set(spec) == {"sshd_config", "account_home", "service", "expected_sha256"})
    return entry, revision, candidate, spec


def run(steps):
    base = steps.call("release", installed)
    sys.path.insert(0, str(base))
    import rotate_backup_ssh as client
    from install_rotation_maintenance import installed_entry

    require(installed_entry().parent == base and Path(client.__file__) == base / "rotate_backup_ssh.py")
    reg = client.registry
    with reg.locked(reg.default_root() / "backup-rotation"), tempfile.TemporaryDirectory() as tmp:
        entry, revision, candidate, spec = steps.call("registration", inputs, client)
        public = steps.call("linux_public_inputs", client.linux_public_inputs, *candidate)

        def account():
            require(set(public) == {"username", "public_key", "listen_port"})
            conf = json.loads((candidate[0] / "transport.json").read_bytes())
            require(conf["reverse_port"] == public["listen_port"])
            folder = Path(tmp).resolve()
            reg.replace(folder, "pins", reg.public_host_pins(entry))
            reg.replace(folder, "ssh.conf", reg.render(dict(entry, known_hosts_file=str(folder / "pins"))))
            args = ["/usr/bin/ssh", "-T", "-F", str(folder / "ssh.conf"), "rpn-vps"]
            worker = (base / "adopt_backup_ssh_account.py").read_text()
            return client.Account(args, dict(spec, schema=1, verification_timeout=600, **public), worker)

        remote = steps.call("management_snapshot", account)
        route = steps.call("entry", client.Entry, candidate)
        try:
            steps.call("acceptance", verify, route, remote, client, steps)
        finally:
            def unchanged():
                require(installed_entry().parent == base == installed())
                require(inputs(client) == (entry, revision, candidate, spec))
            steps.call("release_recheck", unchanged)


def main():
    argparse.ArgumentParser(description=__doc__, allow_abbrev=False).parse_args()
    os.umask(0o077)
    steps = Steps()

    def expire(*_):
        raise TimeoutError()

    signal.signal(signal.SIGALRM, expire)
    signal.alarm(300)
    try:
        require(sys.platform == "darwin" and sys.flags.isolated and sys.dont_write_bytecode and os.getuid())
        run(steps)
    except (Exception, KeyboardInterrupt) as exc:
        if not steps.failed:
            steps.failed = dict(step="local_setup", cause=cause(exc))
    finally:
        signal.alarm(0)
    print(json.dumps(dict(status="stopped" if steps.failed else "verified", passed=steps.done, failed=steps.failed)))
    return 1 if steps.failed else 0


if __name__ == "__main__":
    sys.exit(main())
