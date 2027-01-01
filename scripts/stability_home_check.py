"""One independent home observation. No maintenance tick, state file or owner action."""
import argparse
import ipaddress
import json
from pathlib import Path
import secrets
import subprocess
import sys

if __package__:
    from . import rotation_home_probe as probe
    from .lib import patrol_transport, vps_registry
    from .rotation_maintenance import HOME_COMMAND, public_json
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import rotation_home_probe as probe
    from lib import patrol_transport, vps_registry
    from rotation_maintenance import HOME_COMMAND, public_json


def collect():
    """Return validated Unix times and enumerated observations, never a rotation request."""
    return _observe()


def _observe(diagnostic=None):
    stage = "registry"
    try:
        # Verify the registration and generated SSH projection without creating a lock file.
        root = vps_registry.root_directory(vps_registry.default_root())
        binding, fingerprint = vps_registry._load(root)
        ipv4 = str(ipaddress.IPv4Address(binding["endpoint"]))
        generation = probe.digest(ipv4.encode("ascii"))
        nonce = secrets.token_hex(16)
        challenge = {"schema": probe.SCHEMA, "nonce": nonce, "generation": generation}
        stage = "mesh"
        mesh = patrol_transport.ssh_argv()
        if diagnostic is not None:
            # A verified "unknown" still permits the independent owner status query.
            # A failed SSH invocation or malformed reply never leads to another call.
            stage = "attest_rpc"
            attested = public_json(mesh + [HOME_COMMAND + " attest-service"], challenge, 25)
            stage = "attest_reply"
            probe.require(isinstance(attested, dict) and set(attested) == {"attestation"}
                          and attested["attestation"] in {"current", "unknown"})
            diagnostic["attestation"] = attested["attestation"]
            stage = "owner_rpc"
            status = public_json(mesh + [HOME_COMMAND + " owner-status"], None, 25)
            stage = "owner_reply"
            diagnostic["owner"] = _owner_status(status)
            stage = "service_binding"
            probe.require(diagnostic["attestation"] == "current")
            stage = "registry_before_probe"
            probe.require(vps_registry._load(root)[1] == fingerprint)
        stage = "probe_rpc"
        evidence = public_json(mesh + [HOME_COMMAND], challenge, 125)
        stage = "evidence"
        verdict = probe.validate_evidence(evidence, nonce, generation)
        stage = "empty_rounds"
        probe.require(evidence["rounds"])
        stage = "owner_status"
        owner = (diagnostic["owner"] if diagnostic is not None else
                 _owner_status(public_json(mesh + [HOME_COMMAND + " owner-status"], None, 25)))
        stage = "registry_recheck"
        probe.require(vps_registry._load(root)[1] == fingerprint)
        return {
            "started_at": evidence["started_at"], "completed_at": evidence["completed_at"],
            "rounds": [{k: row[k] for k in ("time", *probe.VALID)} for row in evidence["rounds"]],
            "verdict": verdict, "owner": owner,
        }
    except Exception as exc:
        # SSH diagnostics, malformed replies and registration failures may contain private data.
        if diagnostic is not None:
            diagnostic["failed_stage"] = stage
            timeout = isinstance(exc, (TimeoutError, subprocess.TimeoutExpired))
            diagnostic["status"] = "timeout" if timeout else "unverified"
        raise ValueError("home observation not verified") from None


def _owner_status(status):
    # owner_exit_required means the desktop was observed. No exit is requested.
    probe.require(isinstance(status, dict) and set(status) == {"owner"}
                  and status["owner"] in {"clear", "owner_exit_required", "unknown"})
    return status["owner"]


def save_summary(diagnostic):
    # Do not mix a diagnostic failure or a partial owner observation with accepted
    # home evidence. Only persist the whitelist emitted by the diagnostic path.
    if __package__:
        from . import check_stability_macos as receiver
    else:
        import check_stability_macos as receiver
    probe.require(isinstance(diagnostic, dict))
    if "attestation" in diagnostic:
        probe.require(diagnostic["attestation"] in {"current", "unknown"})
    if "owner" in diagnostic:
        _owner_status({"owner": diagnostic["owner"]})
    if diagnostic.get("status") == "verified":
        probe.require(set(diagnostic) == {"status", "attestation", "owner", "result"})
        result = receiver.checked_home_report(diagnostic["result"])
        probe.require(diagnostic["attestation"] == "current" and diagnostic["owner"] == result["owner"])
    else:
        probe.require(set(diagnostic) <= {"status", "failed_stage", "owner", "attestation"}
                      and diagnostic.get("status") in {"timeout", "unverified"}
                      and diagnostic.get("failed_stage") in {
                          "registry", "mesh", "attest_rpc", "attest_reply", "owner_rpc",
                          "owner_reply", "service_binding", "registry_before_probe", "probe_rpc",
                          "evidence", "empty_rounds", "owner_status", "registry_recheck"})
    receiver.save({"diagnostic": diagnostic}, diagnostic_sample=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--diagnose", action="store_true", required=True,
                        help="verify the service binding and owner status before one home probe")
    parser.add_argument("--save", action="store_true", help="also keep a private filtered Mac diagnostic")
    args = parser.parse_args(argv)
    if sys.platform != "darwin":
        parser.error("Mac only")
    diagnostic = {}
    try:
        diagnostic["result"] = _observe(diagnostic)
        diagnostic["status"] = "verified"
    except ValueError:
        pass  # Only fixed phase names and validated enums can reach the terminal.
    if args.save:
        try:
            save_summary(diagnostic)
        except Exception:
            print("Private diagnostic save failed.", file=sys.stderr)
            print(json.dumps(diagnostic, sort_keys=True))
            return 1
    print(json.dumps(diagnostic, sort_keys=True))
    return 0 if "result" in diagnostic else 1


if __name__ == "__main__":
    sys.exit(main())
