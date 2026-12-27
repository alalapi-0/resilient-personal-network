#!/usr/bin/env python3
"""Build an in-memory candidate. The CLI prints metadata only. Maintenance is a separate call."""
import ast
import hashlib
import json
from pathlib import Path


BASE = Path(__file__).resolve().parent
ADAPTER = BASE/'lib/linux_node_runtime.py'
PROVIDER = BASE/'lib/linux_boot_credential.py'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def skeleton(source):
    """Both locally known differences must survive unchanged, including route adaptation."""
    tree = ast.parse(source)
    for name in ('parse_source','error_category'):
        node, = [n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name]
        node.body = [ast.Pass()]
    return ast.dump(tree)


def candidate(source,expected):
    return assemble(source,expected,ADAPTER.read_bytes(),PROVIDER.read_bytes())


def assemble(source,expected,reference,provider):
    """Share one boot path with an explicit preflight. Keep user enrollment and check unchanged."""
    if type(source) is not bytes or len(source)>131072 or sha(source)!=expected:
        raise ValueError('SOURCE_CHANGED')
    if skeleton(source)!=skeleton(reference):
        raise ValueError('UNKNOWN_ADAPTER')
    hook = b'    payload = check(registration)\n'
    anchor = b'def serve(registration):\n'
    main = b'def main(argv=None):\n    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))\n'
    if (source.count(hook)!=1 or source.count(anchor)!=1 or source.count(main)!=1 or
            source.index(anchor)>source.index(hook) or b'boot_check' in source):
        raise ValueError('SERVICE_CHANGED')
    # Do not replace the installed parser or its error handling with a repository copy.
    program = source.replace(hook,b'    payload = boot_selected(registration)\n')
    program = program.replace(main,main+b"""    if (sys.argv[1:] if argv is None else argv) == ['check-boot']:
        return boot_preflight()
""")
    program = program.replace(anchor,provider+b'\n\n'+anchor)
    compile(program,'<linux-network-candidate>','exec')
    return program


def _reviewed_adapter(installer, adoption, original, original_sha, target_sha):
    if installer.RUNTIME != adoption.RUNTIME or installer.MANIFEST != adoption.MANIFEST:
        raise ValueError('INSTALLATION_CHANGED')
    program = candidate(original,original_sha)
    if sha(program) != target_sha:
        raise ValueError('TARGET_CHANGED')
    return installer.load_runtime(program),program


def prepare_reviewed(installer, adoption, publisher, *, original, original_sha, target_sha,
                     invocation, manifest_sha, expected, authorize, generation=None):
    """Enter from the authorized owner process, never the service or rotation worker.

    The caller has already verified these modules and both program pins. Use the
    original from the protected rollback copy even during a later replacement.
    The live program must still be the original for initial enrollment and the
    approved successor for a later staged node. Do not install or start either.
    """
    adapter,_ = _reviewed_adapter(installer,adoption,original,original_sha,target_sha)
    runtime_sha = original_sha if generation is None else target_sha
    return publisher.prepare_before_launch(
        adapter,adoption,manifest_sha=manifest_sha,runtime_sha=runtime_sha,
        invocation=invocation,expected=expected,authorize=authorize,generation=generation)


def verify_reviewed(installer, adoption, publisher, *, original, original_sha, target_sha,
                    invocation, manifest_sha, expected, authorize):
    """Check the installed image and selected profile in the same owner maintenance window."""
    adapter,_ = _reviewed_adapter(installer,adoption,original,original_sha,target_sha)
    return publisher.verify_before_restart(
        adapter,adoption,manifest_sha=manifest_sha,runtime_sha=target_sha,
        invocation=invocation,expected=expected,authorize=authorize)


def install_reviewed(installer, adoption, publisher, *, original, original_sha, target_sha,
                     invocation, manifest_sha, expected, authorize):
    """Owner maintenance only. Keep the current process and all service bindings intact."""
    adapter,program = _reviewed_adapter(installer,adoption,original,original_sha,target_sha)
    return publisher.install_before_restart(
        adapter,adoption,original=original,successor=program,manifest_sha=manifest_sha,
        invocation=invocation,expected=expected,authorize=authorize)


def recheck_reviewed(installer, adoption, publisher, *, original, original_sha, target_sha,
                     invocation, manifest_sha, expected, authorize):
    """Verify an existing switch and its inverse files. Never prepare or exchange."""
    adapter,program = _reviewed_adapter(installer,adoption,original,original_sha,target_sha)
    return publisher.recheck_before_restart(
        adapter,adoption,original=original,successor=program,manifest_sha=manifest_sha,
        invocation=invocation,expected=expected,authorize=authorize)


def restore_reviewed(installer, adoption, publisher, *, original, original_sha, target_sha,
                     invocation, manifest_sha, expected, authorize):
    """Use the same pinned images with explicit rollback authority before a restart."""
    adapter,program = _reviewed_adapter(installer,adoption,original,original_sha,target_sha)
    return publisher.restore_before_restart(
        adapter,adoption,original=original,successor=program,manifest_sha=manifest_sha,
        invocation=invocation,expected=expected,authorize=authorize)


if __name__=='__main__':
    source = ADAPTER.read_bytes()
    assembled = candidate(source,sha(source))
    print(json.dumps(dict(state='source_candidate',source_sha256=sha(source),candidate_sha256=sha(assembled),
                          deployed=False,credentials_checked=False,service_started=False)))
