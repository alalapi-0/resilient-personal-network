import contextlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import install_patrol as installer


ROOT = Path(__file__).resolve().parents[1]


class MacPatrolInstallTests(unittest.TestCase):
    def test_candidate_payload_accepts_only_a_protected_dual_stack_reference(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(sys, 'path', [str(ROOT/'scripts'), *sys.path]):
            candidate = Path(temp) / 'candidate.json'
            candidate.write_text(json.dumps({'schema': 1, 'ipv4': '1.1.1.1', 'ipv6': '2606:4700:4700::1111',
                                             'ssh_port': 22}))
            candidate.chmod(0o600)
            from lib.patrol_probe import egress_digest
            payload = installer.repository_payload(ROOT, True, candidate)
            files = installer.decode_files(True, payload)
            expected = {'schema': 1, 'egress_sha256': egress_digest('1.1.1.1')}
            self.assertEqual(json.loads(files[installer.MAC_REF]), expected)
            candidate.chmod(0o644)
            with self.assertRaises(ValueError):
                installer.repository_payload(ROOT, True, candidate)
            with self.assertRaises(ValueError):
                installer.repository_payload(ROOT, False, candidate)

    def test_adoption_reinstall_legacy_restore_and_removal(self):
        with tempfile.TemporaryDirectory() as temp, contextlib.ExitStack() as mocks:
            root = Path(temp)
            mocks.enter_context(patch.object(installer, 'INSTALL', root/'app'))
            mocks.enter_context(patch.object(installer, 'BACKUPS', root/'backups'))
            mocks.enter_context(patch.object(installer, 'units', return_value={installer.PLIST: root/installer.PLIST}))
            mocks.enter_context(patch.object(installer, 'secure_dir', side_effect=lambda p: p.mkdir(parents=True, exist_ok=True)))
            mocks.enter_context(patch.object(installer, 'active', return_value=True))
            start = mocks.enter_context(patch.object(installer, 'start'))
            mocks.enter_context(patch.object(installer, 'pause'))
            mocks.enter_context(patch.object(installer.sys, 'platform', 'darwin'))
            mocks.enter_context(patch.object(installer, 'run'))
            if os.getuid() == 0:
                mocks.enter_context(patch.object(installer.os, 'getuid', return_value=1000))
                mocks.enter_context(patch.object(installer, 'read_file', side_effect=Path.read_bytes))
            original = installer.repository_payload(ROOT, True)
            legacy = installer.decode_files(True, original)
            old_bundle = dict(legacy)
            old_bundle[installer.LEGACY_NOTIFY] = old_bundle.pop(installer.MAIL)
            installer.apply(old_bundle, True)
            installer.apply(legacy, True, old_bundle)
            self.assertFalse((installer.INSTALL / installer.LEGACY_NOTIFY).exists())
            installer.apply(old_bundle, True, legacy)
            self.assertFalse((installer.INSTALL / installer.MAIL).exists())
            installer.apply(legacy, True, old_bundle)
            adopted = installer.encode({'schema': 1, 'egress_sha256': 'a'*64})
            explicit = installer.encode_files({**legacy, installer.MAC_REF: adopted})
            start.side_effect = [RuntimeError('fixture failure'), None]
            with self.assertRaises(installer.InstallError):
                installer.change('install', explicit)
            self.assertEqual(installer.snapshot(True), legacy)
            start.side_effect = None
            installer.change('install', explicit)
            self.assertEqual(installer.snapshot(True)[installer.MAC_REF], adopted)
            installer.change('install', original)
            self.assertEqual(installer.snapshot(True)[installer.MAC_REF], adopted)
            installer.change('restore', None)
            self.assertEqual(installer.snapshot(True), legacy)
            installer.change('install', original)
            self.assertEqual(json.loads(installer.snapshot(True)[installer.MAC_REF])['source'], 'management-registry')
            installer.change('install', explicit)
            installer.change('remove', None)
            self.assertFalse(installer.INSTALL.exists())
            self.assertTrue(start.called)
