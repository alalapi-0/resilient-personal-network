import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import refresh_home_patrol as patrol


class ReferenceRefresh(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.home = Path(private.name).resolve()
        self.root = self.home / '.local/lib/rpn-patrol'
        self.units = self.home / '.config/systemd/user'
        self.plan = {'addresses': ['203.0.113.1', '2001:db8::1'],
                     'management': {'addresses': ['192.0.2.1', '2001:db8::2']}}
        data = patrol.encode(self.plan)
        self.txn = patrol.digest(data)
        self.stage = self.home / '.local/state/rpn-home-node' / self.txn
        self.write(self.stage / 'plan.json', data)
        self.write(self.stage / 'reply/status', b'confirmed-ipv6')
        self.write(self.home / '.local/state/rpn-patrol-install/installer.lock', b'')
        old, new = patrol.addresses(self.plan)
        self.new_ref = patrol.encode({'schema': 1, 'egress_sha256': new})
        self.old_ref = patrol.encode({'schema': 1, 'egress_sha256': old})
        files = {}
        for name in patrol.FILES:
            content = self.old_ref if name == patrol.REF else b'fixture'
            self.write((self.units if name in patrol.UNITS else self.root) / name, content)
            files[name] = patrol.digest(content)
        self.old_meta = patrol.encode({'owner': 'rpn.proxy-patrol.install.v1', 'files': files})
        self.write(self.root / patrol.MANIFEST, self.old_meta)

    def write(self, p, raw):
        p.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        p.write_bytes(raw)
        p.chmod(0o600)

    def refresh(self, action):
        return patrol.update(self.home, self.txn, action)

    def test_ipv6_access_refreshes_ipv4_egress_and_receipt_and_restores_bytes(self):
        self.assertEqual(self.refresh('inspect')['reference'], 'old')
        self.assertEqual(self.refresh('apply')['reference'], 'updated')
        self.assertEqual((self.root / patrol.REF).read_bytes(), self.new_ref)
        meta = json.loads((self.root / patrol.MANIFEST).read_bytes())
        self.assertEqual(meta['files'][patrol.REF], patrol.digest(self.new_ref))
        self.assertEqual(self.refresh('apply')['reference'], 'current')
        self.assertEqual(self.refresh('rollback')['reference'], 'restored')
        self.assertEqual((self.root / patrol.REF).read_bytes(), self.old_ref)
        self.assertEqual((self.root / patrol.MANIFEST).read_bytes(), self.old_meta)

    def test_legacy_linux_bundle_accepts_only_unchanged_legacy_module(self):
        name = 'lib/patrol_notify.py'
        self.write(self.root/name, b'legacy module')
        meta = json.loads(self.old_meta)
        meta['files'][name] = patrol.digest(b'legacy module')
        self.write(self.root/patrol.MANIFEST, patrol.encode(meta))
        self.assertEqual(self.refresh('inspect')['reference'], 'old')
        self.write(self.root/name, b'unexpected edit')
        with self.assertRaisesRegex(ValueError, 'BUNDLE_DRIFT'):
            self.refresh('inspect')

    def test_pending_and_restored_never_write(self):
        for status in (b'pending', b'awaiting-ipv4', b'restored'):
            self.write(self.stage / 'reply/status', status)
            with self.assertRaisesRegex(ValueError, 'NOT_CONFIRMED'):
                self.refresh('apply')
        self.assertFalse((self.stage / 'patrol-preimage.json').exists())

    def test_reject_foreign_reference_and_bundle(self):
        self.write(self.root / patrol.REF, patrol.encode({'schema': 1, 'egress_sha256': '0' * 64}))
        with self.assertRaisesRegex(ValueError, 'EGRESS_DRIFT'):
            self.refresh('apply')
        self.write(self.root / patrol.REF, self.old_ref)
        self.write(self.root / 'patrol.py', b'external')
        with self.assertRaisesRegex(ValueError, 'BUNDLE_DRIFT'):
            self.refresh('apply')

    def test_resume_interrupted_pair_without_overwriting_backup(self):
        original = patrol.atomic
        def interrupt(path, old, data):
            if path.name == patrol.MANIFEST:
                raise InterruptedError()
            original(path, old, data)
        with patch.object(patrol, 'atomic', side_effect=interrupt), self.assertRaises(InterruptedError):
            self.refresh('apply')
        preimage = (self.stage / 'patrol-preimage.json').read_bytes()
        self.assertEqual(self.refresh('apply')['reference'], 'updated')
        self.assertEqual((self.stage / 'patrol-preimage.json').read_bytes(), preimage)
