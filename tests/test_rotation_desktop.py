import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts import rotation_desktop as desktop


class DesktopRecovery(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)
        self.incident = 'a'*64
        self.generation = 'b'*64
        self.receipt = self.home/'.local/state/rpn-rotation-owner'/self.incident/'desktop-quit.json'
        self.probe = Mock()
        self.probe.file_bytes.side_effect = lambda p, n: p.read_bytes()
        self.identity = {k:[1, 4] for k in ('desktop','launcher','server')}
        patched = patch.object(desktop, 'desktop_identity', return_value=self.identity)
        patched.start()
        self.addCleanup(patched.stop)

    def run_restore(self):
        return desktop.restore(self.home, self.incident, self.generation, self.probe)

    def save(self, *, had=True):
        self.receipt.parent.mkdir(parents=True)
        self.receipt.write_text(json.dumps(dict(schema=1, incident_id=self.incident, had_running=had,
            did_quit=True, method='normal_quit', binaries=self.identity)))

    def test_no_receipt_never_starts(self):
        self.assertEqual(self.run_restore(), {'status':'no_guard_exit'})
        self.probe.collect.assert_not_called()

    def test_owner_voluntary_exit_never_starts(self):
        self.save(had=False)
        with self.assertRaises(ValueError):
            self.run_restore()
        self.probe.collect.assert_not_called()

    def test_unknown_production_blocks_reopen(self):
        self.save()
        self.probe.validate_evidence.return_value = 'unknown'
        with self.assertRaises(ValueError):
            self.run_restore()
        self.probe.owner_process_state.assert_not_called()

    def test_once_owning_pair_verified_explicit_stop_remains_effective(self):
        self.save()
        self.probe.validate_evidence.return_value = 'healthy'
        with patch.object(desktop, 'owned_pair', return_value=True):
            self.assertEqual(self.run_restore()['status'], 'desktop_verified')
        with patch.object(desktop, 'owned_pair', side_effect=AssertionError):
            self.assertEqual(self.run_restore()['receipt'], 'previously_completed')

if __name__ == '__main__':
    unittest.main()
