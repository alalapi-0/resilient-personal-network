"""Explicit Mac registration behavior, using only non-secret fixture executables."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('registered_runtime', ROOT / 'scripts/lib/registered_runtime.py')
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class RegisteredRuntimeTests(unittest.TestCase):
    def setUp(self):
        # Avoid macOS /tmp aliases and intentionally world-writable temp ancestors.
        self.temp = tempfile.TemporaryDirectory(prefix='runtime-fixture-', dir=ROOT / 'tests')
        self.base = Path(self.temp.name).resolve()
        self.project = self.base / 'checkout'; self.project.mkdir(mode=0o700)
        self.runtime = self.base / 'runtime'; self.runtime.mkdir(mode=0o700)
        for name in ('temp', 'cache'):
            (self.runtime / name).mkdir(mode=0o700)
        self.binary = self.runtime / 'sing-box'
        self.binary.write_text('#!/bin/sh\nprintf "sing-box version 1.12.3\\n"\n')
        self.binary.chmod(0o700)
        self.manifest = self.base / 'runtime.json'
        guard.register(self.project, self.runtime, guard.digest(self.binary), '1.12.3', self.manifest)

    def tearDown(self):
        self.temp.cleanup()

    def verify(self, **kwargs):
        return guard.verify(kwargs.get('project', self.project), kwargs.get('requested', ''), self.manifest)

    def test_registered_route_and_allowed_wrapper(self):
        self.assertEqual(self.verify()[1], self.binary)
        self.assertEqual(self.verify(requested=str(self.project / 'scripts/external-sing-box'))[1], self.binary)
        self.assertEqual(self.verify(requested=str(self.binary))[1], self.binary)
        self.assertEqual(self.manifest.stat().st_mode & 0o777, 0o600)

    def test_unknown_override_and_checkout_rejected(self):
        with self.assertRaises(ValueError): self.verify(requested='/usr/bin/other')
        other = self.base / 'other'; other.mkdir()
        with self.assertRaises(ValueError): self.verify(project=other)

    def test_modified_binary_rejected_before_execution(self):
        self.binary.write_text('#!/bin/sh\nexit 0\n')
        with patch.object(guard.subprocess, 'run') as run, self.assertRaises(ValueError):
            self.verify()
        run.assert_not_called()

    def test_missing_manifest_and_runtime(self):
        self.manifest.unlink()
        with self.assertRaises(OSError): self.verify()

    def test_manifest_mode_and_owner(self):
        self.manifest.chmod(0o644)
        with self.assertRaises(ValueError): self.verify()
        self.manifest.chmod(0o600)
        data=json.loads(self.manifest.read_text()); data['uid'] = os.getuid() + 1
        self.manifest.write_text(json.dumps(data))
        with self.assertRaises(ValueError): self.verify()

    def test_private_temp_and_symlink_rejected(self):
        temp = self.runtime / 'temp'; temp.chmod(0o755)
        with self.assertRaises(ValueError): self.verify()
        temp.rmdir(); temp.symlink_to(self.runtime / 'cache', target_is_directory=True)
        with self.assertRaises(ValueError): self.verify()

    def test_invalid_version_and_manifest_fields(self):
        data=json.loads(self.manifest.read_text()); data['version']='1.12.4'
        self.manifest.write_text(json.dumps(data))
        with self.assertRaises(ValueError): self.verify()
        data['unexpected']='value'; self.manifest.write_text(json.dumps(data))
        with self.assertRaises(ValueError): self.verify()

    def test_registration_never_overwrites(self):
        before=self.manifest.read_bytes()
        with self.assertRaises(ValueError):
            guard.register(self.project, self.runtime, guard.digest(self.binary), '1.12.3', self.manifest)
        self.assertEqual(self.manifest.read_bytes(), before)

    def test_failure_does_not_create_manifest(self):
        self.manifest.unlink()
        with self.assertRaises(ValueError):
            guard.register(self.project, self.runtime, '0' * 64, '1.12.3', self.manifest)
        self.assertFalse(self.manifest.exists())

    def test_unsafe_ancestor_rejected(self):
        self.base.chmod(0o777)
        try:
            with self.assertRaises(ValueError): self.verify()
        finally:
            self.base.chmod(0o700)

    def test_adapter_uses_guard_without_home_environment(self):
        adapter_spec=importlib.util.spec_from_file_location('fixture_adapter', ROOT / 'scripts/lib/client_fixture_result.py')
        adapter=importlib.util.module_from_spec(adapter_spec); adapter_spec.loader.exec_module(adapter)
        with patch.object(adapter.sys, 'platform', 'darwin'), patch.object(adapter.importlib.util, 'module_from_spec', return_value=guard), patch.object(adapter.importlib.util, 'spec_from_file_location') as load:
            load.return_value.loader.exec_module.return_value=None
            with patch.object(guard, 'manifest_path', return_value=self.manifest), patch.object(adapter, 'ROOT', self.project):
                self.assertEqual(adapter.registered_mac_binary(), self.binary)


if __name__ == '__main__': unittest.main()
