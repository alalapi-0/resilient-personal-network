"""No sockets, production credentials, private logs or real operating-system changes."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import observe_three_devices_macos as observe


PATH = ["--noproxy", "", "--proxy", "http://127.0.0.1:1234"]
ACTIVE = (PATH, None)
OFF = (None, ("fail", "proxy_inactive"))
EXIT = (0, b"192.0.2.17\n200")
API = (0, b"401 0.001000 0.040000 0.133000 0.201000 0")
CHAT = (0, b"200 0.001000 0.040000 0.120000 0.370000 0")


class Observation(unittest.TestCase):
    def observe(self, paths, results):
        with patch.object(observe.patrol, "mac_path", side_effect=paths), \
                patch.object(observe.receiver.home, "vps_registry") as registry, \
                patch.object(observe.audit, "command", side_effect=results) as run:
            registry._load.return_value = ({"endpoint": "192.0.2.17"}, "generation")
            row = observe.mac_sample()
            for call in run.call_args_list:
                argv = call.args[0]
                self.assertEqual(argv[:2], ["/usr/bin/curl", "-q"])
                self.assertIn(PATH[-1], argv)
                self.assertIn("--proxy", argv)
                self.assertEqual(argv[argv.index("--noproxy") + 1], "")
                self.assertTrue(argv[-1].startswith("https://"))
            self.assertNotIn("192.0.2.", json.dumps(row))
            self.assertNotIn("127.0.0.", json.dumps(row))
            return row, run.call_count

    def test_matched(self):
        row, count = self.observe([ACTIVE] * 4, [EXIT, API, CHAT, EXIT])
        self.assertEqual((row["path"], count), ("matched", 4))
        self.assertEqual(row["targets"]["api"]["http"], "pass")
        self.assertEqual(row["targets"]["chatgpt"]["after_first_byte_ms"], 250)

    def test_no_direct_fallback(self):
        row, count = self.observe([OFF], [])
        self.assertEqual((row["path"], count), ("unverified", 0))
        for reply in [(0, b"192.0.2.18\n200"), (0, b"private\n200"), (28, b"")]:
            row, count = self.observe([ACTIVE], [reply])
            self.assertEqual((row["path"], count), ("egress_unverified", 1))
            self.assertEqual(row["targets"], {})

    def test_midstream_change_or_bad_final_egress(self):
        row, count = self.observe([ACTIVE, ACTIVE, OFF], [EXIT, API])
        self.assertEqual((row["path"], count), ("continuity_unverified", 2))
        row, count = self.observe([ACTIVE] * 4, [EXIT, API, CHAT, (28, b"")])
        self.assertEqual((row["path"], count), ("continuity_unverified", 4))

    def test_matched_egress_does_not_certify_http(self):
        row, _ = self.observe([ACTIVE] * 4, [EXIT, API, (28, b"000 0.001000 0.040000 0.000000 8.000000 0"), EXIT])
        self.assertEqual(row["path"], "matched")
        self.assertEqual(row["targets"]["chatgpt"]["http"], "fail")

    def test_store_separate_and_stop_on_identity_failure(self):
        with tempfile.TemporaryDirectory() as d, \
                patch.object(observe.receiver, "ROOT", Path(d)), \
                patch.object(observe.sys, "platform", "darwin"), \
                patch.object(observe.sys, "argv", ["probe", "--date", "2027-01-01"]), \
                patch.object(observe, "mac_sample", return_value={"path": "unverified"}), \
                patch.object(observe.receiver, "linux_sample", side_effect=observe.receiver.HostKeyError) as linux, \
                patch.object(observe.receiver.home, "main") as home, contextlib.redirect_stdout(io.StringIO()):
            logs = Path(d) / "logs"
            logs.mkdir(mode=0o700)
            self.assertEqual(observe.main(), 1)
            self.assertEqual(linux.call_count, 1)
            home.assert_not_called()
            saved, = logs.iterdir()
            self.assertTrue(saved.name.startswith("mac-shadowrocket-"))
            self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(saved.read_bytes()), {"mac_shadowrocket": {"path": "unverified"}})
