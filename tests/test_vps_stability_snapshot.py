"""Synthetic /proc and command output only; never contact the network."""
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    'vps_stability_snapshot', Path(__file__).resolve().parents[1] / 'scripts/vps_stability_snapshot.py')
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)


def fixture():
    with patch.object(s, 'command', side_effect=OSError), patch.object(s, 'read', return_value=''), \
            patch.object(s.time, 'sleep'), patch.object(s.time, 'monotonic', side_effect=[0, 0, 9]):
        return s.snapshot()


class SnapshotTests(unittest.TestCase):
    def test_unavailable_not_success(self):
        d = fixture()
        self.assertIs(s.validate(d), d)
        self.assertIsNone(d['proxy']['listening'])
        self.assertEqual(d['core']['config_check'], 'not_tested')
        self.assertEqual(d['openai']['status'], 'not_tested')
        self.assertIsNone(d['tcp']['RetransSegs'])
        self.assertIsNone(d['tuning']['tcp_mtu_probing'])

    def test_schema_rejects_extra_or_invalid_data(self):
        clean = fixture()
        for section, key, value in [
            (None, 'extra', 'marker'), (None, 'schema', True), (None, 'elapsed_ms', 100),
            ('tcp', 'OutSegs', -1), ('tcp', 'OutSegs', True), ('core', 'version', 'marker'),
            ('core', 'kind', 'unexpected'), ('host', 'cpu_busy_pct', 101),
            ('ssh', 'listening', 1), ('proxy', 'argv', 'marker'), ('tuning', 'congestion', 'marker'),
            ('openai', 'http', 401), ('chatgpt', 'status', 'response')
        ]:
            with self.subTest(field=key):
                d = copy.deepcopy(clean)
                (d[section] if section else d)[key] = value
                with self.assertRaises(ValueError):
                    s.validate(d)

    def test_anonymous_https_and_timeout(self):
        ok = subprocess.CompletedProcess([], 0, b'401 0.002 0.022 0.043 0.123 0.145')
        with patch.object(s, 'command', side_effect=[ok, subprocess.TimeoutExpired('marker', 8)]) as cmd:
            row = s.https(s.TARGETS[0])
            args = cmd.call_args.args[0]
            self.assertEqual(args[:2], ['/usr/bin/curl', '-q'])
            self.assertNotIn('--insecure', args)
            self.assertNotIn('--user', args)
            self.assertEqual((row['http'], row['tls_ms'], row['total_ms']), (401, 43, 145))
            self.assertEqual(s.https(s.TARGETS[1])['status'], 'timeout')
        s.validate(dict(fixture(), openai=row))

    def test_tcp_counter_reset_and_host_pressure(self):
        fake = {'/proc/net/snmp': 'Tcp: OutSegs RetransSegs CurrEstab\nTcp: 50 4 8',
                '/proc/net/netstat': 'TcpExt: ListenDrops ListenOverflows\nTcpExt: 6 2',
                '/proc/stat': 'cpu  20 0 0 80 0 0 0 0 50 0',
                '/proc/meminfo': 'MemTotal: 100 kB\nMemAvailable: 57 kB',
                '/proc/pressure/cpu': 'some avg10=1.50'}
        with patch.object(s, 'read', side_effect=lambda path: fake.get(path, '')):
            before = s.kernel()
            after = ({'OutSegs': 90, 'RetransSegs': 2, 'CurrEstab': 4, 'ListenDrops': 7}, (200, 150))
            tcp, host = s.metrics(before, after)
        self.assertEqual((tcp['OutSegs'], tcp['ListenDrops'], tcp['established_start']), (40, 1, 8))
        self.assertIsNone(tcp['RetransSegs'])
        self.assertEqual((host['cpu_busy_pct'], host['memory_available_pct']), (30, 57))

    def test_service_listener_pid_match_not_substring(self):
        unit = b'LoadState=loaded\nActiveState=active\nMainPID=123\nNRestarts=2\nActiveEnterTimestampMonotonic=100'
        with patch.object(s, 'command', side_effect=[
            subprocess.CompletedProcess([], 0, b'users:((marker,pid=123,fd=1))'),
            subprocess.CompletedProcess([], 0, unit),
            subprocess.CompletedProcess([], 0, unit.replace(b'123', b'12'))]), \
                patch.object(s.os, 'geteuid', return_value=0), patch.object(s.os, 'readlink', side_effect=OSError):
            result = s.services()
        self.assertTrue(result['proxy']['listening'])
        self.assertFalse(result['ssh']['listening'])
        self.assertEqual(result['core']['kind'], 'unknown')
        self.assertNotIn('marker', str(result))

    def test_version_requires_matching_live_executable_digest(self):
        data = b'fixture'
        digest = hashlib.sha256(data).hexdigest()
        metadata = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_size=64)
        for kind, receipt in [
                ('xray', {'binary_sha256': digest, 'version': 'v1.2.3'}),
                ('sing-box', {'active_backend': 'sing-box', 'active_binary_sha256': digest,
                              'active_backend_version': '1.2.3'})]:
            with self.subTest(kind=kind), \
                    patch.object(s.os, 'readlink', return_value='/usr/local/lib/resilient-personal-network/'+kind), \
                    patch.object(Path, 'lstat', return_value=metadata), patch.object(Path, 'stat', return_value=metadata), \
                    patch.object(Path, 'samefile', return_value=True), \
                    patch.object(Path, 'read_bytes', return_value=json.dumps(receipt).encode()), \
                    patch.object(Path, 'open', side_effect=[io.BytesIO(data), io.BytesIO(b'changed')]):
                self.assertEqual(s.core(10)['version'], '1.2.3')
                self.assertIsNone(s.core(10)['version'])

    def test_tuning_compares_only_historical_targets(self):
        values = {'tcp_congestion_control': 'bbr', 'tcp_mtu_probing': '1',
                  'tcp_slow_start_after_idle': '0', 'rmem_max': '33554432', 'wmem_max': '212992'}
        with patch.object(s, 'read', side_effect=lambda path: values[Path(path).name]):
            result = s.tuning()
        self.assertEqual(result['congestion'], 'bbr')
        self.assertTrue(result['rmem_max'])
        self.assertFalse(result['wmem_max'])
        self.assertTrue(result['tcp_mtu_probing'] and result['tcp_slow_start_after_idle'])

    def test_legacy_snapshot_still_accepted(self):
        d = fixture()
        self.assertEqual(d['schema'], 2)
        d['schema'] = 1
        with self.assertRaises(ValueError):
            s.validate(d)
        del d['inbound'], d['tuning_detail']
        self.assertIs(s.validate(d), d)

    def test_only_owned_established_inbound_sockets(self):
        raw = '''
LISTEN 0 1024 *:8080 *:* users:(("fixture",pid=42,fd=3))
ESTAB 0 0 local:8080 remote:123 users:(("fixture",pid=42,fd=4)) sk:fa rtt:120/9 cwnd:10 retrans:1/4
ESTAB 0 0 [::1]:8080 remote:234 users:(("fixture",pid=42,fd=5)) sk:fb rtt:210/8 cwnd:10
ESTAB 0 0 local:8000 remote:8080 users:(("fixture",pid=42,fd=6)) sk:fc rtt:11/1 cwnd:10
ESTAB 0 0 local:8080 remote:123 users:(("fixture",pid=421,fd=4)) sk:fd rtt:15/1 cwnd:10
CLOSE-WAIT 0 0 local:8080 remote:777 users:(("fixture",pid=42,fd=8)) sk:fe cwnd:10
'''
        self.assertIsNone(s.parse_inbound(raw, 4))
        old = s.parse_inbound(raw, 42)
        new = s.parse_inbound(raw.replace('1/4', '1/7').replace('sk:fb', 'sk:ff'), 42)
        result = s.inbound_summary(((42, 1), old), ((42, 1), new))
        self.assertEqual(result, dict(established=2, rtt_samples=2, rtt_median_ms=165,
                                      retransmitted=1, retrans_inflight=1,
                                      surviving=1, survivor_retrans_delta=3))
        self.assertIsNone(s.inbound_summary(((42, 1), old), ((42, 2), new))['surviving'])
        s.validate(dict(fixture(), inbound=result))
        for extra in ({'raw': 'marker'}, {'surviving': 3}, {'surviving': 0}):
            with self.assertRaises(ValueError):
                s.validate(dict(fixture(), inbound=dict(result, **extra)))

    def test_ambiguous_identity_or_counter_reset_produces_no_delta(self):
        first = (1, [('aa', 90, 1, 5)])
        for rows in ([], [(None, 90, 1, 6)], [('aa', 90, 0, 2)], [('bb', 90, 1, 5)],
                     [('aa', 90, None, None)], first[1]*2):
            self.assertIsNone(s.inbound_summary(first, (1, rows))['survivor_retrans_delta'])

    def test_detail_matches_legacy_flags(self):
        d = fixture()
        with patch.object(s, 'read', side_effect=['cubic', '1', '2', '33554432', '67108864']):
            d['tuning'] = s.tuning(d['tuning_detail'])
        self.assertEqual(d['tuning_detail'], dict(tcp_slow_start_after_idle=1, tcp_mtu_probing=2,
                                                  rmem_max='equal', wmem_max='high'))
        s.validate(d)
        for value in (True, 3, 1, 'bad'):
            d['tuning_detail']['tcp_mtu_probing'] = value
            with self.assertRaises(ValueError):
                s.validate(d)
