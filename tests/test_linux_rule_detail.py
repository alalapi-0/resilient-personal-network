"""Synthetic-only checks; never load a native registration or credential."""
import ast
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'scripts/lib/linux_node_runtime.py'
spec = importlib.util.spec_from_file_location('rpn_rule_detail_fixture', SOURCE)
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)


class RuleDetailTests(unittest.TestCase):
    def test_nested_causes_have_fixed_public_observations(self):
        cases = [
            (b'lookup fixture.invalid: no such host', 'RULESET_DNS'),
            (b'lookup fixture.invalid on 127.0.0.1:53: server misbehaving', 'RULESET_DNS'),
            (b'x509: certificate signed by unknown authority', 'RULESET_TLS'),
            (b'net/http: TLS handshake timeout', 'RULESET_TLS'),
            (b'bad status: 503', 'RULESET_HTTP'),
            (b'unsupported version: 255', 'RULESET_FORMAT'),
            (b'network is unreachable', 'RULESET_NETWORK_UNREACHABLE'),
            (b'context deadline exceeded', 'RULESET_TIMEOUT'),
            (b'dial tcp: connect: connection refused', 'RULESET_CONNECTION_REFUSED'),
            (b'Get "https://fixture.invalid/public.srs": EOF', 'RULESET_CONNECTION_CLOSED'),
        ]
        for reason, expected in cases:
            with self.subTest(expected=expected):
                raw = b'FATAL initialize rule-set fixture: ' + reason + b'\n'
                self.assertEqual(runtime.error_category(raw), 'RUNTIME_RULESET')
                self.assertEqual(runtime.rule_set_detail(raw), expected)

    def test_url_words_are_not_error_causes(self):
        for url in (b'https://fixture.invalid/no%20such%20host/bad%20status',
                    b'https://fixture.invalid/lookup fixture:/bad status/unsupported version'):
            raw = b'FATAL initialize rule-set fixture: GET "' + url + b'": opaque-failure\n'
            self.assertEqual(runtime.rule_set_detail(raw), 'RULESET_UNCLASSIFIED')

    def test_no_other_coarse_category_or_unterminated_line_is_reclassified(self):
        self.assertIsNone(runtime.rule_set_detail(b'FATAL generic i/o timeout\n'))
        self.assertIsNone(runtime.rule_set_detail(b'FATAL rule-set fixture: permission denied\n'))
        self.assertEqual(runtime.rule_set_detail(b'FATAL rule-set fixture: lookup fixture: no such host'),
                         'RULESET_UNCLASSIFIED')

    def test_full_tail_first_fragment_cannot_fabricate_a_complete_error(self):
        line = b'FATAL rule-set fixture: lookup fixture: no such host\n'
        raw = b'x' * (8192 - len(line)) + line
        self.assertEqual(len(raw), 8192)
        self.assertEqual(runtime.rule_set_detail(raw), 'RULESET_UNCLASSIFIED')

    def test_overlong_fragment_then_real_line_recovers(self):
        fatal = b'FATAL rule-set fixture: lookup fixture: no such host\n'
        tail = (b'x' * 9216 + b'\n' + fatal)[-8192:]
        self.assertEqual(runtime.rule_set_detail(tail), 'RULESET_DNS')

    def test_binary_and_oversize_data_are_never_echoed(self):
        self.assertIsNone(runtime.rule_set_detail(b'x' * 8193))
        self.assertEqual(runtime.rule_set_detail(b'FATAL rule-set fixture: \xff\x00private-fixture\n'),
                         'RULESET_UNCLASSIFIED')

    def test_ANSI_prefix_and_native_LF_are_supported(self):
        self.assertEqual(runtime.rule_set_detail(
            b'\x1b[31mFATAL\x1b[0m rule-set fixture: context deadline exceeded\n'), 'RULESET_TIMEOUT')

    def test_all_other_original_program_AST_is_identical(self):
        tree = ast.parse(SOURCE.read_bytes())
        extra = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'rule_set_detail']
        self.assertEqual(len(extra), 1)
        tree.body.remove(extra[0])
        serve = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'serve')
        point = next(n for n in ast.walk(serve) if isinstance(n, ast.If)
                     and isinstance(n.test, ast.Name) and n.test.id == 'code')
        allowed = ast.parse("detail = rule_set_detail(bytes(tail))\n"
                            "if detail is not None:\n"
                            "    print('NETWORK_DETAIL:' + detail, file=sys.stderr)\n").body
        self.assertEqual(len(point.body), 3)
        self.assertEqual(ast.dump(point.body[0]), ast.dump(allowed[0]))
        self.assertEqual(ast.dump(point.body[1]), ast.dump(allowed[1]))
        del point.body[:2]
        actual = hashlib.sha256(ast.dump(tree, include_attributes=False).encode()).hexdigest()
        self.assertEqual(actual, 'b4bb09e34006fe2775f56f9d7605cd7f1d7ee2db3ea5739c304e716911b09ce8')


class Sink:
    def __init__(self):
        self.data = bytearray()
        self.closed = False

    def write(self, value):
        self.data.extend(value)
        return len(value)

    def close(self):
        self.closed = True


class FakeChild:
    def __init__(self, raw, code):
        self.stdin = Sink()
        self.stderr = io.BytesIO(raw)
        self.code = code

    def wait(self, timeout=None):
        return self.code

    def poll(self):
        return self.code

    def terminate(self):
        raise AssertionError('exited fixture must not be terminated')


class OriginalExitContractTests(unittest.TestCase):
    def invoke(self, raw, code):
        child = FakeChild(raw, code)
        registration = dict(schema='rpn.linux-node.v1', username='fixture', profile='fixture',
                            bootstrap_sha256='a' * 64, binary_sha256='b' * 64, config_sha256='c' * 64)
        output = io.StringIO()
        with mock.patch.object(runtime.os, 'geteuid', return_value=0), \
                mock.patch.object(runtime.resource, 'setrlimit'), \
                mock.patch.object(runtime, 'protected', return_value=json.dumps(registration).encode()), \
                mock.patch.object(runtime, 'check', return_value=b'{"fixture":"not-a-credential"}\n'), \
                mock.patch.object(runtime.subprocess, 'Popen', return_value=child) as spawn, \
                mock.patch.object(runtime.signal, 'signal'), \
                contextlib.redirect_stderr(output):
            result = runtime.main(['run'])
        self.assertEqual(spawn.call_count, 1)
        self.assertTrue(child.stdin.closed)
        self.assertEqual(bytes(child.stdin.data), b'{"fixture":"not-a-credential"}\n')
        return result, output.getvalue()

    def test_actual_failure_exit_and_final_original_line_preserved(self):
        raw = b'FATAL rule-set fixture: lookup fixture: no such host; PRIVATE_FIXTURE_MARKER\n'
        code, text = self.invoke(raw, 1)
        self.assertEqual(code, 78)
        self.assertEqual(text, 'NETWORK_DETAIL:RULESET_DNS\nNETWORK_ERROR:RUNTIME_RULESET\n')
        self.assertNotIn('PRIVATE_FIXTURE_MARKER', text)

    def test_other_error_and_success_have_no_new_line(self):
        self.assertEqual(self.invoke(b'FATAL generic i/o timeout\n', 1),
                         (78, 'NETWORK_ERROR:RUNTIME_TIMEOUT\n'))
        self.assertEqual(self.invoke(b'FATAL rule-set fixture: no such host\n', 0), (0, ''))

    def test_reader_chunks_do_not_lose_real_line_after_overlong_input(self):
        raw = b'x' * 9216 + b'\nFATAL rule-set fixture: context deadline exceeded\n'
        self.assertEqual(self.invoke(raw, 1),
                         (78, 'NETWORK_DETAIL:RULESET_TIMEOUT\nNETWORK_ERROR:RUNTIME_RULESET\n'))


if __name__ == '__main__':
    unittest.main()
