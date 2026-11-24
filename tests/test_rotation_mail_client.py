import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
from lib import rotation_mail_client as client


class OutboxTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.when = int(time.time())
        self.generation = '1' * 64
        self.enter_patch(client, 'directory', return_value=self.root)
        self.enter_patch(client.registry, 'render', return_value=b'fixture')
        self.enter_patch(client.registry, 'load', side_effect=lambda: ({}, self.generation))

    def enter_patch(self, obj, name, **kwargs):
        p = patch.object(obj, name, **kwargs)
        mock = p.start()
        self.addCleanup(p.stop)
        return mock

    def add(self, event='test:1'):
        return client.queue_event(event, 'delivery_test', 'Mac', self.when, True)

    def test_unconfigured_or_unreachable_does_not_bind_event_to_retiring_vps(self):
        self.assertTrue(self.add())
        self.assertTrue(self.add())
        self.assertEqual(len(client.records(self.root)), 1)
        exchange = self.enter_patch(client, 'exchange', side_effect=OSError)
        with self.assertRaises(OSError):
            client.flush()
        exchange.side_effect = None
        exchange.return_value = dict(schema=1, status='ready', smtp_ready=False)
        self.assertEqual(client.flush(), 'waiting_for_configuration_or_worker')
        row = client.read(client.records(self.root)[0])
        self.assertIsNone(row['destination'])
        self.assertEqual(client.event_status('test:1'), 'local_pending')

    def test_ambiguous_receipt_never_resubmitted_on_another_host(self):
        self.add()
        ready = dict(schema=1, status='ready', smtp_ready=True)
        exchange = self.enter_patch(client, 'exchange', side_effect=[ready, TimeoutError()])
        with self.assertRaises(TimeoutError):
            client.flush()
        self.assertEqual(client.event_status('test:1'), 'awaiting_reply')
        self.generation = '2' * 64
        exchange.side_effect = [ready]
        self.assertEqual(client.flush(), 'previous_center_receipt_pending')
        self.assertEqual(exchange.call_count, 3)

    def test_real_protocol_restarts_and_reports_transport_acceptance(self):
        import rotation_mail_server as server
        self.add()
        with tempfile.TemporaryDirectory() as srv:
            db = server.open_db(Path(srv))
            try:
                def send(file, action, payload=None):
                    if action == 'status':
                        return dict(schema=1,status='ready',smtp_ready=True)
                    return server.enqueue(db, payload, self.when)
                self.enter_patch(client, 'exchange', side_effect=send)
                self.assertEqual(client.flush(), 'receipts_updated')
                self.assertEqual(client.event_status('test:1'), 'queued')
                self.assertEqual(client.flush(), 'receipts_updated')
                with db:
                    self.assertEqual(db.execute('SELECT count(*) FROM events').fetchone()[0], 1)
                    db.execute("UPDATE events SET state='smtp_accepted'")
                self.assertEqual(client.flush(), 'receipts_updated')
                self.assertEqual(client.event_status('test:1'), 'smtp_accepted')
                self.assertEqual(client.flush(), 'idle')
            finally:
                db.close()

    def test_capacity_preserves_pending_and_protocol_rejects_conflicts(self):
        self.add()
        with patch.object(client, 'CAPACITY', 1):
            self.assertFalse(self.add('test:2'))
        self.assertFalse(client.queue_event('test:1', 'request_failed', 'Mac', self.when, True))
        self.assertEqual(client.event_status('test:2'), 'not_queued')

if __name__ == '__main__':
    unittest.main()
