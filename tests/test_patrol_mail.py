from types import ModuleType
import sys
import unittest
from unittest.mock import Mock, patch

from scripts import patrol
from lib import patrol_state


class PatrolMailTests(unittest.TestCase):
    def setUp(self):
        self.client = ModuleType('lib.rotation_mail_client')
        self.client.queue_event = Mock(return_value=True)
        patched = patch.dict(sys.modules, {'lib.rotation_mail_client': self.client})
        patched.start()
        self.addCleanup(patched.stop)
        self.event = dict(id='0'*32+'-1', host='lab-root', category='request_failed',
                          time=1770000000, test_id=None, notified=False)

    def test_production_and_test_mail_keep_source_time_and_separate_stable_ids(self):
        self.assertTrue(patrol.deliver(self.event))
        self.client.queue_event.assert_called_once_with(self.event['id'], 'request_failed', 'lab-root',
                                                       self.event['time'], test=False)
        self.event.update(test_id='mail-test', host='Mac')
        self.assertTrue(patrol.deliver(self.event))
        self.client.queue_event.assert_called_with('mail-test:'+self.event['id'], 'request_failed', 'Mac',
                                                  self.event['time'], test=True)

    def test_failed_enqueue_stays_pending_and_duplicate_collect_does_not_submit_again(self):
        state = dict(events=[self.event])
        self.client.queue_event.side_effect = [False, True]
        with patch.object(patrol_state, '_save') as save:
            patrol_state.deliver_pending(None, state, patrol.deliver)
            self.assertFalse(self.event['notified'])
            patrol_state.deliver_pending(None, state, patrol.deliver)
            patrol_state.deliver_pending(None, state, patrol.deliver)
            self.assertTrue(self.event['notified'])
            self.assertEqual(self.client.queue_event.call_count, 2)
            save.assert_called_once()


if __name__ == '__main__':
    unittest.main()
