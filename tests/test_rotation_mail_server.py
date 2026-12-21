import json
import os
from pathlib import Path
import smtplib
import socket
import ssl
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import rotation_mail_server as mail


class MailTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = mail.open_db(Path(self.temp.name))
        self.addCleanup(self.db.close)
        self.now = 2000000000
        self.e = dict(kind='delivery_test',event_id='a'*64,host='lab-root',test=True,when=self.now)
        self.c = dict(schema=1,host='smtp.invalid',port=465,security='tls',username='user',
                      password='placeholder',sender='fixture@example.invalid',recipient='test@example.invalid')
        self.client = MagicMock()
        for command in ('ehlo','mail','rcpt','data'):
            getattr(self.client,command).return_value = (250,b'accepted')
        self.smtp = self.enter(patch.object(smtplib,'SMTP_SSL', return_value=self.client))

    def enter(self, ctx):
        ret = ctx.__enter__()
        self.addCleanup(ctx.__exit__, None, None, None)
        return ret

    def submit(self, **values):
        return mail.enqueue(self.db,dict(schema=1,events=[dict(self.e,**values)]),self.now)['events'][0]['status']

    def run_worker(self):
        return mail.tick(self.db,self.c,self.now)

    def test_deduplicated_after_smtp_acceptance(self):
        self.assertEqual(self.submit(), 'queued')
        self.assertTrue(self.run_worker())
        self.assertEqual(self.submit(),'smtp_accepted')
        self.assertFalse(self.run_worker())
        self.client.data.assert_called_once()
        payload = self.client.data.call_args.args[0]
        self.assertIn(self.e['event_id'].encode(),payload)
        self.assertNotIn(self.c['password'].encode(),payload)
        self.assertEqual(self.submit(host='Mac'),'event_conflict')

    def test_disconnect_after_data_and_worker_restart(self):
        self.submit()
        self.client.data.side_effect = socket.timeout()
        self.run_worker()
        self.assertEqual(self.submit(),'delivery_uncertain')
        with self.db:
            self.db.execute("UPDATE events SET state='submitting'")
        self.assertFalse(self.run_worker())
        self.assertEqual(self.submit(),'delivery_uncertain')
        self.client.data.assert_called_once()

    def test_explicit_transient_and_maximum_attempts(self):
        self.submit()
        self.client.data.return_value = (429, b'bounded')
        for _ in range(mail.MAX_TRIES):
            self.assertTrue(self.run_worker())
            self.assertFalse(self.run_worker())
            self.now += 4000
        self.assertEqual(self.submit(),'permanent_failure')
        self.assertEqual(self.client.data.call_count,mail.MAX_TRIES)

    def test_tls_and_permanent_rejection(self):
        self.submit()
        self.c.update(security='starttls',port=587)
        with patch.object(smtplib,'SMTP',return_value=self.client):
            self.client.starttls.side_effect = ssl.SSLCertVerificationError()
            self.run_worker()
        self.client.login.assert_not_called()
        self.client.data.assert_not_called()
        self.assertEqual(self.submit(),'permanent_failure')

    def test_undelivered_pre_data_disconnect_is_retryable(self):
        self.submit()
        self.client.rcpt.side_effect = smtplib.SMTPServerDisconnected()
        self.run_worker()
        self.assertEqual(self.submit(),'queued')
        self.assertFalse(self.run_worker())
        self.client.data.assert_not_called()

    def test_credentials_and_heartbeat(self):
        cred = Path(self.temp.name) / 'rpn-mail-smtp'
        with patch.dict(os.environ,dict(CREDENTIALS_DIRECTORY=self.temp.name)):
            self.assertIsNone(mail.credential())
            cred.write_text(json.dumps(self.c))
            self.assertEqual(mail.credential(),self.c)
            cred.write_text(json.dumps(dict(self.c, sender='malformed\r\nsubject')))
            self.assertIsNone(mail.credential())
        self.submit()
        self.assertFalse(mail.tick(self.db,None,self.now))
        self.assertFalse(mail.status(self.db,self.now)['smtp_ready'])
        self.run_worker()
        self.assertTrue(mail.status(self.db,self.now)['smtp_ready'])
        self.assertFalse(mail.status(self.db,self.now+46)['smtp_ready'])

    def test_storage_cap_and_retention(self):
        with patch.object(mail,'CAPACITY',1):
            self.assertEqual(self.submit(),'queued')
            self.assertEqual(self.submit(event_id='b'*64),'queue_full')
            self.run_worker()
            self.now += mail.RETENTION+1
            self.assertEqual(self.submit(),'expired')
            self.assertEqual(self.submit(event_id='b'*64,when=self.now),'queued')

    def test_home_contact_event_waits_for_credentials(self):
        for index,kind in enumerate(('home_contact_lost','home_contact_restored')):
            self.assertEqual(self.submit(kind=kind,event_id=f'{index:064x}'), 'queued')
        self.assertFalse(mail.tick(self.db,None,self.now))
        self.assertEqual(mail.status(self.db,self.now)['queued'],2)
        with self.assertRaises(ValueError):
            self.submit(kind='home_contact_lost',host='Mac')

    def test_batch_validation_precedes_mutation(self):
        with self.assertRaises(ValueError):
            mail.enqueue(self.db,dict(schema=1,events=[self.e,dict(self.e,secret='x')]),self.now)
        self.assertEqual(mail.status(self.db,self.now)['queued'],0)


if __name__ == '__main__':
    unittest.main()
