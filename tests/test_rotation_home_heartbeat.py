import sys
import unittest
import json
import tempfile
import types
from unittest import mock
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from rotation_home_heartbeat import advance
import rotation_home_heartbeat as hb
import rotation_mail_server as mail


class HomeContact(unittest.TestCase):
    def test_first_contact_arms_and_recheck_deduplicates(self):
        genesis=10_000
        def step(state,stamp,now):return advance(state,stamp,now,'abc')
        s=step(None,0,genesis)
        s=step(s,0,genesis+2000)
        self.assertEqual(s['miss'],0)
        s=step(s,genesis,genesis+899)
        self.assertFalse(s['pending'])
        s=step(s,genesis,genesis+901)
        self.assertTrue(s['miss'])
        self.assertFalse(s['pending'])
        s=step(s,genesis,genesis+956)
        s=step(s,genesis,genesis+1020)
        self.assertEqual([e['kind'] for e in s['pending']],['home_contact_lost'])
        s=step(s,genesis+1025,genesis+1026)
        s=step(s,genesis+1080,genesis+1081)
        self.assertEqual([e['kind'] for e in s['pending']],['home_contact_lost','home_contact_restored'])
        self.assertEqual(len({e['event_id'] for e in s['pending']}),2)

    def test_same_second_recovery_and_queue_retry(self):
        stale = 100
        state = advance(None, stale, 1100, 'abc')
        lost = advance(state, stale, 1160, 'abc')
        for now in [1220,1280,1340]:
            self.assertEqual(advance(lost, stale, now, 'abc'), lost)
        recovered = advance(lost,1160,1340,'abc')
        self.assertEqual(recovered['lost'],0)
        self.assertEqual([e['kind'] for e in recovered['pending']],
                         ['home_contact_lost','home_contact_restored'])

    def test_one_miss_recovers_silently_and_rejects_other_generation(self):
        s=advance(None,100,1001,'abc')
        s=advance(s,1002,1003,'abc')
        self.assertFalse(s['pending'])
        with self.assertRaises(ValueError):
            advance(s,1004,1005,'other')

    def test_real_queue_dedup_after_interrupted_ack(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            ledger=root/'ledger'
            db=mail.open_db(root)
            self.addCleanup(db.close)
            def submit(command,input,**kwargs):
                reply=mail.enqueue(db,json.loads(input),1400)
                if drop_ack[0]:
                    drop_ack[0]=False
                    raise TimeoutError()
                return types.SimpleNamespace(stdout=json.dumps(reply).encode())
            drop_ack=[True]
            with mock.patch.object(hb,'LEDGER',ledger), mock.patch.object(hb,'generation',return_value='gen'), \
                    mock.patch.object(hb,'read_stamp',side_effect=[100,100,100,1290]), \
                    mock.patch.object(hb.time,'time',side_effect=[1100,1160,1220,1300]), \
                    mock.patch.object(hb.subprocess,'run',side_effect=submit):
                hb.check()
                with self.assertRaises(TimeoutError):
                    hb.check()
                hb.check()
                hb.check()
            self.assertEqual(json.loads(ledger.read_bytes())['pending'],[])
            self.assertEqual(db.execute('SELECT kind,state FROM events ORDER BY rowid').fetchall()[0]['state'],'queued')
            kinds=[row['kind'] for row in db.execute('SELECT kind FROM events ORDER BY rowid')]
            self.assertEqual(kinds,['home_contact_lost','home_contact_restored'])
