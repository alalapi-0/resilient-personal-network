#!/usr/bin/env python3
"""Private SSH-submitted SQLite outbox. Only the systemd worker reads SMTP settings."""
import contextlib
import datetime
import email.policy
import email.utils
import fcntl
import json
import os
from pathlib import Path
import re
import smtplib
import sqlite3
import ssl
import sys
import time
from email.message import EmailMessage

ROOT = Path('/var/lib/rpn-mail')
CAPACITY = 256
RETENTION = 7 * 86400
MAX_TRIES = 5
KINDS = {
    'node_updated': '代理节点已更新',
    'request_failed': '代理请求失败',
    'egress_mismatch': '代理出口不匹配',
    'proxy_https_failed': '代理 HTTPS 检查失败',
    'proxy_inactive': '代理未运行',
    'delivery_test': '通知通道测试',
    'home_contact_lost': '家庭 Linux 联络中断',
    'home_contact_restored': '家庭 Linux 联络恢复',
}
TERMINAL = ('smtp_accepted', 'delivery_uncertain', 'permanent_failure')


def open_db(root):
    stat = root.lstat()
    if not root.is_dir() or root.is_symlink() or stat.st_uid != os.geteuid() or stat.st_mode & 0o077:
        raise ValueError('private_directory_required')
    db = sqlite3.connect(root / 'outbox.sqlite3', timeout=8)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA synchronous=FULL')
    db.execute('PRAGMA max_page_count=256')
    db.executescript("""
        CREATE TABLE IF NOT EXISTS events (
            id TEXT PRIMARY KEY, kind TEXT NOT NULL, host TEXT NOT NULL, test INTEGER NOT NULL,
            stamp INTEGER NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
            due INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS heartbeat (
            id INTEGER PRIMARY KEY CHECK (id=1), stamp INTEGER NOT NULL, configured INTEGER NOT NULL
        );
    """)
    return db


def validate(req):
    if not isinstance(req, dict) or set(req) != {'schema','events'} or type(req['schema']) is not int or req['schema'] != 1:
        raise ValueError('invalid_schema')
    events = req['events']
    if not isinstance(events, list) or not 1 <= len(events) <= 8:
        raise ValueError('invalid_batch')
    for e in events:
        if (not isinstance(e, dict) or set(e) != {'event_id','kind','host','test','when'}
                or not isinstance(e['event_id'], str) or not re.fullmatch('[a-f0-9]{64}', e['event_id'])
                or e['kind'] not in KINDS or e['host'] not in ('Mac','lab-root','lab-root+Mac')
                or (e['kind'] in ('home_contact_lost', 'home_contact_restored') and e['host'] != 'lab-root')
                or type(e['test']) is not bool or type(e['when']) is not int
                or not 0 < e['when'] < 2**40):
            raise ValueError('invalid_event')
    return events


def enqueue(db, req, now):
    events = validate(req)
    reply = []
    with db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('DELETE FROM events WHERE stamp < ? AND state IN (?,?,?)', (now-RETENTION, *TERMINAL))
        for e in events:
            ident = e['event_id']
            fields = (e['kind'], e['host'], int(e['test']), e['when'])
            row = db.execute('SELECT kind,host,test,stamp,state FROM events WHERE id=?',(ident,)).fetchone()
            if row:
                state = row['state'] if tuple(row)[:4] == fields else 'event_conflict'
            elif not now-RETENTION <= e['when'] <= now+300:
                state = 'expired'
            elif db.execute('SELECT count(*) FROM events').fetchone()[0] >= CAPACITY:
                state = 'queue_full'
            else:
                db.execute('INSERT INTO events (id,kind,host,test,stamp,state,due) VALUES (?,?,?,?,?,?,?)',
                           (ident, *fields, 'queued', now))
                state = 'queued'
            reply.append({'event_id':ident, 'status':'queued' if state == 'submitting' else state})
    return {'schema':1,'events':reply}


def status(db, now):
    with db:
        counts = dict(db.execute('SELECT state,count(*) FROM events GROUP BY state').fetchall())
        worker = db.execute('SELECT stamp,configured FROM heartbeat WHERE id=1').fetchone()
    return dict(schema=1,status='ready',
                smtp_ready=bool(worker and worker[1] and 0 <= now-worker[0] <= 45),
                queued=counts.get('queued',0)+counts.get('submitting',0),
                **{k:counts.get(k,0) for k in TERMINAL})


def credential():
    try:
        with (Path(os.environ['CREDENTIALS_DIRECTORY']) / 'rpn-mail-smtp').open('rb') as source:
            data = source.read(16385)
        if len(data) > 16384:
            return None
        c = json.loads(data)
        if set(c) != {'schema','host','port','security','username','password','sender','recipient'}:
            return None
        if type(c['schema']) is not int or c['schema'] != 1 or type(c['port']) is not int or not 1 <= c['port'] <= 65535:
            return None
        if c['security'] not in ('tls','starttls'):
            return None
        for key in ('host','username','password','sender','recipient'):
            if not isinstance(c[key],str) or not 1 <= len(c[key]) <= 2048 or not c[key].isprintable():
                return None
        for key in ('sender','recipient'):
            if not re.fullmatch(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+@[A-Za-z0-9.-]+", c[key]):
                return None
        return c
    except (ValueError, OSError, TypeError, KeyError):
        return None


def message(c, row):
    m = EmailMessage(policy=email.policy.SMTP)
    m['From'] = c['sender']
    m['To'] = c['recipient']
    m['Subject'] = ('【巡检测试】' if row['test'] else '【网络巡检】') + KINDS[row['kind']]
    m['Message-ID'] = '<' + row['id'] + '@rpn.invalid>'
    date = datetime.datetime.fromtimestamp(row['stamp'], datetime.timezone.utc)
    m['Date'] = email.utils.format_datetime(date)
    m.set_content(f"{KINDS[row['kind']]}\n来源：{row['host']}\n时间：{date.isoformat()}\n事件：{row['id']}\n")
    return m.as_bytes()


def check(reply):
    code, _ = reply
    if not 200 <= code < 300:
        raise smtplib.SMTPResponseException(code,b'')


def send_one(db, row, c):
    """Durably mark ambiguous transmission before DATA; never retry an unknown result."""
    body = message(c, row)
    submitting = False
    client = None
    try:
        ctx = ssl.create_default_context()
        if c['security'] == 'tls':
            client = smtplib.SMTP_SSL(c['host'], c['port'], timeout=6, context=ctx)
        else:
            client = smtplib.SMTP(c['host'], c['port'], timeout=6)
            check(client.ehlo())
            client.starttls(context=ctx)
        check(client.ehlo())
        client.login(c['username'], c['password'])
        check(client.mail(c['sender']))
        check(client.rcpt(c['recipient']))
        with db:
            db.execute("UPDATE events SET state='submitting' WHERE id=?",(row['id'],))
        submitting = True
        check(client.data(body))
        return 'smtp_accepted'
    except smtplib.SMTPResponseException as exc:
        return 'queued' if 400 <= exc.smtp_code < 500 else 'permanent_failure'
    except (ssl.SSLCertVerificationError, smtplib.SMTPNotSupportedError, UnicodeError):
        return 'permanent_failure'
    except (OSError, smtplib.SMTPException):
        return 'delivery_uncertain' if submitting else 'queued'
    finally:
        if client is not None:
            with contextlib.suppress(OSError,smtplib.SMTPException):
                client.close()


def tick(db, c, now):
    with db:
        db.execute('INSERT OR REPLACE INTO heartbeat VALUES(1,?,?)',(now, int(c is not None)))
        db.execute("UPDATE events SET state='delivery_uncertain' WHERE state='submitting'")
        # A pre-DATA crash may consume an attempt, but may not exceed the delivery budget.
        db.execute("UPDATE events SET state='permanent_failure' WHERE state='queued' AND attempts >= ?", (MAX_TRIES,))
        row = db.execute("SELECT * FROM events WHERE state='queued' AND due<=? ORDER BY due, rowid LIMIT 1",(now,)).fetchone()
        if not c or not row:
            return False
        tries = row['attempts']+1
        db.execute('UPDATE events SET attempts=?,due=? WHERE id=?',
                   (tries, now+min(3600,60*4**(tries-1)),row['id']))
    result = send_one(db,row,c)
    if result == 'queued' and tries >= MAX_TRIES:
        result = 'permanent_failure'
    with db:
        db.execute('UPDATE events SET state=? WHERE id=?',(result,row['id']))
    return True


def main(args):
    os.umask(0o077)
    if args not in (['status'],['enqueue'],['worker']):
        return 2
    with contextlib.closing(open_db(ROOT)) as db:
        if args == ['worker']:
            with (ROOT / '.worker.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                while True:
                    progress = tick(db, credential(), int(time.time()))
                    if not progress:
                        time.sleep(15)
        elif args == ['status']:
            print(json.dumps(status(db, int(time.time()))))
        else:
            raw = sys.stdin.buffer.read(8193)
            if len(raw) > 8192:
                raise ValueError('oversize')
            print(json.dumps(enqueue(db,json.loads(raw),int(time.time()))))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception:
        print('{"schema":1,"status":"unavailable"}')
        sys.exit(1)
