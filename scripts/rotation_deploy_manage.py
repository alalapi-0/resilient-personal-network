"""Run at most one bounded management migration per order across maintenance scheduler ticks."""
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

SCRIPTS=Path(__file__).resolve().parent
sys.path.insert(0,str(SCRIPTS))
from lib import vps_registry as reg


def result(folder, gen):
    fd=os.open(folder/'management.lock',os.O_NOFOLLOW|os.O_NONBLOCK|os.O_RDWR|os.O_CREAT,0o600)
    try:
        meta=os.fstat(fd)
        if not (stat.S_ISREG(meta.st_mode) and stat.S_IMODE(meta.st_mode)==0o600 and
                meta.st_uid==os.getuid() and meta.st_nlink==1):raise ValueError('invalid_worker_lock')
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return 'pending'
        dest=folder/'management-result.json'
        if dest.exists():
            saved=json.loads(reg.read_public(dest))
            if saved.get('generation')!=gen:raise ValueError('wrong_worker_generation')
            if saved['status']=='verified':
                entry,_=reg.load()
                candidate=json.loads(reg.read_public(folder/'candidate.json'))
                if entry['endpoint']!=candidate['ipv4'] or entry['known_hosts_file']!=str(folder/'known_hosts'):
                    raise ValueError('management_projection_drift')
                return 'verified'
            if int(time.time())-saved['finished']<60:return 'pending'
        subprocess.Popen(['/usr/bin/python3','-I','-B',str(Path(__file__).resolve()),gen,str(fd)],
                         stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                         pass_fds=(fd,),start_new_session=True)
        return 'pending'
    finally:
        os.close(fd)


def worker(gen,fd):
    from rotation_deploy import current
    from rotation_deploy_trust import generation
    if not re.fullmatch('[a-f0-9]{64}',gen) or fd<3:raise ValueError()
    root=reg.root_directory(reg.default_root())
    folder=reg.root_directory(root/'rotation-deploy'/gen)
    meta=os.fstat(fd); path=(folder/'management.lock').lstat()
    if (meta.st_dev,meta.st_ino)!=(path.st_dev,path.st_ino):raise ValueError()
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    receipt=current(root)
    if generation(receipt['order_tag'])!=gen or not receipt['maintenance']['incident_id']:raise ValueError()
    command=['/usr/bin/python3','-I','-B',str(SCRIPTS/'rotation_management.py'),'adopt',
             '--candidate',str(folder/'candidate.json'),'--known-hosts',str(folder/'known_hosts')]
    status='blocked'
    with subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,start_new_session=True) as proc:
        try:
            out,_=proc.communicate(timeout=1550)
            report=json.loads(out) if proc.returncode==0 and len(out)<8192 else {}
            if report.get('status')=='verified' and report.get('route')=='physical-direct':status='verified'
        except subprocess.TimeoutExpired:
            # This is the session we created, including the SSH/client workers.
            # Remote transaction guards keep their independent rollback deadlines.
            try:os.killpg(proc.pid,signal.SIGTERM)
            except ProcessLookupError:pass
            try:proc.communicate(timeout=6)
            except subprocess.TimeoutExpired:
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                proc.communicate(timeout=3)
    latest=current(root)
    if (latest['order_tag'],latest['instance_id'],latest['maintenance']['incident_id'])!=(
            receipt['order_tag'],receipt['instance_id'],receipt['maintenance']['incident_id']):raise ValueError()
    reg.replace(folder,'management-result.json',reg.encode(dict(generation=gen,status=status,finished=int(time.time()))))


if __name__=='__main__':
    try:worker(sys.argv[1],int(sys.argv[2]))
    except Exception:sys.exit(1)
