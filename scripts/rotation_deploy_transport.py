"""Open a candidate's SSH transport independently of a failed macOS system proxy."""
import array
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import os
from pathlib import Path
import select
import shlex
import socket
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from lib import rotation_cloud_network as physical


def destination(address,port):
    address=ipaddress.IPv4Address(address)
    if not address.is_global or address.is_multicast or not 1<=int(port)<=65535:
        raise ValueError('invalid_candidate_destination')
    return str(address),int(port)


def connect(address,port):
    dest=destination(address,port)
    deadline=time.monotonic()+5
    try:
        for index,local,_ in physical.network():
            stream=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
            try:
                physical.bind_interface(stream,index,local)
                stream.settimeout(physical.bounded(deadline,3))
                stream.connect(dest)
                physical.require(stream.getsockopt(socket.IPPROTO_IP,physical.IP_BOUND_IF)==index and
                                 stream.getsockname()[0]==local)
                stream.setblocking(True)
                return stream,'physical'
            except (OSError,ValueError):
                stream.close()
    except (OSError,ValueError,subprocess.SubprocessError):
        pass
    # A site may allow only its existing routed path. Remote identity checks
    # are identical for both transports.
    stream=socket.create_connection(dest,timeout=4)
    stream.setblocking(True)
    return stream,'system'


def ssh_options(address,port):
    if sys.platform!='darwin':return []
    addr,port=destination(address,port)
    command=shlex.join(['/usr/bin/python3','-I','-B',str(Path(__file__).resolve()),addr,str(port)])
    return ['-o','ProxyUseFdpass=yes','-o','ProxyCommand='+command]


def relay(accept,upstream):
    # ssh-keyscan has no ProxyCommand option. The brief, single-connection
    # loopback socket forwards only its unauthenticated host-key handshake.
    with accept.accept()[0] as local:
        streams=[local,upstream]
        end=time.monotonic()+6
        while time.monotonic()<end:
            readable,_,_=select.select(streams,[],[],max(0,end-time.monotonic()))
            for source in readable:
                data=source.recv(65536)
                if not data:return
                (upstream if source is local else local).sendall(data)


def scan_host(address,port,env):
    dest=destination(address,port)
    cmd=['/usr/bin/ssh-keyscan','-T','5','-t','ed25519','-p']
    if sys.platform!='darwin':
        return subprocess.run(cmd+[str(port),address],capture_output=True,env=env,timeout=10).stdout
    upstream,_=connect(*dest)
    with upstream,socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
        listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(6)
        local_port=listener.getsockname()[1]
        with ThreadPoolExecutor(max_workers=1) as pool:
            job=pool.submit(relay,listener,upstream)
            raw=subprocess.run(cmd+[str(local_port),'127.0.0.1'],capture_output=True,env=env,timeout=8).stdout
            job.result(timeout=7)
    prefix=('[127.0.0.1]:'+str(local_port)+' ').encode()
    canonical=(address if port==22 else '['+address+']:'+str(port)).encode()
    records=[canonical+b' '+line[len(prefix):] for line in raw.splitlines() if line.startswith(prefix)]
    if len(records)!=1:raise ValueError('candidate_scan_unavailable')
    return records[0]+b'\n'


if __name__=='__main__':
    try:
        stream,_=connect(sys.argv[1],int(sys.argv[2]))
        with stream,socket.socket(fileno=os.dup(1)) as parent:
            parent.sendmsg([b'\0'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[stream.fileno()]))])
    except Exception:
        sys.exit(1)
