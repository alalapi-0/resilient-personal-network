"""Darwin physical-interface control-plane HTTPS, independent of the VPN and its DNS."""
import http.client
import ipaddress
import re
import secrets
import socket
import ssl
import struct
import subprocess
import time

# Darwin SDK <netinet/in.h>; Python's Darwin socket module may omit the symbol.
IP_BOUND_IF = getattr(socket, 'IP_BOUND_IF', 25)
API_HOST = 'api.vultr.com'


class TransportUnavailable(OSError):
    pass


def require(ok):
    if not ok:
        raise TransportUnavailable('physical_vultr_transport_unavailable')


def command(args):
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=3, check=True).stdout.decode('utf-8')


def network():
    # Only an Ethernet-family macOS hardware port with an IPv4 default is eligible.
    ports = set(re.findall(r'^Device: (en\d+)$', command(['/usr/sbin/networksetup','-listallhardwareports']), re.M))
    routes = command(['/usr/sbin/netstat','-rn','-f','inet'])
    defaults = []
    for row in routes.splitlines():
        fields = row.split()
        if fields and fields[0] == 'default':
            defaults.extend(i for i in fields if i in ports and i not in defaults)
    scoped = command(['/usr/sbin/scutil','--dns']).split('DNS configuration (for scoped queries)',1)
    require(len(scoped)==2)
    choices = []
    for name in defaults:
        for resolver in re.split(r'(?m)^resolver #\d+',scoped[1]):
            if not re.search(r'(?m)^\s*if_index\s*:\s*\d+ \('+re.escape(name)+r'\)\s*$',resolver):
                continue
            addresses=[]
            for value in re.findall(r'(?m)^\s*nameserver\[\d+\]\s*:\s*(\S+)$',resolver):
                try:
                    ip=ipaddress.IPv4Address(value)
                except ValueError:
                    continue
                if not (ip.is_loopback or ip.is_unspecified or ip.is_multicast):
                    addresses.append(str(ip))
            if addresses:
                try:
                    local=ipaddress.IPv4Address(command(['/usr/sbin/ipconfig','getifaddr',name]).strip())
                    require(not(local.is_unspecified or local.is_loopback or local.is_multicast))
                    choices.append((socket.if_nametoindex(name),str(local),addresses))
                except (OSError, ValueError, subprocess.SubprocessError):
                    continue
                break
    require(choices)
    return choices


def bounded(deadline, cap):
    left=deadline-time.monotonic()
    require(left>0)
    return min(left,cap)


def bind_interface(sock, index, local):
    sock.setsockopt(socket.IPPROTO_IP,IP_BOUND_IF,index)
    require(sock.getsockopt(socket.IPPROTO_IP,IP_BOUND_IF)==index)
    sock.bind((local,0))


def dns_name(data, offset):
    """Decode a bounded DNS name, following only backward compression pointers."""
    pos=offset
    next_offset=None
    labels=[]
    for _ in range(128):
        require(0<=pos<len(data))
        size=data[pos]
        if size==0:
            return '.'.join(labels).lower(), next_offset or pos+1
        if size & 192 == 192:
            require(pos+1<len(data))
            pointer=((size&63)<<8)|data[pos+1]
            require(pointer<pos)
            if next_offset is None:
                next_offset=pos+2
            pos=pointer
        else:
            require(0<size<=63 and pos+1+size<=len(data))
            label=data[pos+1:pos+1+size].decode('ascii')
            require(re.fullmatch('[A-Za-z0-9_-]+',label))
            labels.append(label)
            pos+=size+1
    raise TransportUnavailable('dns_name_limit')


def parse_dns(data, tx, host):
    require(12<=len(data)<=4096)
    ident,flags,questions,answers,_,_=struct.unpack_from('!6H',data)
    require(ident==tx and flags&0x8000 and not flags&0x7a0f and questions==1 and 1<=answers<=64)
    question,pos=dns_name(data,12)
    require(question==host and data[pos:pos+4]==b'\x00\x01\x00\x01')
    pos+=4
    records={}
    cname={}
    for _ in range(answers):
        owner,pos=dns_name(data,pos)
        require(pos+10<=len(data))
        typ,cls,_,size=struct.unpack_from('!HHIH',data,pos)
        pos+=10
        require(pos+size<=len(data))
        if cls==1 and typ==1 and size==4:
            ip=ipaddress.IPv4Address(data[pos:pos+4])
            if ip.is_global and not ip.is_multicast:
                records.setdefault(owner,[]).append(str(ip))
        elif cls==1 and typ==5:
            target,end=dns_name(data,pos)
            require(end==pos+size)
            cname[owner]=target
        pos+=size
    name=host
    for _ in range(12):
        if name in records:
            return tuple(dict.fromkeys(records[name]))
        require(name in cname)
        name=cname[name]
    raise TransportUnavailable('dns_alias_limit')


def resolve(index,local,resolvers,deadline):
    q=b''.join(bytes([len(s)])+s.encode('ascii') for s in API_HOST.split('.'))+b'\0\0\1\0\1'
    for server in resolvers[:2]:
        try:
            tx=secrets.randbits(16)
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
                bind_interface(udp,index,local)
                udp.settimeout(bounded(deadline,2))
                udp.connect((server,53))
                udp.send(struct.pack('!6H',tx,0x0100,1,0,0,0)+q)
                return parse_dns(udp.recv(4097),tx,API_HOST)
        except (OSError,ValueError):
            continue
    raise TransportUnavailable('physical_dns_unavailable')


class PhysicalHTTPS(http.client.HTTPSConnection):
    """Choose a TLS connection before http.client sends any HTTP headers or body."""
    def __init__(self, host, timeout=15, *, physical_only=False):
        require(host==API_HOST)
        super().__init__(host,timeout=timeout,context=ssl.create_default_context())
        self.physical_only=physical_only
        self.physical=False

    def connect(self):
        deadline=time.monotonic()+min(self.timeout,8)
        try:
            self.connect_physical(deadline)
            return
        except (OSError,ValueError,subprocess.SubprocessError):
            if self.physical_only:
                raise TransportUnavailable('physical_vultr_tls_unavailable') from None
        # If this Wi-Fi forbids direct cloud API access, a functioning system route
        # can still serve it. Network selection happens before any HTTP request.
        super().connect()

    def connect_physical(self, deadline):
        for index,local,servers in network():
            try:
                ips=resolve(index,local,servers,deadline)
            except (OSError,ValueError):
                continue
            for addr in ips[:3]:
                tcp=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
                try:
                    bind_interface(tcp,index,local)
                    tcp.settimeout(bounded(deadline,3))
                    tcp.connect((addr,self.port))
                    require(tcp.getsockname()[0]==local and tcp.getpeername()[0]==addr)
                    tcp.settimeout(bounded(deadline,4))
                    sock=self._context.wrap_socket(tcp,server_hostname=self.host)
                    try:
                        require(sock.getsockopt(socket.IPPROTO_IP,IP_BOUND_IF)==index)
                        sock.settimeout(self.timeout)
                    except BaseException:
                        sock.close()
                        raise
                    self.sock=sock
                    self.physical=True
                    return
                except (OSError,ValueError):
                    pass
                finally:
                    tcp.close()
        raise TransportUnavailable('physical_vultr_tls_unavailable')


def inspect():
    conn=PhysicalHTTPS(API_HOST,physical_only=True)
    try:
        # A response to this unauthenticated read proves DNS, bound TCP and TLS.
        # No Keychain access or account data is necessary.
        conn.request('GET','/v2/account',headers={'Connection':'close'})
        response=conn.getresponse()
        require(conn.physical and response.status in (401,403))
        return dict(state='physical_tls_verified', credential_sent=False, http=response.status)
    finally:
        conn.close()
