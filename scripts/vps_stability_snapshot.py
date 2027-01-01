"""Read-only host sample. Run standalone via python3 -I -B -, never log raw diagnostics."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import statistics
import subprocess
import sys
import time

ENV = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C'}
TARGETS = ('https://api.openai.com/v1/models', 'https://chatgpt.com/')
TIMES = ('dns_ms', 'connect_ms', 'tls_ms', 'first_byte_ms', 'total_ms')
COUNTERS = ('OutSegs', 'RetransSegs', 'ActiveOpens', 'PassiveOpens', 'AttemptFails',
            'EstabResets', 'ListenOverflows', 'ListenDrops')
KNOBS = {'tcp_slow_start_after_idle': 0, 'tcp_mtu_probing': 1,
         'rmem_max': 33554432, 'wmem_max': 33554432}
CORES = ('xray', 'sing-box')
CONGESTION = ('bbr', 'cubic', 'reno', 'other', None)
HTTP_STATES = ('response', 'timeout', 'dns', 'connect', 'tls', 'failed', 'not_tested')
INBOUND = ('established', 'rtt_samples', 'rtt_median_ms', 'retransmitted',
           'retrans_inflight', 'surviving', 'survivor_retrans_delta')


def validate(d):
    """Accept only complete v1/v2 schemas, including explicit unavailable measurements."""
    def require(ok):
        if not ok:
            raise ValueError('invalid VPS snapshot')

    def number(n, maximum=2**63 - 1):
        return n is None or (type(n) is int and 0 <= n <= maximum)

    def flag(b):
        return b is None or type(b) is bool

    def fields(obj, keys):
        require(type(obj) is dict and set(obj) == set(keys))

    require(type(d) is dict and type(d.get('schema')) is int and d['schema'] in (1, 2))
    extra = ('inbound', 'tuning_detail') if d['schema'] == 2 else ()
    fields(d, ('schema', 'elapsed_ms', 'proxy', 'ssh', 'core', 'host', 'tcp', 'tuning',
               'openai', 'chatgpt', *extra))
    require(type(d['elapsed_ms']) is int and 8000 <= d['elapsed_ms'] <= 12000)
    for name in ('proxy', 'ssh'):
        row = d[name]
        fields(row, ('active', 'listening', 'restarts', 'uptime_s'))
        require(flag(row['active']) and flag(row['listening']))
        require(number(row['restarts']) and number(row['uptime_s']))
    core = d['core']
    fields(core, ('kind', 'version', 'config_check'))
    require(core['kind'] in (*CORES, 'unknown') and core['config_check'] == 'not_tested')
    v = core['version']
    require(v is None or (core['kind'] in CORES and type(v) is str
                          and re.fullmatch(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}', v)))
    fields(d['host'], ('cpu_busy_pct', 'memory_available_pct', 'cpu_psi10_pct', 'memory_psi10_pct'))
    require(all(number(n, 100) for n in d['host'].values()))
    fields(d['tcp'], (*COUNTERS, 'established_start', 'established_end'))
    require(all(number(n) for n in d['tcp'].values()))
    fields(d['tuning'], (*KNOBS, 'congestion'))
    require(d['tuning']['congestion'] in CONGESTION and all(flag(d['tuning'][k]) for k in KNOBS))
    if extra:
        fields(d['tuning_detail'], KNOBS)
        for key, target in KNOBS.items():
            value = d['tuning_detail'][key]
            if key.startswith('tcp_'):
                require(number(value, 2 if key == 'tcp_mtu_probing' else 1))
                matches = value == target
            else:
                require(value in (None, 'low', 'equal', 'high'))
                matches = value == 'equal'
            require(d['tuning'][key] is (None if value is None else matches))
        row = d['inbound']
        fields(row, INBOUND)
        require(all(number(v) for v in row.values()))
        count = row['established']
        if count is None:
            require(all(v is None for v in row.values()))
        else:
            for key in ('rtt_samples', 'retransmitted', 'retrans_inflight', 'surviving'):
                require(row[key] is None or row[key] <= count)
            require(bool(row['rtt_samples']) == (row['rtt_median_ms'] is not None))
            require(bool(row['surviving']) or row['survivor_retrans_delta'] is None)
    for name in ('openai', 'chatgpt'):
        r = d[name]
        fields(r, ('status', 'http', *TIMES))
        require(r['status'] in HTTP_STATES)
        if r['status'] == 'response':
            require(type(r['http']) is int and 100 <= r['http'] <= 599)
            require(all(type(r[k]) is int and number(r[k], 10000) for k in TIMES))
        else:
            require(r['http'] is None and all(r[k] is None for k in TIMES))
    return d


def command(args, timeout=1.5):
    return subprocess.run(args, capture_output=True, stdin=subprocess.DEVNULL,
                          env=ENV, timeout=timeout, check=False)


def https(url):
    missing = dict.fromkeys(('http', *TIMES))
    fmt = '%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}'
    try:
        r = command(['/usr/bin/curl', '-q', '--silent', '--noproxy', '*', '--proto', '=https',
                     '--connect-timeout', '4', '--max-time', '7', '--max-filesize', '2097152',
                     '--output', '/dev/null', '--write-out', fmt, url], timeout=8)
        if r.returncode:
            state = {6: 'dns', 7: 'connect', 28: 'timeout', 35: 'tls', 60: 'tls'}
            return dict(missing, status=state.get(r.returncode, 'failed'))
        code, *times = r.stdout.split()
        if len(times) == 5 and 100 <= int(code) <= 599:
            return dict(zip(TIMES, (round(float(t) * 1000) for t in times)),
                        status='response', http=int(code))
    except subprocess.TimeoutExpired:
        return dict(missing, status='timeout')
    except (OSError, ValueError, OverflowError):
        pass
    return dict(missing, status='not_tested')


def read(path):
    try:
        return Path(path).read_text().strip()
    except (OSError, UnicodeError):
        return ''


def kernel():
    tcp = {}
    for path, tag in (('/proc/net/snmp', 'Tcp:'), ('/proc/net/netstat', 'TcpExt:')):
        rows = [r.split() for r in read(path).splitlines() if r.startswith(tag)]
        if len(rows) == 2 and len(rows[0]) == len(rows[1]):
            tcp.update({k: int(v) for k, v in zip(*rows) if v.isdigit()})
    values = read('/proc/stat').split('\n', 1)[0].split()[1:9]
    cpu = None
    if len(values) == 8 and all(v.isdigit() for v in values):
        cpu = (sum(map(int, values)), int(values[3]) + int(values[4]))
    return tcp, cpu


def metrics(before, after):
    a, c0 = before
    b, c1 = after
    delta = {k: b[k]-a[k] if k in a and k in b and b[k] >= a[k] else None for k in COUNTERS}
    delta.update(established_start=a.get('CurrEstab'), established_end=b.get('CurrEstab'))
    busy = None
    if c0 and c1 and c1[0] > c0[0] and 0 <= c1[1]-c0[1] <= c1[0]-c0[0]:
        busy = round(100*(1-(c1[1]-c0[1])/(c1[0]-c0[0])))
    mem = dict(re.findall(r'^(MemTotal|MemAvailable):\s+(\d+)', read('/proc/meminfo'), re.M))
    avail = None
    if int(mem.get('MemTotal', 0)) and 'MemAvailable' in mem:
        avail = round(100*int(mem['MemAvailable'])/int(mem['MemTotal']))

    def pressure(name):
        match = re.search(r'^some avg10=([0-9.]+)', read('/proc/pressure/'+name), re.M)
        return round(float(match[1])) if match else None

    return delta, dict(cpu_busy_pct=busy, memory_available_pct=avail,
                       cpu_psi10_pct=pressure('cpu'), memory_psi10_pct=pressure('memory'))


def tuning(detail=None):
    net = '/proc/sys/net/'
    algo = read(net+'ipv4/tcp_congestion_control') or None
    result = {'congestion': algo if algo in CONGESTION else 'other'}
    for key, target in KNOBS.items():
        value = read(net+('ipv4/' if key.startswith('tcp_') else 'core/')+key)
        n = int(value) if value.isdigit() else None
        if key.startswith('tcp_') and n not in range(3 if key == 'tcp_mtu_probing' else 2):
            n = None
        result[key] = n == target if n is not None else None
        if detail is not None:
            detail[key] = n if n is None or key.startswith('tcp_') else (
                'low' if n < target else 'high' if n > target else 'equal')
    return result


def core(pid):
    result = dict(kind='unknown', version=None, config_check='not_tested')
    if not pid:
        return result
    # Match the running executable itself to the protected, install-time hash.
    # Never run the daemon or re-open its private systemd credential as root.
    try:
        exe = Path('/proc')/str(pid)/'exe'
        binary = Path(os.readlink(exe))
        if binary.parent != Path('/usr/local/lib/resilient-personal-network') or binary.name not in CORES:
            return result
        result['kind'] = binary.name
        receipt = Path('/var/lib/resilient-personal-network/secure-install.json')
        for path in (receipt, binary):
            meta = path.lstat()
            if not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
                return result
        if receipt.stat().st_size > 65536 or not binary.samefile(exe):
            return result
        state = json.loads(receipt.read_bytes())
        if state.get('active_backend', 'xray') != binary.name:
            return result
        prefix = 'active_' if binary.name == 'sing-box' else ''
        version = state['active_backend_version' if prefix else 'version'].removeprefix('v')
        h = hashlib.sha256()
        with exe.open('rb') as stream:
            for chunk in iter(lambda: stream.read(1024*1024), b''):
                h.update(chunk)
        if h.hexdigest() == state[prefix+'binary_sha256'] and re.fullmatch(r'[0-9]{1,4}(\.[0-9]{1,4}){2}', version):
            result['version'] = version
    except (OSError, ValueError, KeyError, AttributeError, TypeError):
        pass
    return result


def services():
    owners = None
    try:
        sockets = command(['/usr/bin/ss', '-Hlnpt'])
        if not sockets.returncode:
            owners = set(re.findall(rb'\bpid=(\d+),', sockets.stdout))
    except (OSError, subprocess.SubprocessError):
        pass
    result = {}
    for key, units in [('proxy', ('rpn-xray',)), ('ssh', ('ssh', 'sshd'))]:
        row = result[key] = dict.fromkeys(('active', 'listening', 'restarts', 'uptime_s'))
        pid = None
        for unit in units:
            try:
                r = command(['/usr/bin/systemctl', 'show', unit+'.service', '--no-pager',
                             '-p', 'LoadState,ActiveState,MainPID,NRestarts,ActiveEnterTimestampMonotonic'])
                props = dict(line.split('=', 1) for line in r.stdout.decode().splitlines() if '=' in line)
                if r.returncode or props.get('LoadState') != 'loaded':
                    continue
                row['active'] = props['ActiveState'] == 'active'
                row['restarts'] = int(props['NRestarts'])
                pid = int(props['MainPID']) or None
                if pid and owners is not None:
                    if str(pid).encode() in owners:
                        row['listening'] = True
                    elif os.geteuid() == 0 and owners:
                        row['listening'] = False
                started = int(props['ActiveEnterTimestampMonotonic'])
                if started and row['active']:
                    row['uptime_s'] = max(0, int(time.monotonic()-started/1e6))
                break
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                continue
        if key == 'proxy':
            result['core'] = core(pid)
    return result


def parse_inbound(raw, pid):
    # ss -O keeps each socket and its TCP_INFO on one line. Store no addresses.
    marker = 'pid=%d,' % pid
    rows = [line.split(maxsplit=5) for line in raw.splitlines() if marker in line]
    ports = {r[3].rsplit(':', 1)[-1] for r in rows if len(r) == 6 and r[0] == 'LISTEN'}
    if not ports or not all(port.isdigit() for port in ports):
        return None
    sockets = []
    for row in rows:
        if len(row) != 6 or row[0] != 'ESTAB' or row[3].rsplit(':', 1)[-1] not in ports:
            continue
        info = row[5]
        cookie = re.search(r'\bsk:([0-9a-fA-F]+)\b', info)
        rtt = re.search(r'\brtt:(\d+(?:\.\d+)?)/', info)
        retrans = re.search(r'\bretrans:(\d+)/(\d+)\b', info)
        pending = total = None
        if retrans:
            pending, total = map(int, retrans.groups())
        elif 'cwnd:' in info and 'retrans:' not in info:
            # iproute2 elides zero retransmission counters.
            pending = total = 0
        sockets.append((cookie[1] if cookie and int(cookie[1], 16) else None,
                        float(rtt[1]) if rtt else None, pending, total))
    return sockets


def inbound_sample():
    try:
        def identity():
            r = command(['/usr/bin/systemctl', 'show', 'rpn-xray.service', '-p', 'MainPID', '--value'])
            if r.returncode or int(r.stdout) <= 0:
                raise ValueError()
            pid = int(r.stdout)
            return pid, int(read('/proc/%d/stat' % pid).rsplit(')', 1)[1].split()[19])

        before = identity()
        ss = command(['/usr/bin/ss', '-HtanpieO'])
        if not ss.returncode and before == identity():
            rows = parse_inbound(ss.stdout.decode(errors='replace'), before[0])
            if rows is not None:
                return before, rows
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        pass
    return None


def inbound_summary(first, last):
    out = dict.fromkeys(INBOUND)
    if last is None:
        return out
    rows = last[1]
    times = [r[1] for r in rows if r[1] is not None]
    out.update(established=len(rows), rtt_samples=len(times),
               rtt_median_ms=round(statistics.median(times)) if times else None)
    if all(r[3] is not None for r in rows):
        out.update(retransmitted=sum(r[3] > 0 for r in rows),
                   retrans_inflight=sum(r[2] > 0 for r in rows))
    if first is None or first[0] != last[0]:
        return out
    a, b = ({r[0]: r[3] for r in sample[1]} for sample in (first, last))
    if None in a or None in b or len(a) != len(first[1]) or len(b) != len(rows):
        return out
    common = a.keys() & b.keys()
    out['surviving'] = len(common)
    if common and all(a[k] is not None and b[k] is not None and b[k] >= a[k] for k in common):
        out['survivor_retrans_delta'] = sum(b[k]-a[k] for k in common)
    return out


def snapshot():
    before = kernel()
    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=3) as pool:
        web = [pool.submit(https, url) for url in TARGETS]
        service = pool.submit(services)
        first = inbound_sample()
        detail = {}
        knobs = tuning(detail)
        time.sleep(max(0, 9 - (time.monotonic()-start)))
        after = kernel()
        elapsed = round(1000*(time.monotonic()-start))
        inbound = inbound_summary(first, inbound_sample())
    tcp, host = metrics(before, after)
    return validate(dict(schema=2, elapsed_ms=elapsed, tcp=tcp, host=host, tuning=knobs,
                         tuning_detail=detail, inbound=inbound,
                         openai=web[0].result(), chatgpt=web[1].result(), **service.result()))


if __name__ == '__main__':
    try:
        print(json.dumps(snapshot(), allow_nan=False))
    except Exception:
        sys.exit(1)
