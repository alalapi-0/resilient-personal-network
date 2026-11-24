"""Bounded, private state for a single proxy patrol. Call mutations under locked()."""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import time
import uuid

MAX_EVENTS = 64
MAX_BYTES = 256 * 1024
# Calendar jobs normally finish within minutes of each other.
PAIR_WINDOW = 300
FRESH_WINDOW = 35 * 60
HOSTS = ("Mac", "lab-root")
STATUSES = ("healthy", "transient", "confirmed", "unknown")
CATEGORIES = {
    "pass": {"egress_match"},
    "fail": {"egress_mismatch", "proxy_https_failed", "proxy_inactive", "request_failed"},
    "unknown": {"path_unverified", "observer_invalid"},
}


def _private_dir(directory):
    path = Path(directory)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("unsafe state directory")
    return path


@contextlib.contextmanager
def locked(directory):
    path = _private_dir(directory)
    fd = os.open(path / ".lock", os.O_RDWR | os.O_NOFOLLOW | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
        else:
            yield True
    finally:
        os.close(fd)


def _identity(host, test_id):
    if host not in HOSTS or (test_id is not None and not re.fullmatch(r"[a-zA-Z0-9_-]{1,32}", test_id)):
        raise ValueError("invalid patrol identity")


def read_state(directory, host, test_id=None):
    _identity(host, test_id)
    path = _private_dir(directory) / "state.json"
    try:
        fd = os.open(path, os.O_NOFOLLOW | os.O_RDONLY)
    except FileNotFoundError:
        return {"schema": 1, "host": host, "test_id": test_id, "stream": uuid.uuid4().hex,
                "sequence": 0, "current": None, "open_event": None, "events": [],
                "peer_cursor": None, "aggregate": None}
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_size > MAX_BYTES):
            raise ValueError("unsafe patrol state")
        state = json.loads(handle.read(MAX_BYTES + 1))
    if state["schema"] != 1 or state["host"] != host or state["test_id"] != test_id:
        raise ValueError("patrol state identity mismatch")
    return state


def _save(directory, state):
    if len(state["events"]) > MAX_EVENTS:
        # Keep pending and recent events first when an offline backlog overflows.
        ranked = sorted(state["events"], key=lambda e: (not e["notified"], e["time"], e["seq"]))
        state["events"] = sorted(ranked[-MAX_EVENTS:], key=lambda e: (e["time"], e["seq"]))
    payload = (json.dumps(state, separators=(",", ":"), allow_nan=False) + "\n").encode()
    if len(payload) > MAX_BYTES:
        raise ValueError("patrol state too large")
    # The caller holds the exclusive lock. A killed writer can leave at most
    # one partial predecessor, which the next transaction overwrites.
    tmp = Path(directory) / ".state-next"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, Path(directory) / "state.json")
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _attempt(probe, host, retry):
    try:
        verdict, category = probe(host, retry=retry)
        if category in CATEGORIES.get(verdict, ()):
            return verdict, category
    except Exception:
        pass
    return "unknown", "observer_invalid"


def sample(directory, state, probe, delay=30):
    """Probe at most twice. Only a verified recovery closes the open incident."""
    host = state["host"]
    verdict, category = _attempt(probe, host, False)
    attempts = 1
    status = "healthy"
    if verdict != "pass":
        attempts = 2
        time.sleep(delay)
        second, category = _attempt(probe, host, True)
        if second == "pass":
            status = "transient"
        elif second == verdict == "fail":
            status = "confirmed"
        else:
            status = "unknown"
    now = int(time.time())
    state["current"] = {"status": status, "time": now, "category": category, "attempts": attempts}
    if status in ("healthy", "transient"):
        state["open_event"] = None
    elif status == "confirmed" and state["open_event"] is None:
        state["sequence"] += 1
        seq = state["sequence"]
        event_id = state["stream"] + "-" + str(seq)
        state["open_event"] = event_id
        state["events"].append({"id": event_id, "seq": seq, "host": host, "time": now,
                                "category": category, "test_id": state["test_id"], "notified": False})
    _save(directory, state)
    return state["current"]


def _integer(value, minimum=1):
    return type(value) is int and minimum <= value < 2**63


def _remote_data(data, test_id, now):
    """Only copy allowlisted fields from a consistent Linux snapshot."""
    if not isinstance(data, dict):
        return None
    try:
        stream = data["stream"]
        current = data["current"]
        last = data["sequence"]
        if (data["schema"] != 1 or data["host"] != "lab-root" or data["test_id"] != test_id
                or not re.fullmatch(r"[0-9a-f]{32}", stream) or not _integer(last, 0)
                or current["status"] not in STATUSES or not _integer(current["time"])
                or current["time"] > now + 60 or not isinstance(data["events"], list)
                or len(data["events"]) > MAX_EVENTS):
            return None
        result = []
        prev = 0
        for ev in data["events"]:
            seq = ev["seq"]
            if (not _integer(seq) or not prev < seq <= last or ev["id"] != stream + "-" + str(seq)
                    or ev["host"] != "lab-root" or ev["test_id"] != test_id
                    or ev["category"] not in CATEGORIES["fail"] or not _integer(ev["time"])
                    or ev["time"] > now + 60):
                return None
            prev = seq
            result.append({key: ev[key] for key in ("id", "seq", "host", "time", "category", "test_id")})
        if prev != last:
            return None
        return stream, last, current["status"], current["time"], result
    except (TypeError, KeyError, ValueError):
        return None


def reconcile(directory, state, remote, notify, *, route=None):
    """Merge retained Linux events and deliver pending events with their original time."""
    if state["host"] != "Mac":
        raise ValueError("aggregation requires Mac")
    now = int(time.time())
    data = _remote_data(remote, state["test_id"], now)
    peer = "unknown"
    peer_time = None
    if data is not None:
        stream, last, status, peer_time, events = data
        cursor = state["peer_cursor"]
        known = cursor["sequence"] if cursor and cursor["stream"] == stream else 0
        if last >= known:
            for ev in events:
                if ev["seq"] > known:
                    state["events"].append(dict(ev, notified=False))
            state["peer_cursor"] = {"stream": stream, "sequence": last}
            if now - peer_time <= FRESH_WINDOW:
                peer = status
    local = state["current"]
    summary = "unknown"
    if (local and peer != "unknown" and local["status"] != "unknown"
            and abs(now - local["time"]) <= FRESH_WINDOW
            and abs(local["time"] - peer_time) <= PAIR_WINDOW):
        local_failed = local["status"] == "confirmed"
        peer_failed = peer == "confirmed"
        summary = {(True, True): "both_confirmed", (True, False): "mac_only",
                   (False, True): "linux_only", (False, False): "both_healthy"}[local_failed, peer_failed]
    state["aggregate"] = {"status": summary, "peer": peer, "peer_time": peer_time, "time": now}
    if route is not None:
        state["aggregate"]["management"] = (
            route if data is not None and route in ("tailscale", "verified_backup") else "unavailable"
        )
    _save(directory, state)
    deliver_pending(directory, state, notify)
    return state["aggregate"]


def deliver_pending(directory, state, notify):
    """Submit already-confirmed events even when the upcoming SSH pull is slow."""
    for ev in state["events"]:
        if not ev["notified"]:
            try:
                accepted = notify(ev)
            except Exception:
                accepted = False
            if accepted:
                ev["notified"] = True
                ev["issued_at"] = int(time.time())
                _save(directory, state)
