#!/usr/bin/env python3
"""Measure isolated Bash readline echo and command response on fresh backup SSH PTYs."""
import argparse
from datetime import datetime
import json
import fcntl
import os
from pathlib import Path
import pty
import re
import secrets
import select
import shlex
import signal
import struct
import statistics
import subprocess
import sys
import termios
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib import backup_mac_adoption, vps_registry


RELEASE_ALIAS = "lab-linux-backup"
SSH = "/usr/bin/ssh"


class MeasurementError(Exception):
    pass


def effective(args):
    p = subprocess.run([SSH, "-G", *args], capture_output=True, timeout=4, check=True)
    return dict(line.split(" ", 1) for line in p.stdout.decode().splitlines() if " " in line)


def check_entry(alias=None):
    alias = alias or backup_mac_adoption.daily_vps_alias()
    entry, _ = vps_registry.load()
    _, _, manifest, config, assets = vps_registry.approved_backup()
    if not vps_registry.matches_backup(entry, manifest, config, assets):
        raise MeasurementError("registration_changed")
    approved_config = Path(manifest["assets"]["ssh_config"]["path"])
    current = effective([alias])
    approved = effective(["-F", str(approved_config), RELEASE_ALIAS])
    fields = ("hostname", "port", "user", "hostkeyalias", "identityagent", "identityfile",
              "userknownhostsfile", "controlmaster", "controlpath", "stricthostkeychecking",
              "proxycommand", "identitiesonly", "batchmode", "requesttty", "forwardagent")
    if alias == 'lab-linux':
        import manage_daily_ssh
        manage_daily_ssh.verify_primary(Path.home() / '.ssh/config', approved_config)
    elif alias != RELEASE_ALIAS or any(current.get(k) != approved.get(k) for k in fields):
        raise MeasurementError("daily_entry_differs")
    inner = shlex.split(approved["proxycommand"])
    if inner[0] != SSH or "-W" not in inner:
        raise MeasurementError("unrecognized_first_hop")
    inner[inner.index("-W") + 1] = current["hostname"] + ":" + current["port"]
    first = effective(inner[1:])
    for hop in (current, first):
        if (hop.get("controlmaster") not in ("no", "false") or
                hop.get("controlpath", "none") != "none" or
                hop.get("stricthostkeychecking") not in ("true", "yes")):
            raise MeasurementError("connection_reuse_or_unpinned")
    if first.get("proxyusefdpass") not in ("true", "yes") or current["requesttty"] not in ("auto", "yes", "true", "force"):
        raise MeasurementError("unexpected_transport")
    return manifest["identity"]


def stamp():
    return datetime.now().astimezone().isoformat(timespec="seconds")


class Session:
    def __init__(self, identity, alias=None):
        self.stage = "login"
        self.pending = b""
        self.pid = None
        self.fd = None
        tag = secrets.token_hex(8)
        self.prompt = ("RPN" + tag + "> ").encode()
        # Replace the just-opened login shell before using its command history.
        # Split the prompt in the command so even a server echo cannot signal readiness.
        env = shlex.join(["/usr/bin/env", "HISTFILE=/dev/null", "INPUTRC=/dev/null",
                          "PROMPT_COMMAND=", "HISTCONTROL=", "TERM=xterm", "LC_ALL=C"])
        self.bootstrap = (" HISTFILE=/dev/null; set +o history; "
                          "stty sane rows 32 cols 160 && exec " + env
                          + " 'PS1=RPN'" + shlex.quote(tag + "> ")
                          + " /bin/bash --noprofile --norc -i")
        self.identity = identity
        self.alias = alias or backup_mac_adoption.daily_vps_alias()

    def expect(self, needle, timeout=12):
        start = time.monotonic()
        until = start + timeout
        while needle not in self.pending:
            delay = until - time.monotonic()
            if delay <= 0 or not select.select([self.fd], [], [], delay)[0]:
                raise MeasurementError(self.stage + "_timeout")
            try:
                chunk = os.read(self.fd, 4096)
            except OSError:
                chunk = b""
            if not chunk:
                raise MeasurementError(self.stage + "_closed")
            if len(self.pending) + len(chunk) > 65536:
                raise MeasurementError("unexpected_pty_output")
            self.pending += chunk
        prefix, self.pending = self.pending.split(needle, 1)
        return prefix

    def output_line(self, marker):
        self.expect(marker)
        if self.expect(b"\n") not in (b"", b"\r"):
            raise MeasurementError("unexpected_command_output")

    def send(self, data):
        while data:
            written = os.write(self.fd, data)
            data = data[written:]

    def __enter__(self):
        start = time.monotonic()
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            try:
                # Start like a real interactive Terminal. SSH itself switches the
                # local PTY to raw mode after allocating the remote terminal.
                fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 32, 160, 0, 0))
                os.execv(SSH, [SSH, self.alias])
            finally:
                os._exit(126)
        try:
            opening = self.expect(b"lab-vps-connect: physical-direct", 60)
            if b"lab-vps-connect: default-route" in opening:
                raise MeasurementError("physical_path_not_confirmed")
            while termios.tcgetattr(self.fd)[3] & (termios.ECHO | termios.ICANON):
                if time.monotonic() - start >= 60:
                    raise MeasurementError("local_pty_not_raw")
                time.sleep(0.02)
            self.stage = "isolated_shell"
            self.send(self.bootstrap.encode() + b"\r")
            self.expect(self.prompt, 40)
            self.login_ms = round((time.monotonic() - start) * 1000, 1)
            a, b = secrets.token_hex(8), secrets.token_hex(8)
            identity = self.identity
            setup = ("[[ -t 0 && -t 1 && $- == *i* && $HISTFILE == /dev/null && "
                     + '$(hostname -s) == ' + shlex.quote(identity["linux_host"])
                     + ' && $(id -un) == ' + shlex.quote(identity["linux_user"])
                     + " ]] && bind 'set enable-bracketed-paste off' && printf '%s%s\\n' "
                     + a + " " + b)
            self.stage = "remote_shell_checks"
            self.send(setup.encode() + b"\r")
            self.output_line((a + b).encode())
            self.expect(self.prompt)
            return self
        except BaseException as error:
            try:
                self.close(False)
            except MeasurementError as cleanup:
                raise MeasurementError(str(error) + "_" + str(cleanup)) from None
            raise

    def close(self, graceful):
        if self.pid is None:
            return
        if graceful:
            self.send(b"exit\r")
            until = time.monotonic() + 6
            while time.monotonic() < until:
                if not select.select([self.fd], [], [], max(0, until - time.monotonic()))[0]:
                    break
                try:
                    if not os.read(self.fd, 4096):
                        break
                except OSError:
                    break
        os.close(self.fd)
        try:
            for sig, limit in ((None, 2), (signal.SIGTERM, 2), (signal.SIGKILL, 2)):
                if sig:
                    try:
                        os.kill(self.pid, sig)
                        os.killpg(self.pid, sig)
                    except ProcessLookupError:
                        pass
                until = time.monotonic() + limit
                while time.monotonic() < until:
                    got, status = os.waitpid(self.pid, os.WNOHANG)
                    if got:
                        if graceful and status != 0:
                            raise MeasurementError("ssh_exit_failed")
                        return
                    time.sleep(0.05)
            raise MeasurementError("cleanup_unconfirmed")
        finally:
            self.pid = None

    def __exit__(self, kind, value, traceback):
        try:
            self.close(kind is None)
        except MeasurementError as cleanup:
            if value:
                raise MeasurementError(str(value) + "_" + str(cleanup)) from None
            raise

    def sample(self):
        # Wait for remote line rendering before measuring Enter independently.
        a, b = secrets.token_hex(8), secrets.token_hex(8)
        self.stage = "first_character"
        time.sleep(0.4)
        started = time.monotonic()
        self.send(b"p")
        prefix = self.expect(b"p")
        if prefix.strip(b"\r\n"):
            raise MeasurementError("unexpected_first_character")
        echoed = time.monotonic()
        self.stage = "command_echo"
        self.send(("rintf '%s%s\\n' " + a + " " + b).encode())
        self.expect(b.encode())
        self.stage = "command_response"
        entered = time.monotonic()
        self.send(b"\r")
        self.output_line((a + b).encode())
        output = time.monotonic()
        self.expect(self.prompt)
        return [round((echoed - started) * 1000, 1), round((output - entered) * 1000, 1)]

    def check_readline(self):
        self.stage = "readline"
        prefix = "rpn_" + secrets.token_hex(4)
        suffix = secrets.token_hex(4)
        a, b = secrets.token_hex(5), secrets.token_hex(5)
        self.send((prefix + suffix + "() { printf '%s%s\\n' " + a + " " + b + "; }").encode() + b"\r")
        self.expect(self.prompt)
        self.send(prefix.encode() + b"\t")
        self.expect(suffix.encode())
        result = (a + b).encode()
        self.send(b"\r")
        self.output_line(result)
        self.expect(self.prompt)
        self.send(b"\x1b[A\r")
        self.output_line(result)
        self.expect(self.prompt)


def means(rows):
    return [round(statistics.mean(column), 1) for column in zip(*rows)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--connections", type=int, choices=range(3, 11), default=3)
    parser.add_argument("--samples", type=int, choices=range(3, 11), default=4)
    args = parser.parse_args()
    all_samples = []
    for i in range(args.connections):
        start = stamp()
        alias = backup_mac_adoption.daily_vps_alias()
        with Session(check_entry(alias), alias) as s:
            rows = [s.sample() for _ in range(args.samples)]
            s.check_readline()
            login = s.login_ms
        all_samples.extend(rows)
        print(json.dumps(dict(connection=i + 1, start=start, end=stamp(), login_ms=login,
                              samples_ms=rows, mean_ms=means(rows), physical_direct=True,
                              remote_readline_tab_and_history=True)), flush=True)
    print(json.dumps(dict(columns=["remote_first_character_ms", "enter_to_output_ms"],
                          total_mean_ms=means(all_samples), sample_count=len(all_samples))))


if __name__ == "__main__":
    try:
        main()
    except MeasurementError as exc:
        sys.exit(str(exc))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        sys.exit("measurement_precondition_or_transport_failed")
