#!/usr/bin/env python3
"""Locally approve visible rental APs and let NetworkManager save agent-owned PSKs."""
import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import getpass
import hmac
import json
import os
import pwd
import re
import resource
import shlex
from pathlib import Path
import stat
import subprocess
import sys
import time
import uuid
import warnings

NM = 'org.freedesktop.NetworkManager'
MODIFY_OWN = NM + '.settings.modify.own'
BASE = '/org/freedesktop/NetworkManager'
WIFI = '802-11-wireless'
SEC = '802-11-wireless-security'
SECRETS = 'org.freedesktop.secrets'
TAG = 'org.rpn.rental-wifi'
SHARED = {'project': 'resilient-personal-network', 'kind': 'rental-wifi', 'profile': 'owner-approved-shared',
          'xdg:schema': 'org.rpn.RentalWifi'}
LABEL = 'RPN rental Wi-Fi shared password'
ITEM = 'org.freedesktop.Secret.Item'
MAC = re.compile(r'(?:[0-9A-F]{2}:){5}[0-9A-F]{2}')


class Gap(Exception):
    """Fixed diagnostic safe for a local terminal."""


# Only these protocol names and our own fixed checks can become public categories.
# D-Bus exception messages can contain property values; never include those messages.
ERROR_GROUPS = {
    'permission_denied': (
        'org.freedesktop.DBus.Error.AccessDenied', 'org.freedesktop.DBus.Error.AuthFailed',
        NM + '.PermissionDenied', NM + '.Settings.PermissionDenied',
        NM + '.Settings.Connection.PermissionDenied', 'org.freedesktop.PolicyKit1.Error.NotAuthorized'),
    'authorization_required': ('org.freedesktop.DBus.Error.InteractiveAuthorizationRequired',),
    'no_reply': ('org.freedesktop.DBus.Error.NoReply', 'org.freedesktop.DBus.Error.Timeout',
                 'org.freedesktop.DBus.Error.TimedOut'),
    'bus_disconnected': ('org.freedesktop.DBus.Error.Disconnected',),
    'service_unavailable': ('org.freedesktop.DBus.Error.ServiceUnknown',
                            'org.freedesktop.DBus.Error.NameHasNoOwner'),
    'no_secrets': (NM + '.AgentManager.NoSecrets', NM + '.SecretAgent.NoSecrets',
                   NM + '.Settings.Connection.NoSecrets'),
    'invalid_settings': ('org.freedesktop.DBus.Error.InvalidArgs', NM + '.Settings.InvalidConnection',
                         NM + '.Connection.InvalidProperty', NM + '.Connection.MissingProperty',
                         NM + '.Connection.InvalidSetting', NM + '.Connection.MissingSetting'),
    'uuid_exists': (NM + '.Settings.UuidExists',),
    'object_missing': ('org.freedesktop.DBus.Error.UnknownObject',),
    'keyring_locked': ('org.freedesktop.Secret.Error.IsLocked',),
}
CHECK_RESULTS = {
    '桌面 SecretAgent 未写入可核验的原生密钥项。': 'native_item_unverified',
    'NetworkManager 未能读回本次录入的口令。': 'native_secret_mismatch',
    '新连接的网络范围或凭据标志未通过复核。': 'profile_mismatch',
    '连接正在使用或登记已变化，已保留。': 'active_or_changed',
    '请先运行 save-password 隐藏录入共享口令。': 'project_password_missing',
    '默认用户密钥环已锁定，请在本机解锁后重试。': 'keyring_locked',
    '项目口令条目锁定、重复或不在默认密钥环，已保留。': 'project_item_ambiguous',
}


class EnrollmentError(Gap):
    def __init__(self, phase, category, note=''):
        self.phase, self.category = phase, category
        super().__init__(f'登记阶段 {phase}，类别 {category}。{note}')


def checked(phase, operation, *args, **kwargs):
    try:
        return operation(*args, **kwargs)
    except EnrollmentError:
        raise
    except (Exception, KeyboardInterrupt) as exc:
        name = getattr(exc, 'get_dbus_name', lambda: None)()
        if name:
            category = next((key for key, names in ERROR_GROUPS.items() if name in names), 'dbus_other')
        elif isinstance(exc, KeyboardInterrupt):
            category = 'interrupted'
        else:
            category = CHECK_RESULTS.get(str(exc), 'local_check_failed') if isinstance(exc, Gap) else 'local_error'
        note = {'permission_denied': '可在当前 SSH 会话用 nmcli general permissions 检查 settings.modify.own。',
                'authorization_required': '当前会话需要交互授权。',
                'project_password_missing': '请先运行 save-password。'}.get(category, '')
        raise EnrollmentError(phase, category, note) from None


@dataclass(frozen=True)
class AP:
    ssid: bytes
    bssid: str
    mode: str

    def label(self):
        # Only printable UTF-8 SSIDs are admitted; escape control/format characters.
        return f'{self.ssid.decode()!r}  {self.bssid}  {self.mode}'


def rental_ssid(ssid):
    try:
        return 1 <= len(ssid) <= 32 and ssid.upper().startswith(b'ZIROOM') and ssid.decode().isprintable()
    except UnicodeDecodeError:
        return False


def valid_bssid(bssid):
    return MAC.fullmatch(bssid) and not int(bssid[:2], 16) & 1 and bssid != '00:00:00:00:00:00'


def candidate(properties, now):
    ssid = bytes(properties['Ssid'])
    if not rental_ssid(ssid):
        return None
    bssid = str(properties['HwAddress']).upper()
    if not valid_bssid(bssid):
        return None
    if properties['Mode'] != 2 or not properties['Flags'] & 1 or not 0 <= now - properties['LastSeen'] <= 120:
        return None
    rsn = int(properties['RsnFlags'])
    # WPA2/WPA3 Personal, RSN pairwise CCMP; reject enterprise, OWE and unknown AKMs.
    if rsn & ~0x5ff or not rsn & 0x500 or not rsn & 0x8:
        return None
    return AP(ssid, bssid, 'sae' if rsn & 0x400 else 'wpa-psk')


def identity(ap, user):
    value = '|'.join((TAG, user, ap.ssid.hex(), ap.bssid, ap.mode))
    return str(uuid.uuid5(uuid.NAMESPACE_URL, value))


def chosen(rows, answer):
    tokens = answer.strip().split()
    if not tokens:
        return []
    if any(not token.isascii() or not token.isdecimal() or not 1 <= int(token) <= len(rows)
           for token in tokens):
        raise Gap('编号无效，未执行。')
    return [rows[i] for i in dict.fromkeys(int(n) - 1 for n in tokens)]


def password():
    # getpass emits a warning before its fallback that might echo a password.
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        value = getpass.getpass('所选租房网络共用口令（隐藏输入）: ')
    # NetworkManager validates PSK and SAE according to the selected profile.
    if not value or '\x00' in value:
        raise Gap('请输入此网络的有效共享口令。')
    return value


class Desktop:
    def __init__(self, network=True):
        import dbus
        self.dbus = dbus
        self.session = None
        self.user = pwd.getpwuid(os.getuid()).pw_name
        if not network:
            return
        self.system = dbus.SystemBus(private=True)
        root = self.system.get_object(NM, BASE)
        self.nm = dbus.Interface(root, NM)
        obj = self.system.get_object(NM, BASE + '/Settings')
        self.settings = dbus.Interface(obj, NM + '.Settings')

    def props(self, path, interface):
        obj = self.system.get_object(NM, path)
        return self.dbus.Interface(obj, 'org.freedesktop.DBus.Properties').GetAll(interface, timeout=5)

    def visible(self):
        now = time.clock_gettime(time.CLOCK_BOOTTIME)
        found = set()
        for path in self.nm.GetDevices(timeout=5):
            if self.props(path, NM + '.Device')['DeviceType'] != 2:
                continue
            obj = self.system.get_object(NM, path)
            radio = self.dbus.Interface(obj, NM + '.Device.Wireless')
            for ap_path in radio.GetAccessPoints(timeout=5):
                ap = candidate(self.props(ap_path, NM + '.AccessPoint'), now)
                if ap:
                    found.add(ap)
        return sorted(found, key=lambda ap: (ap.ssid, ap.bssid, ap.mode))

    def profile(self, path):
        return self.dbus.Interface(self.system.get_object(NM, path), NM + '.Settings.Connection')

    def profiles(self):
        # GetSettings explicitly excludes secrets.
        return [(path, self.profile(path).GetSettings(timeout=5))
                for path in self.settings.ListConnections(timeout=5)]

    def active(self, path):
        for act in self.props(BASE, NM)['ActiveConnections']:
            if self.props(act, NM + '.Connection.Active')['Connection'] == path:
                return True
        return False

    def keyring(self):
        if self.session is None:
            uid = os.getuid()
            directory = f'/run/user/{uid}'
            folder, sock = os.lstat(directory), os.lstat(directory + '/bus')
            if not (stat.S_ISDIR(folder.st_mode) and folder.st_uid == uid and not folder.st_mode & 0o077
                    and stat.S_ISSOCK(sock.st_mode) and sock.st_uid == uid):
                raise Gap('当前账户的用户总线身份未通过核对。')
            self.session = self.dbus.bus.BusConnection('unix:path=' + directory + '/bus')
        obj = self.session.get_object(SECRETS, '/org/freedesktop/secrets')
        self.service = self.dbus.Interface(obj, 'org.freedesktop.Secret.Service')
        dest = self.service.ReadAlias('default', timeout=4)
        if dest == '/':
            raise Gap('默认用户密钥环不存在。')
        collection = self.session.get_object(SECRETS, dest)
        self.collection = self.dbus.Interface(collection, 'org.freedesktop.DBus.Properties')
        self.writer = self.dbus.Interface(collection, 'org.freedesktop.Secret.Collection')
        if self.collection.Get('org.freedesktop.Secret.Collection', 'Locked', timeout=4):
            raise Gap('默认用户密钥环已锁定，请在本机解锁后重试。')

    def matches(self, identifier):
        attrs = {'connection-uuid': identifier, 'setting-name': SEC, 'setting-key': 'psk'}
        return self.service.SearchItems(attrs, timeout=4)

    def stored(self, identifier):
        unlocked, locked = self.matches(identifier)
        items = self.collection.Get('org.freedesktop.Secret.Collection', 'Items', timeout=4)
        return len(unlocked) == 1 and not locked and unlocked[0] in items

    def authorize_add(self):
        try:
            permission = self.nm.GetPermissions(timeout=5).get(MODIFY_OWN)
        except Exception:
            permission = None
        if permission == 'yes':
            return False
        if permission == 'no':
            raise EnrollmentError('authorize', 'permission_denied', '当前会话没有修改本人连接的权限。')
        if permission != 'auth':
            print('未能预读修改本人连接的权限，将由 NetworkManager 在登记时裁决。')
            return False
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            raise EnrollmentError('authorize', 'tty_required', '请使用本人交互 SSH 终端。')
        # Linux /proc stat field 22 is starttime. The process name in parentheses can contain spaces or ')'.
        try:
            with open('/proc/self/stat', 'rb') as process:
                fields = process.read().rsplit(b')', 1)[1].split()
                start = int(fields[19])
            subject = f'{os.getpid()},{start},{os.getuid()}'
            with open('/dev/tty', 'r+b', buffering=0) as tty:
                print('即将由系统验证修改本人网络连接的权限。', flush=True)
                result = subprocess.run(['/usr/bin/pkcheck', '--action-id', MODIFY_OWN, '--process', subject,
                                         '--allow-user-interaction', '--enable-internal-agent'],
                                        stdin=tty, stdout=tty, stderr=tty)
        except FileNotFoundError:
            raise EnrollmentError('authorize', 'pkcheck_or_terminal_missing') from None
        except (OSError, ValueError, IndexError):
            raise EnrollmentError('authorize', 'terminal_or_process_unavailable') from None
        except KeyboardInterrupt:
            raise EnrollmentError('authorize', 'cancelled', '已取消本次登记。') from None
        if result.returncode:
            category = {1: 'permission_denied', 2: 'agent_unavailable', 3: 'cancelled',
                        -2: 'cancelled'}.get(result.returncode, 'pkcheck_failed')
            raise EnrollmentError('authorize', category, '本次请求未获授权。')
        return True

    def add(self, ap, value):
        d = self.dbus
        identifier = identity(ap, self.user)
        # Only NM receives the PSK. It calls the desktop agent's SaveSecrets.
        settings = {
            'connection': {'id': 'RPN rental ' + identifier[:8], 'uuid': identifier,
                           'type': WIFI, 'permissions': d.Array(['user:' + self.user + ':'], signature='s'),
                           'autoconnect': d.Boolean(False), 'autoconnect-priority': d.Int32(-50)},
            'user': {'data': d.Dictionary({TAG: 'v1'}, signature='ss')},
            WIFI: {'mode': 'infrastructure', 'ssid': d.ByteArray(ap.ssid),
                   'bssid': d.ByteArray(bytes.fromhex(ap.bssid.replace(':', '')))},
            SEC: {'key-mgmt': ap.mode, 'proto': d.Array(['rsn'], signature='s'),
                  'psk-flags': d.UInt32(1), 'psk': value},
            'ipv4': {'method': 'auto'}, 'ipv6': {'method': 'auto'}}
        path = self.settings.AddConnection(d.Dictionary(settings, signature='sa{sv}'), timeout=12)
        return path

    def enable(self, path, ap, value):
        def disabled():
            self.guard(path, ap, False, inactive=True)
        checked('native.ensure', provision_native, self, identity(ap, self.user), value, guard=disabled)
        profile = self.profile(path)
        data = profile.GetSettings(timeout=5)
        if (self.project_ap(path, data) != ap or data['connection'].get('autoconnect', True)
                or self.active(path)):
            raise EnrollmentError('profile.guard', 'active_or_changed')
        data['connection']['autoconnect'] = self.dbus.Boolean(True)
        # Supply the same agent-owned secret again when saving the final profile.
        data[SEC]['psk'] = self.dbus.String(value)
        profile.Update(data, timeout=10)

    def project_ap(self, path, data, *, selected=None, added=False):
        tagged = owned(data, self.user)
        if tagged:
            return tagged
        # Adopt an untagged object only with an exact shape on the known backend and independent provenance.
        ap = exact_shape(data, self.user)
        if not ap or 'user' in data:
            return None
        ident = identity(ap, self.user)
        props = self.props(path, NM + '.Settings.Connection')
        if not trusted_netplan(props, ident):
            return None
        if receipt(ident):
            return ap
        if (ap != selected or data['connection'].get('autoconnect', True) or self.active(path)
                or not (added or journal_created(ident))):
            return None
        receipt(ident, 'record')
        return ap

    def guard(self, path, ap, autoconnect, *, inactive=False):
        data = self.profile(path).GetSettings(timeout=5)
        if (self.project_ap(path, data) != ap or bool(data['connection'].get('autoconnect', True)) != autoconnect
                or inactive and self.active(path)):
            raise EnrollmentError('profile.guard', 'active_or_changed')

    def verify(self, path, ap, value, autoconnect):
        def guard():
            self.guard(path, ap, autoconnect, inactive=not autoconnect)
        checked('native.ensure', provision_native, self, identity(ap, self.user), value,
                guard=guard, allow_create=not autoconnect)
        guard()
        try:
            secret = self.profile(path).GetSecrets(SEC, timeout=5).get(SEC, {}).get('psk', '')
        except Exception as exc:
            name = getattr(exc, 'get_dbus_name', lambda: None)()
            if name not in ERROR_GROUPS['no_secrets'] + ERROR_GROUPS['permission_denied']:
                raise
            secret = ''
        if not secret:
            return False
        if not hmac.compare_digest(str(secret).encode(), value.encode()):
            raise EnrollmentError('native.verify', 'nm_secret_mismatch')
        return True

    def accept_added(self, path, ap):
        data = self.profile(path).GetSettings(timeout=5)
        if self.project_ap(path, data, selected=ap, added=True) != ap:
            raise EnrollmentError('profile.guard', 'unverified_add_result')

    def delete(self, path, ap):
        profile = self.profile(path)
        if self.active(path) or self.project_ap(path, profile.GetSettings(timeout=5)) != ap:
            raise Gap('连接正在使用或登记已变化，已保留。')
        # The NM agent can delete all items sharing this UUID. Refuse ambiguous or foreign items.
        self.keyring()
        ident = identity(ap, self.user)
        def recheck():
            if self.active(path) or self.project_ap(path, profile.GetSettings(timeout=5)) != ap:
                raise Gap('连接正在使用或登记已变化，已保留。')
        if native_item(self, ident):
            value = read_shared(self)
            provision_native(self, ident, value, guard=recheck)
        recheck()
        profile.Delete(timeout=10)
        receipt(identity(ap, self.user), 'forget')


class SharedPassword:
    """One item in this user's default collection. Only the D-Bus peer sees its contents."""

    def __init__(self, desktop, session_path):
        self.desktop = desktop
        self.path = session_path

    def item(self):
        desk = self.desktop
        unlocked, locked = desk.service.SearchItems(SHARED, timeout=4)
        if not unlocked and not locked:
            return None
        paths = desk.collection.Get('org.freedesktop.Secret.Collection', 'Items', timeout=4)
        if locked or len(unlocked) != 1 or unlocked[0] not in paths:
            raise Gap('项目口令条目锁定、重复或不在默认密钥环，已保留。')
        obj = desk.session.get_object(SECRETS, unlocked[0])
        props = desk.dbus.Interface(obj, 'org.freedesktop.DBus.Properties')
        if dict(props.Get(ITEM, 'Attributes', timeout=4)) != SHARED or props.Get(ITEM, 'Label', timeout=4) != LABEL:
            raise Gap('条目归属不一致，已保留。')
        return desk.dbus.Interface(obj, ITEM)

    def read(self):
        item = self.item()
        return None if item is None else self.read_item(item)

    def read_item(self, item):
        session, parameters, payload, _ = item.GetSecret(self.path, timeout=4)
        if session != self.path or parameters:
            raise Gap('密钥环返回了意外的会话。')
        return bytes(payload).decode('utf-8')

    def write(self, value, expected):
        d = self.desktop.dbus
        secret = d.Struct((self.path, d.ByteArray(b''), d.ByteArray(value.encode()), 'text/plain'),
                          signature='oayays')
        item = self.item()
        if ((item is None) != (expected is None)
                or item is not None and not hmac.compare_digest(self.read_item(item).encode(), expected.encode())):
            raise Gap('项目条目在确认期间已变化，请重试。')
        if item is None:
            properties = {ITEM + '.Label': LABEL, ITEM + '.Attributes': d.Dictionary(SHARED, signature='ss')}
            _, prompt = self.desktop.writer.CreateItem(properties, secret, False, timeout=8)
            if prompt != '/':
                raise Gap('默认密钥环需要图形确认，请解锁后重试。')
        else:
            item.SetSecret(secret, timeout=8)


@contextmanager
def shared_session(desktop):
    desktop.keyring()
    # Serialise project readers/editors, including two simultaneous SSH sessions.
    lock = 'org.rpn.RentalWifiCredential'
    if desktop.session.request_name(lock, 4) != 1:  # DO_NOT_QUEUE / PRIMARY_OWNER
        raise Gap('另一个项目口令操作仍在进行。')
    try:
        _, path = desktop.service.OpenSession('plain', desktop.dbus.String('', variant_level=1), timeout=5)
        try:
            yield SharedPassword(desktop, path)
        finally:
            obj = desktop.session.get_object(SECRETS, path)
            desktop.dbus.Interface(obj, 'org.freedesktop.Secret.Session').Close(timeout=4)
    finally:
        desktop.session.release_name(lock)


def save_password(store, read_password=password, confirm=input):
    previous = store.read()
    value = read_password()
    if previous is not None:
        if hmac.compare_digest(previous.encode(), value.encode()):
            return '项目口令已存在并核验一致。'
        if confirm('已有项目口令不同；仅更新项目条目请输入 UPDATE，回车保留: ') != 'UPDATE':
            return '已保留原项目口令。'
    store.write(value, previous)
    saved = store.read()
    if saved is None or not hmac.compare_digest(saved.encode(), value.encode()):
        raise Gap('项目口令写入后读回核验失败。')
    return '项目共享口令已存入当前用户默认密钥环，读回核验通过。'


def read_shared(desktop):
    with shared_session(desktop) as store:
        value = store.read()
    if value is None:
        raise Gap('请先运行 save-password 隐藏录入共享口令。')
    return value


# GNOME Shell shell-network-agent.c and nm-applet applet-agent.c use this schema
# and search for keyring items by connection-uuid / setting-name / setting-key.
NATIVE_SCHEMA = 'org.freedesktop.NetworkManager.Connection'


def native_item(desktop, identifier):
    """Find the sole supported GNOME item, refusing every other same-UUID item."""
    unlocked, locked = desktop.service.SearchItems({'connection-uuid': identifier}, timeout=4)
    if not unlocked and not locked:
        return None
    if locked or len(unlocked) != 1:
        raise EnrollmentError('native.lookup', 'ambiguous_or_locked_items')
    path = unlocked[0]
    if path not in desktop.collection.Get('org.freedesktop.Secret.Collection', 'Items', timeout=4):
        raise EnrollmentError('native.lookup', 'unexpected_collection')
    obj = desktop.session.get_object(SECRETS, path)
    props = desktop.dbus.Interface(obj, 'org.freedesktop.DBus.Properties')
    attrs = dict(props.Get(ITEM, 'Attributes', timeout=4))
    expected = {'connection-uuid': identifier, 'setting-name': SEC, 'setting-key': 'psk'}
    # Some native versions omit the schema name. Both upstream agents declare
    # SECRET_SCHEMA_DONT_MATCH_NAME. Never read a different schema or extra keys.
    if attrs not in (expected, dict(expected, **{'xdg:schema': NATIVE_SCHEMA})):
        raise EnrollmentError('native.lookup', 'unexpected_uuid_item')
    return path, desktop.dbus.Interface(obj, ITEM)


def provision_native(desktop, identifier, value, *, guard, allow_create=False):
    """Compare (or create if absent) this verified project's sole native PSK.

    guard() rechecks the exact live profile and AP; for a write it also ensures
    this is an inactive connection. The caller owns the AP/UUID proof. All
    exceptions preserve pre-existing items; no profile deletion is safe on
    ambiguous/locked/conflicting state. Do not nest a shared_session().
    """
    guard()
    with shared_session(desktop) as session:
        entry = native_item(desktop, identifier)
        if entry is None:
            # Prefer the real agent's asynchronous AddConnection/Update write.
            for _ in range(6):
                time.sleep(0.4)
                entry = native_item(desktop, identifier)
                if entry is not None:
                    break
        created = False
        if entry is None:
            if not allow_create:
                raise EnrollmentError('native.lookup', 'native_item_absent')
            guard()
            entry = native_item(desktop, identifier)
            if entry is None:
                d = desktop.dbus
                attrs = {'connection-uuid': identifier, 'setting-name': SEC, 'setting-key': 'psk',
                         'xdg:schema': NATIVE_SCHEMA}
                props = {ITEM + '.Label': 'RPN rental Wi-Fi connection password',
                         ITEM + '.Attributes': d.Dictionary(attrs, signature='ss')}
                secret = d.Struct((session.path, d.ByteArray(b''), d.ByteArray(value.encode()), 'text/plain'),
                                  signature='oayays')
                # Never update/replace an existing item. An external same-UUID
                # writer can race this call; the post-check rejects ambiguity.
                added, prompt = desktop.writer.CreateItem(props, secret, False, timeout=8)
                if prompt != '/' or added == '/':
                    raise EnrollmentError('native.create', 'creation_unconfirmed')
                created = True
                entry = native_item(desktop, identifier)
                if entry is None or entry[0] != added:
                    raise EnrollmentError('native.create', 'concurrent_item_change')
        guard()
        if not hmac.compare_digest(session.read_item(entry[1]).encode(), value.encode()):
            raise EnrollmentError('native.verify', 'existing_secret_differs')
        final = native_item(desktop, identifier)
        if final is None or final[0] != entry[0]:
            raise EnrollmentError('native.verify', 'concurrent_item_change')
    return 'created_and_matched' if created else 'matched'


def exact_shape(data, user):
    conn = data.get('connection', {})
    radio = data.get(WIFI, {})
    sec = data.get(SEC, {})
    ap = AP(bytes(radio.get('ssid', b'')), bytes(radio.get('bssid', b'')).hex(':').upper(),
            str(sec.get('key-mgmt', '')))
    ident = identity(ap, user)
    if (rental_ssid(ap.ssid) and ap.mode in ('sae', 'wpa-psk') and valid_bssid(ap.bssid)
            and list(conn.get('permissions', [])) == ['user:' + user + ':']
            and conn.get('id') == 'RPN rental ' + ident[:8] and conn.get('type') == WIFI
            and conn.get('uuid') == ident and sec.get('psk-flags') == 1
            and radio.get('mode') == 'infrastructure' and list(sec.get('proto', [])) == ['rsn']
            and conn.get('autoconnect-priority') == -50):
        return ap
    return None


def owned(data, user):
    if data.get('user', {}).get('data', {}).get(TAG) == 'v1':
        return exact_shape(data, user)
    return None


def trusted_netplan(props, ident):
    name = Path(str(props.get('Filename', '')))
    if (props.get('Unsaved') != False or props.get('Flags') != 0
            or name.parent != Path('/run/NetworkManager/system-connections')
            or not name.name.startswith('netplan-') or not name.name.endswith('.nmconnection')
            or ident not in name.name):
        return False
    # lstat only. Do not open the generated keyfile, which could contain credentials.
    try:
        for path in [*reversed(name.parents), name]:
            info = path.lstat()
            expected = stat.S_ISREG if path == name else stat.S_ISDIR
            if not expected(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                return False
        return info.st_nlink == 1
    except OSError:
        return False


def receipt(ident, action='check'):
    """Machine/UID-bound metadata-only receipt in a private, no-symlink user directory."""
    uid = os.getuid()
    with open('/etc/machine-id', 'rb') as source:
        machine = source.read(64).strip().decode('ascii')
    if not re.fullmatch('[0-9a-f]{32}', machine):
        raise Gap('本机身份不可核验。')
    filename = uuid.uuid5(uuid.NAMESPACE_OID, f'{machine}|{uid}|{ident}').hex
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    fd = os.open(pwd.getpwuid(uid).pw_dir, flags)
    try:
        private = False
        for component in ('.local', 'state', 'rpn-access-recovery', 'wifi-receipts'):
            parent = os.fstat(fd)
            if parent.st_uid != uid or parent.st_mode & 0o022 and not private:
                raise Gap('项目登记目录权限不安全。')
            private = private or not (parent.st_mode & 0o077)
            try:
                child = os.open(component, flags, dir_fd=fd)
            except FileNotFoundError:
                if action != 'record':
                    return False
                try:
                    os.mkdir(component, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if info.st_uid != uid or info.st_mode & 0o077:
            raise Gap('项目回执目录权限不安全。')
        if action == 'record':
            try:
                new = os.open(filename, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            except FileExistsError:
                pass
            else:
                os.close(new)
                os.fsync(fd)
        try:
            entry = os.stat(filename, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        if not (stat.S_ISREG(entry.st_mode) and entry.st_uid == uid and entry.st_nlink == 1
                and stat.S_IMODE(entry.st_mode) == 0o600 and entry.st_size == 0):
            raise Gap('项目回执不可信。')
        if action == 'forget':
            os.unlink(filename, dir_fd=fd)
            os.fsync(fd)
        return True
    finally:
        os.close(fd)


def journal_created(ident):
    # Exact known UUID, trusted root process and service, most recent successful creation/deletion.
    result = subprocess.run(['/usr/bin/journalctl', '-b', '-u', 'NetworkManager.service', '-r',
                             '-n', '32', '--no-pager', '-o', 'json', '--grep', 'audit: .*uuid="' + ident + '"',
                             '--output-fields=MESSAGE,_UID,_COMM,_SYSTEMD_UNIT'],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=6)
    if result.returncode:
        return False
    for line in result.stdout.splitlines():
        row = json.loads(line)
        if (row.get('_UID') != '0' or row.get('_COMM') != 'NetworkManager'
                or row.get('_SYSTEMD_UNIT') != 'NetworkManager.service'):
            continue
        _, sep, audit = row.get('MESSAGE', '').partition('audit: ')
        if not sep:
            continue
        fields = {}
        for word in shlex.split(audit):
            key, equal, val = word.partition('=')
            if equal and key in ('op', 'uuid', 'name', 'result', 'uid'):
                if key in fields:
                    return False
                fields[key] = val
        if fields.get('uuid') != ident or fields.get('result') != 'success':
            continue
        if fields.get('op') in ('connection-add', 'connection-delete'):
            return (fields['op'] == 'connection-add' and fields.get('uid') == str(os.getuid())
                    and fields.get('name') == 'RPN rental ' + ident[:8])
    return False


def saved_candidates(profiles, visible):
    """Exact, owner-selectable APs. A BSSID pin in the native profile always wins."""
    result = set()
    for _, data in profiles:
        conn, radio, sec = data.get('connection', {}), data.get(WIFI, {}), data.get(SEC, {})
        ssid, mode = bytes(radio.get('ssid', b'')), sec.get('key-mgmt')
        if (data.get('user', {}).get('data', {}).get(TAG) or not rental_ssid(ssid)
                or not conn.get('autoconnect', True) or conn.get('autoconnect-priority', 0) <= -50
                or radio.get('mode', 'infrastructure') != 'infrastructure'
                or mode not in ('sae', 'wpa-psk') or sec.get('psk-flags', 0) != 0
                or sec.get('proto') and 'rsn' not in sec['proto']
                or sec.get('pairwise') and 'ccmp' not in sec['pairwise']):
            continue
        pin = bytes(radio.get('bssid', b'')).hex(':').upper()
        if pin:
            bssids = {pin}
        else:
            bssids = {str(b).upper() for b in radio.get('seen-bssids', ())}
            bssids.update(ap.bssid for ap in visible if ap.ssid == ssid and ap.mode == mode)
        result.update(AP(ssid, b, str(mode)) for b in bssids if valid_bssid(b))
    return sorted(result, key=lambda ap: (ap.ssid, ap.bssid, ap.mode))


def registration_review(desktop, ap):
    """Read exact profile and secret metadata only; a timed-out add may have run."""
    identifier = identity(ap, desktop.user)
    try:
        found = [(p, data) for p, data in desktop.profiles() if data['connection']['uuid'] == identifier]
        unlocked, locked = desktop.matches(identifier)
        if not found and not unlocked and not locked:
            return '只读复核未发现对应连接或凭据条目。可稍后重新选择同一项。'
        if len(found) != 1 or desktop.project_ap(*found[0]) != ap:
            return '连接或条目归属待核实。请保留现状，先核对项目连接及密钥项元数据。'
        enabled = '已开启' if found[0][1]['connection'].get('autoconnect', True) else '已关闭'
        key = '已核实' if desktop.stored(identifier) else '未核实'
        return f'只读复核发现对应项目连接，自动连接{enabled}，原生密钥项{key}。请保留并核对后再重试。'
    except Exception:
        return '只读复核未完成。请先核对项目连接及密钥项元数据，再决定是否重试。'


def has_matching_profile(profiles, ap):
    radios = (data.get(WIFI, {}) for _, data in profiles)
    return any(bytes(wifi.get('ssid', b'')) == ap.ssid and
               (not wifi.get('bssid') or bytes(wifi['bssid']).hex(':').upper() == ap.bssid)
               for wifi in radios)


def enroll(desktop, selected, read_password=password, saved=False):
    value = None
    permission_checked = False
    for ap in selected:
        profiles = checked('preflight.profiles', desktop.profiles)
        visible = checked('preflight.visible', desktop.visible)
        if ap not in (saved_candidates(profiles, visible) if saved else visible):
            raise Gap('所选热点的来源或安全模式已变化，请重新预览。')
        identifier = identity(ap, desktop.user)
        existing = [(path, data) for path, data in profiles if data['connection']['uuid'] == identifier]
        path = None
        if existing:
            path, data = existing[0]
            if len(existing) != 1 or desktop.project_ap(path, data, selected=ap if saved else None) != ap:
                raise EnrollmentError('existing.review', 'partial_or_conflicting', registration_review(desktop, ap))
            if data['connection'].get('autoconnect', True):
                if saved:
                    if value is None:
                        value = checked('project.read', read_password)
                    readback = checked('existing.verify', desktop.verify, path, ap, value, True)
                    if readback is False:
                        print('原生密钥项匹配；当前 SSH 会话未从 NetworkManager 读回。')
                print('此热点已登记。')
                continue
            if not saved or checked('existing.active', desktop.active, path):
                raise EnrollmentError('existing.review', 'partial_or_conflicting', registration_review(desktop, ap))
        else:
            if not saved and has_matching_profile(profiles, ap):
                print('该热点已有原生配置，已保留。请在系统网络面板核对其自动连接和密码保存方式。')
                continue
            if any(checked('preflight.item', desktop.matches, identifier)):
                raise Gap('密钥环已有同标识条目，已保留。请在本机核对。')
        if value is None:
            value = checked('project.read', read_password)
        if not permission_checked:
            prompted = desktop.authorize_add()
            permission_checked = True
            if prompted:
                # The operator may have spent time at the prompt; renew the candidate evidence.
                visible = checked('preflight.visible', desktop.visible)
                profiles = checked('preflight.profiles', desktop.profiles)
                candidates = saved_candidates(profiles, visible) if saved else visible
                matches = [(p, v) for p, v in profiles if v['connection']['uuid'] == identifier]
                changed = (len(matches) != 1 or matches[0][0] != path) if existing else bool(matches)
                if (ap not in candidates or changed or not saved and has_matching_profile(profiles, ap)
                        or not existing and any(checked('preflight.item', desktop.matches, identifier))):
                    raise Gap('认证期间热点、项目连接或凭据条目已变化，请重新选择。')
        if not existing:
            try:
                path = checked('add', desktop.add, ap, value)
            except EnrollmentError as failure:
                raise Gap(f'{failure}{registration_review(desktop, ap)}') from None
            if saved:
                checked('added.proof', desktop.accept_added, path, ap)
        try:
            checked('verify.disabled', desktop.verify, path, ap, value, False)
            checked('enable', desktop.enable, path, ap, value)
            readback = checked('verify.enabled', desktop.verify, path, ap, value, True)
        except EnrollmentError as failure:
            # A resumed connection pre-dates this run. A secret or identity conflict can make
            # even deleting a newly created NM profile unsafe (the agent may clear the whole UUID).
            if existing or failure.phase.startswith(('native.', 'profile.')):
                raise Gap(f'{failure}已保留连接与密钥条目。') from None
            try:
                checked('rollback', desktop.delete, path, ap)
            except EnrollmentError as rollback:
                raise Gap(f'{failure}回退失败。{rollback}{registration_review(desktop, ap)}') from None
            raise Gap(f'{failure}已回退本次新建连接。') from None
        if readback is False:
            print('原生密钥项匹配；当前 SSH 会话未从 NetworkManager 读回。')
        print('已登记并核对原生密钥项。')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['preview', 'save-password', 'enroll', 'enroll-saved', 'remove'], nargs='?', default='preview')
    args = parser.parse_args()
    if not sys.platform.startswith('linux') or not os.getuid():
        raise Gap('请使用 Linux 桌面普通账户执行。')
    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if args.action != 'preview' and not interactive:
        raise Gap('请由所有者在可交互的可信终端选择热点并隐藏输入。')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    desktop = Desktop(network=args.action != 'save-password')
    if args.action == 'save-password':
        with shared_session(desktop) as store:
            print(save_password(store))
        print('NetworkManager 的现有连接和凭据未变；自动重连仍需单独核验。')
        return
    if args.action == 'remove':
        rows = [(p, ap) for p, data in desktop.profiles() if (ap := desktop.project_ap(p, data))]
        for i, (_, ap) in enumerate(rows, 1):
            print(i, ap.label())
        if rows:
            for path, ap in chosen(rows, input('仅移除本项目连接；输入编号，空行取消: ')):
                desktop.delete(path, ap)
                print('已移除选定的项目连接。')
        return
    saved = args.action == 'enroll-saved'
    rows = desktop.visible()
    if saved:
        rows = saved_candidates(desktop.profiles(), rows)
        print('下列候选来自原生连接固定或曾见的 BSSID，或该 SSID 的近期 RSN 广播。')
        if not rows:
            print('现有原生个人网络缺少可核验的热点地址；请在房源现场刷新 Wi-Fi 列表后重试。')
            return
    if not interactive:
        print('当前可选租房 AP 数量：', len(rows))
        return
    for i, ap in enumerate(rows, 1):
        print(i, ap.label())
    if not rows:
        print('近两分钟没有符合条件的租房热点。可打开系统 Wi-Fi 面板刷新后再预览。')
    if args.action in ('enroll', 'enroll-saved') and rows:
        selected = chosen(rows, input('请对照房东或现场路由器信息，仅输入确认属于本租房的热点编号（空格分隔，空行取消）: '))
        if selected:
            checked('preflight.keyring', desktop.keyring)
            enroll(desktop, selected, lambda: read_shared(desktop), saved=saved)


if __name__ == '__main__':
    try:
        main()
    except Gap as exc:
        sys.exit(str(exc))
    except (KeyboardInterrupt, EOFError):
        sys.exit('已取消，请用预览核对已经完成的项目。')
    except Exception:
        sys.exit('本地登记未完成。请核对 python3-dbus、NetworkManager、桌面 SecretAgent、密钥环与用户权限。')
