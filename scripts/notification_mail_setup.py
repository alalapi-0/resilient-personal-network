#!/usr/bin/env python3
"""Interactive SMTP enrollment in the macOS user's non-synchronizing Keychain."""
import argparse
import ctypes
import getpass
import hmac
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import sys

if __package__:
    from .lib.secure_client import ClientError, ExistingKeychainItem, MacKeychain
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from lib.secure_client import ClientError, ExistingKeychainItem, MacKeychain


SERVICE = 'rpn.notification.smtp.v1'
FIELDS = {'schema', 'host', 'port', 'security', 'username', 'password', 'sender', 'recipient'}
LABEL = re.compile(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?')
LOCAL = re.compile(r"[a-zA-Z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-zA-Z0-9!#$%&'*+/=?^_`{|}~-]+)*")


class MailConfigError(Exception):
    """Diagnostics must never contain SMTP settings."""


def domain(value):
    return 0 < len(value) <= 253 and all(LABEL.fullmatch(i) for i in value.split('.'))


def mailbox(value):
    if value.count('@') != 1 or len(value) > 254:
        return False
    local, host = value.split('@')
    return len(local) <= 64 and LOCAL.fullmatch(local) and domain(host)


def validate_config(config):
    if not isinstance(config, dict) or set(config) != FIELDS:
        raise MailConfigError('邮件配置字段不完整。')
    if type(config['schema']) is not int or config['schema'] != 1:
        raise MailConfigError('邮件配置版本无效。')
    if type(config['port']) is not int or not 1 <= config['port'] <= 65535:
        raise MailConfigError('SMTP 端口须为 1 到 65535。')
    for k in FIELDS - {'schema', 'port'}:
        value = config[k]
        if not isinstance(value, str) or not value or len(value) > 2048 or not value.isprintable():
            raise MailConfigError('请输入有效的邮件配置，各字段均为必填。')
    if config['security'] not in ('starttls', 'tls'):
        raise MailConfigError('请选择 STARTTLS 或 TLS。')
    if not domain(config['host']):
        try:
            if '%' in config['host']:
                raise ValueError
            ipaddress.ip_address(config['host'])
        except ValueError:
            raise MailConfigError('请填写 SMTP 服务器域名或 IP。') from None
    if not all(mailbox(config[k]) for k in ('sender', 'recipient')):
        raise MailConfigError('发信与收信地址均须为单一 ASCII 邮箱地址。')
    return config


class MailStore(MacKeychain):
    def __init__(self):
        super().__init__(SERVICE)

    def save(self, account, payload):
        try:
            self.add(account, payload)
            return
        except ExistingKeychainItem:
            pass
        # Update the existing item atomically, retaining the original ACL.
        ptr = ctypes.c_void_p
        self.cf.CFDictionaryRemoveValue.argtypes = [ptr, ptr]
        self.sec.SecItemUpdate.argtypes = [ptr, ptr]
        self.sec.SecItemUpdate.restype = ctypes.c_int32
        query = self._query(account)
        data = None
        attrs = None
        try:
            for key in ('kSecReturnData', 'kSecMatchLimit'):
                self.cf.CFDictionaryRemoveValue(query, self.constant(key))
            attrs = self.cf.CFDictionaryCreateMutable(None, 0, None, None)
            data = self.cf.CFDataCreate(None, ctypes.c_char_p(payload), len(payload))
            if not attrs or not data:
                raise MailConfigError('钥匙串分配失败。')
            self.cf.CFDictionarySetValue(attrs, self.constant('kSecValueData'), data)
            if self.sec.SecItemUpdate(query, attrs) != 0:
                raise MailConfigError('钥匙串更新失败，请检查此项目的访问权限。')
        finally:
            for ref in (attrs, data, query):
                if ref:
                    self.cf.CFRelease(ref)


def account():
    return pwd.getpwuid(os.getuid()).pw_name


def load_config():
    try:
        return validate_config(json.loads(MailStore().read(account())))
    except (ClientError, ValueError, OSError, UnicodeError):
        raise MailConfigError('当前用户的项目发信凭据缺失、已锁定或无法读取。') from None


def enroll():
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise MailConfigError('请在本机交互终端运行。')
    def ask(prompt):
        return getpass.getpass(prompt).strip()
    print('以下设置均隐藏输入。每项填完按回车。')
    host = ask('邮件服务商的 SMTP 服务器域名：')
    security = ask('加密方式（输入 starttls 或 tls）：').lower()
    port = ask('邮件服务商指定的 SMTP 端口：')
    if not re.fullmatch(r'[0-9]{1,5}', port):
        raise MailConfigError('SMTP 端口无效。')
    username = ask('SMTP 登录用户名（通常是发信邮箱）：')
    password = getpass.getpass('SMTP 专用密码／应用专用密码（由邮件服务商签发）：')
    repeat = getpass.getpass('再次输入同一个 SMTP 专用密码／应用专用密码：')
    if not hmac.compare_digest(password.encode(), repeat.encode()):
        raise MailConfigError('两次输入的 SMTP 专用密码不一致。')
    config = validate_config(dict(schema=1, host=host, port=int(port), security=security,
                                  username=username, password=password,
                                  sender=ask('邮件服务商允许的发信地址：'),
                                  recipient=ask('你选择的告警收件地址：')))
    data = json.dumps(config, separators=(',', ':')).encode()
    store = MailStore()
    store.save(account(), data)
    if not hmac.compare_digest(data, store.read(account())):
        raise MailConfigError('钥匙串读回核验失败。')
    print('项目专用发信配置已保存到本机钥匙串，读回核验通过。')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['configure', 'status'])
    args = parser.parse_args()
    try:
        if args.action == 'configure':
            enroll()
        else:
            load_config()
            print('项目专用发信配置可读，字段校验通过。')
    except (ClientError, OSError, MailConfigError, EOFError, KeyboardInterrupt) as exc:
        print(str(exc) if isinstance(exc, MailConfigError) else '未完成，请检查本机终端和钥匙串权限。', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
