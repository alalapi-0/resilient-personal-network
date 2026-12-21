import socket
import struct
import unittest
from unittest.mock import Mock, patch

from scripts.lib import rotation_cloud_network as n
from scripts import vultr_candidate as v


def packet(ip='1.1.1.1',flags=0x8180):
    question=b'\x03api\x05vultr\x03com\x00\x00\x01\x00\x01'
    return (struct.pack('!6H',123,flags,1,1,0,0)+question
            + b'\xc0\x0c'+struct.pack('!HHIH',1,1,60,4)+socket.inet_aton(ip))


class TransportTests(unittest.TestCase):
    def test_accepts_only_question_bound_global_a_records(self):
        self.assertEqual(n.parse_dns(packet(),123,n.API_HOST),('1.1.1.1',))
        for body,tx,host in [(packet(),124,n.API_HOST),(packet(),'123',n.API_HOST),
                             (packet(),123,'other.test'),(packet('198.18.0.1'),123,n.API_HOST),
                             (packet(flags=0x8380),123,n.API_HOST),(packet()[:-1],123,n.API_HOST)]:
            with self.assertRaises(n.TransportUnavailable):
                n.parse_dns(body,tx,host)

    def test_only_hardware_port_scoped_dns_is_eligible(self):
        def cmd(args):
            if 'networksetup' in args[0]:
                return 'Hardware Port: Wi-Fi\nDevice: en2\nHardware Port: Virtual\nDevice: bridge0\n'
            if 'netstat' in args[0]:
                return 'default value UGScg utun9\ndefault value UGScIg en2\n'
            if 'scutil' in args[0]:
                return ('resolver #1\n  nameserver[0] : 198.18.0.2\nDNS configuration (for scoped queries)\n'
                        'resolver #1\n  nameserver[0] : 10.0.0.53\n  if_index : 2 (en2)\n'
                        'resolver #2\n  nameserver[0] : 198.18.0.2\n  if_index : 11 (utun9)\n')
            return '10.0.0.1\n'
        with patch.object(n,'command',side_effect=cmd),patch.object(n.socket,'if_nametoindex',return_value=7):
            self.assertEqual(n.network(),[(7,'10.0.0.1',['10.0.0.53'])])

    def test_missing_bound_socket_option_never_becomes_physical(self):
        sock=Mock()
        sock.getsockopt.return_value=3
        with self.assertRaises(n.TransportUnavailable):
            n.bind_interface(sock,1,'10.0.0.1')
        sock.bind.assert_not_called()

    def test_standard_tls_fallback_only_during_connection_setup(self):
        with patch.object(n.PhysicalHTTPS,'connect_physical',side_effect=OSError()), \
                patch.object(n.http.client.HTTPSConnection,'connect') as fallback:
            obj=n.PhysicalHTTPS(n.API_HOST)
            self.assertTrue(obj._context.check_hostname)
            self.assertEqual(obj._context.verify_mode,n.ssl.CERT_REQUIRED)
            obj.connect()
            fallback.assert_called_once()
            with self.assertRaises(n.TransportUnavailable):
                n.PhysicalHTTPS(n.API_HOST,physical_only=True).connect()
            fallback.assert_called_once()

    def test_http_post_transport_failure_has_no_second_request(self):
        connection=Mock()
        connection.request.side_effect=TimeoutError()
        with patch.object(v.sys,'platform','darwin'),patch.object(n,'PhysicalHTTPS',return_value=connection):
            with self.assertRaises(TimeoutError):
                v.API('fixture').request('POST','/instances',dict(label='fixture'))
        self.assertEqual(connection.request.call_count,1)
        connection.close.assert_called_once()


if __name__=='__main__':
    unittest.main()
