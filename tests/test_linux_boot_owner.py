"""Run the owner handoff entirely on fixtures, without any actual SSH or system authentication."""
import io
import json
import os
from pathlib import Path
import shlex
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from test_linux_node_runtime import module


class Handoff(unittest.TestCase):
    def setUp(self):
        self.m = m = module('handoff','scripts/maintain_linux_boot.py')
        self.registry = Mock()
        self.registry.load.return_value=({'endpoint':'192.0.2.1'},'a'*64)
        self.transport = Mock()
        self.transport.verified_backup_argv.return_value=[
            '/usr/bin/ssh','-T','-o','StrictHostKeyChecking=yes','-o','BatchMode=yes','lab-linux-backup']
        self.program = m.module('probe',m.contents(m.INSPECT)['rotation_home_probe.py'])
        orig, target = next(iter(self.program.BOOT_BUILDS.items()))
        self.current = dict(invocation='a'*32, original_sha=orig, target_sha=target,
            generation=m.sha(b'192.0.2.1'),revision='a'*64,transaction='e'*64,manifest_sha='1'*64,
            family='ipv4',management='9'*64,normal_service='2'*64,program='original',
            binding=1, helpers='c'*64,publication='b'*64,next_step='review_install')
        m.subprocess=Mock()
        m.subprocess.run.side_effect=AssertionError('no external operations')

    def test_probe_publication_uses_system_dbus_without_a_terminal(self):
        m = self.m
        files = m.contents((*m.INSPECT,'rotation_home_protocol.py'))
        def call(args,*,input,capture_output,timeout):
            self.assertEqual(args[-2:],['lab-linux-backup','/usr/bin/python3 -IB -'])
            self.assertIn('-T',args)
            self.assertIn('ForwardAgent=no',args)
            self.assertIn('ClearAllForwardings=yes',args)
            self.assertNotIn('-t',args)
            self.assertTrue(capture_output)
            self.assertEqual(timeout,97)
            compile(input,'<publish>','exec')
            return SimpleNamespace(returncode=0,stdout=b'home_probe_installed_healthy\n')
        m.subprocess.run.side_effect=call
        m.publish(self.registry,self.transport,self.current,'upgraded',files)
        self.assertEqual(m.subprocess.run.call_count,1)

    def test_inspection_has_no_privileged_action_and_rejects_bad_receipts(self):
        m=self.m
        def read(args,*,input,capture_output,timeout):
            self.assertIn('ForwardAgent=no', args)
            self.assertIn('ClearAllForwardings=yes', args)
            self.assertEqual(args[-2:],['lab-linux-backup','/usr/bin/python3 -ISB -'])
            self.assertIn('-T',args)
            self.assertTrue(capture_output)
            self.assertLessEqual(timeout,50)
            compile(input,'<inspect>','exec')
            return SimpleNamespace(returncode=0,stdout=json.dumps(current).encode())
        m.subprocess.run.side_effect=read
        current=self.current
        self.assertEqual(m.inspect(self.registry,self.transport),self.current)
        for changed in (dict(invocation='0'*32),dict(binding=True),dict(target_sha='1'*64),
                        dict(extra=1),dict(revision='7'*64),dict(next_step='verify_only')):
            current=dict(self.current,**changed)
            with self.assertRaises(m.Unconfirmed):
                m.inspect(self.registry,self.transport)
        self.transport.verified_backup_argv.return_value[-1]='another'
        with self.assertRaises(m.Unconfirmed):
            m.inspect(self.registry,self.transport)
        self.transport.ssh_argv.assert_not_called()

    def test_non_foreground_stops_before_any_action(self):
        m=self.m
        m.foreground=lambda:False
        with self.assertRaises(m.Unconfirmed):
            m.terminal_step({},self.current,'install',Mock(),'')
        with self.assertRaises(m.Unconfirmed):
            m.terminal_call(self.registry,self.transport,self.current,'install','')
        m.subprocess.run.assert_not_called()

    def test_packed_owner_command_reaches_exact_fixed_entry_without_a_password_pipe(self):
        m=self.m
        idle_source="def idle(): return ('service', '0')"
        def send(args,**opts):
            self.assertEqual(set(opts),{'timeout'})
            self.assertIn('-t',args)
            self.assertNotIn('-T',args)
            self.assertIn('ForwardAgent=no',args)
            self.assertEqual(args[-2],'lab-linux-backup')
            self.assertLess(len(args[-1]),112000)
            command=shlex.split(args[-1])
            self.assertEqual(command[:-1],['/usr/bin/python3','-I','-S','-B','-c'])
            # Intercept the terminal entry before executing any remote action.
            def unpack(body, label, mode):
                raw=body.decode()
                self.assertTrue(raw.endswith(')'))
                return compile(raw[:raw.rindex('\nterminal_step(')],label,mode)
            ns={'compile':unpack}
            exec(command[-1],ns)
            self.assertEqual(ns['idle'](),('service','0'))
            self.assertEqual(ns['files'],m.contents(m.SYSTEM))
            return SimpleNamespace(returncode=0)
        m.sys=SimpleNamespace(platform='darwin')
        m.os=Mock(wraps=os)
        m.os.getuid.return_value=m.os.geteuid.return_value=1234
        m.foreground=lambda:True
        m.subprocess.run.side_effect=send
        self.assertIs(m.terminal_call(self.registry,self.transport,self.current,'install',idle_source),
                      m.VERIFIED_TERMINAL_EXIT)
        m.subprocess.run.side_effect=None
        m.subprocess.run.return_value=SimpleNamespace(returncode=1)
        with self.assertRaisesRegex(m.Unconfirmed,'inspect_system'):
            m.terminal_call(self.registry,self.transport,self.current,'install',idle_source)

    def test_authenticated_step_is_pinned_and_a_busy_gateway_prevents_it(self):
        m=self.m
        m.os=Mock(wraps=os)
        m.os.getuid.return_value=m.os.geteuid.return_value=1234
        m.foreground=lambda:True
        m.worker=Mock(return_value=self.current)
        files=m.contents(m.SYSTEM)
        source=m.program_text()+"\ndef idle(): return ('service','0')"
        m.subprocess.run.side_effect=None
        m.subprocess.run.return_value=SimpleNamespace(returncode=0)
        with self.assertRaisesRegex(m.Unconfirmed,'window_changed'):
            m.terminal_step(files,self.current,'install',Mock(side_effect=[('service','0'),('service','1')]),source)
        m.subprocess.run.assert_not_called()
        staged=[]
        def verify(args,*,cwd,timeout):
            path=Path(cwd)/'boot-owner.py'
            staged.append(path)
            self.assertEqual(args[:6],['/usr/bin/sudo','/usr/bin/python3','-I','-S','-B','-c'])
            self.assertEqual(args[7],m.sha(path.read_bytes()))
            self.assertEqual(path.stat().st_mode&0o777,0o400)
            self.assertEqual(Path(cwd).stat().st_mode&0o777,0o700)
            compile(args[6],'<verifier>','exec')
            compile(path.read_bytes(),'<authenticated>','exec')
            return SimpleNamespace(returncode=0)
        m.subprocess.run.side_effect=verify
        m.terminal_step(files,self.current,'install',lambda:('service','0'),source)
        self.assertFalse(staged[0].exists())

    def test_remote_inspection_does_not_print_uncontrolled_errors(self):
        m=self.m
        with patch.object(m,'worker',side_effect=ValueError('private')), patch('sys.stdout',new_callable=io.StringIO) as out:
            m.remote_inspection({},'revision','generation')
        self.assertEqual(json.loads(out.getvalue()),{'issue':'enrollment_unconfirmed'})
