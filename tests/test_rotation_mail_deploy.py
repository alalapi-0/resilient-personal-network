import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import rotation_mail_deploy as deploy


class MailDeploymentTests(unittest.TestCase):
    def test_remote_program_is_self_contained_and_static(self):
        data=Path(deploy.__file__).read_bytes().partition(b'\ndef main():')[0]
        compile(data+b'print(json.dumps(remote(json.load(sys.stdin))))','<server>','exec')
        self.assertNotIn(b'load_config',data)

    def test_missing_smtp_never_constructs_or_transmits_a_credential(self):
        with patch.object(deploy,'run') as run:
            self.assertIsNone(deploy.smtp_bytes(None))
            run.assert_not_called()

    def test_encryption_must_round_trip_before_writing(self):
        config=dict(schema=1,host='smtp.example.invalid',port=465,security='tls',username='test',
                    password='placeholder',sender='one@example.invalid',recipient='two@example.invalid')
        with patch.object(deploy,'contents',return_value=None),patch.object(deploy,'run',side_effect=[b'encrypted',b'wrong']):
            with self.assertRaises(ValueError):deploy.smtp_bytes(config)

    def test_rollback_refuses_unrelated_edits_before_any_service_or_file_operation(self):
        previous=[{'before':None,'after':['digest',0o644]} for p in deploy.TARGETS]
        with patch.object(deploy,'metadata',return_value=['external',0o644]),patch.object(deploy,'run') as run:
            with self.assertRaises(ValueError):deploy.restore({'files':previous})
            run.assert_not_called()


if __name__=='__main__':unittest.main()
