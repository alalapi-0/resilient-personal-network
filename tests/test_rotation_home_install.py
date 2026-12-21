import base64
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import rotation_home_install as installer
from rotation_home_probe import file_bytes


class Publication(unittest.TestCase):
    def test_partial_install_recovers_once_never_overwrites_concurrent_edit(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve()
            journal=root/'home-publication.json'
            old=b'original'
            new=b'proposed'
            first,second,*unused=sorted(installer.NAMES)
            rows={name:dict(original=base64.b64encode(old).decode() if name==first else None,
                            next=hashlib.sha256(new).hexdigest()) for name in installer.NAMES}
            installer.write(journal,json.dumps(rows).encode())
            installer.write(root/first,new)
            installer.write(root/second,b'unrelated')
            with self.assertRaises(ValueError):
                installer.recover(journal,file_bytes)
            self.assertEqual((root/second).read_bytes(),b'unrelated')
            self.assertEqual((root/first).read_bytes(),new)
            installer.write(root/second,new)
            installer.recover(journal,file_bytes)
            self.assertEqual((root/first).read_bytes(),old)
            self.assertFalse((root/second).exists())
            self.assertFalse(journal.exists())
            installer.recover(journal,file_bytes)
