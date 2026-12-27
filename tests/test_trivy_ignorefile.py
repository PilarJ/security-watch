"""scan_trivy_fs must hand the repo's own ignore file to trivy. Run: python3 -m unittest discover -s tests"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "watcher"))

import watch  # noqa: E402


def trivy_args_for(clone):
    with mock.patch.object(watch, "_trivy", return_value={}) as fake:
        watch.scan_trivy_fs(clone, ["misconfig"], ["HIGH"])
    return fake.call_args.args[0]


class TrivyIgnorefileTest(unittest.TestCase):
    def test_ignorefile_is_passed_when_present(self):
        for name in (".trivyignore.yaml", ".trivyignore"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as clone:
                ignore = os.path.join(clone, name)
                open(ignore, "w").close()
                args = trivy_args_for(clone)
                self.assertEqual(args[args.index("--ignorefile") + 1], ignore)
                self.assertEqual(args[-1], clone)

    def test_no_ignorefile_flag_without_file(self):
        with tempfile.TemporaryDirectory() as clone:
            self.assertNotIn("--ignorefile", trivy_args_for(clone))


if __name__ == "__main__":
    unittest.main()
