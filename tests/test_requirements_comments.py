"""pip's comment rule in requirements*.txt: '#' at the line start or after ANY whitespace starts a comment.
Run: python3 -m unittest discover -s tests"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "watcher"))

import patch_watch  # noqa: E402
from test_patch_watch import GHSA, Base  # noqa: E402

LONG = "see https://example.test/" + "x" * 3000
PIN = [("PyPI", "name", "1.2.3")]
URL_LINE = "pkg @ https://host.test/p.zip#sha256=abc"


def parse(text):
    return patch_watch.parse_lockfile("requirements.txt", text)


class CommentRuleTest(unittest.TestCase):
    CASES = {
        "space": ("name==1.2.3 # c", PIN),
        "tab": ("name==1.2.3\t# c", PIN),
        "several tabs": ("name==1.2.3\t\t\t# c", PIN),
        "tab and spaces": ("name==1.2.3 \t \t# c", PIN),
        "form feed": ("name==1.2.3\x0c# c", PIN),
        "vertical tab": ("name==1.2.3\x0b# c", PIN),
        "long comment after tab with URL": (f"name==1.2.3\t# {LONG}", PIN),
        "long comment after spaces with URL": (f"name==1.2.3  # {LONG}", PIN),
        "long comment after tab, no space after #": (f"name==1.2.3\t#{LONG}", PIN),
        "comment only": ("# name==1.2.3", []),
        "indented comment only": ("   \t# name==1.2.3 https://x.test/", []),
        "hash at line start": ("#name==1.2.3\nname==1.2.3", PIN),
        "marker then tab comment": ('name==1.2.3 ; python_version < "3.12"  \t# comment', PIN),
        "hash option then tab comment": ("name==1.2.3 --hash=sha256:abc \t# comment", PIN),
        "tab before option": ("name==1.2.3\t--hash=sha256:abc", PIN),
        "CRLF": ("name==1.2.3\t# c\r\nother==2.0\r\n", PIN + [("PyPI", "other", "2.0")]),
        "extras then tab comment": ("name[extra,other]==1.2.3\t# c", PIN),
        "marker with hash inside quotes": ('name==1.2.3 ; platform_machine == "x#y"', PIN),
        "empty file": ("", []),
        "only comments": ("# a\n\t# b\n\n  \n", []),
        "backslash continuation": ("name==1.2.3 \\\n    --hash=sha256:0\t# c", PIN),
        "backslash before tab comment": ("name==1.2.3 \\\t# c", PIN),
    }

    def test_table(self):
        for label, (text, expected) in self.CASES.items():
            with self.subTest(label):
                self.assertEqual(parse(text), expected)
                self.assertEqual(parse(text), expected)  # same input twice, same output

    def test_url_fragment_without_whitespace_is_kept(self):
        for text in (URL_LINE, URL_LINE + "\t# comment", URL_LINE + f"\t# {LONG}", URL_LINE + " # c"):
            with self.subTest(text[:60]):
                self.assertEqual(parse(text), [("PyPI", "pkg", None)])
        self.assertEqual(parse("https://h.test/p.zip#egg=eggy\t# c"), [("PyPI", "eggy", None)])
        self.assertEqual(patch_watch._strip_comment(URL_LINE + "\t# c"), URL_LINE)

    def test_hostile_line_is_linear(self):
        for line in ("\t#" * 500_000, "\t" * 1_000_000, "a#" * 500_000, "a\t" * 250_000 + "#" * 400_000,
                     "name==1.2.3" + "\t#" * 400_000):
            started = time.monotonic()
            parse(line)
            self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(parse("name==1.2.3" + "\t#" * 400_000), PIN)


class EndToEndTest(Base):
    def verdict(self, line):
        self.setUp()
        self.src.files = {"requirements.txt": line + "\n"}
        self.src.osv[("name", "1.2.3")] = [GHSA]
        self.src.vulns[GHSA] = {
            "id": GHSA, "modified": "1", "aliases": [],
            "affected": [{"package": {"ecosystem": "PyPI", "name": "name"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.4"}]}]}]}
        return self.statuses(self.cycle())

    def test_comment_does_not_change_pin_or_verification(self):
        plain = self.verdict("name==1.2.3")
        self.assertEqual(plain, [("name", "fix_available")])
        for suffix in ("\t# c", "\t\t \t# c", "\x0c# c", f"\t# {LONG}"):
            with self.subTest(suffix[:20]):
                self.assertEqual(self.verdict("name==1.2.3" + suffix), plain)


if __name__ == "__main__":
    unittest.main()
