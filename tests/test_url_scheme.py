"""Tests for the http(s) scheme allowlist on urlopen calls. Run: python3 -m unittest discover -s tests"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "watcher"))

import watch  # noqa: E402

BAD_URLS = ["file:///etc/passwd", "ftp://example.com/x", "httpfoo://example.com/x"]


class NotifierPostSchemeTest(unittest.TestCase):
    def test_non_http_scheme_is_never_opened(self):
        for url in BAD_URLS:
            with self.subTest(url=url), mock.patch.object(watch.urllib.request, "urlopen") as urlopen:
                watch.Notifier._post(url, {"text": "x"})  # logs the failure, must not raise
                urlopen.assert_not_called()

    def test_https_and_http_are_opened(self):
        for url in ["https://hooks.example.com/x", "http://localhost:9000/x"]:
            with self.subTest(url=url), mock.patch.object(watch.urllib.request, "urlopen") as urlopen:
                watch.Notifier._post(url, {"text": "x"})
                urlopen.assert_called_once()


class GitHubRequestSchemeTest(unittest.TestCase):
    def test_non_http_absolute_url_is_never_opened(self):
        gh = watch.GitHub("token")
        # file:// and ftp:// paths are prefixed with API (stay https); only "http*" lookalikes reach urlopen as-is
        for url in ["httpfoo://example.com/x", "http-evil://example.com/x"]:
            with self.subTest(url=url), mock.patch.object(watch.urllib.request, "urlopen") as urlopen:
                with self.assertRaises(ValueError):
                    gh.request("GET", url)
                urlopen.assert_not_called()

    def test_relative_path_goes_to_github_api(self):
        gh = watch.GitHub("token")
        with mock.patch.object(watch.urllib.request, "urlopen") as urlopen:
            urlopen.return_value.__enter__.return_value.read.return_value = b"{}"
            urlopen.return_value.__enter__.return_value.headers = {}
            gh.request("GET", "/repos/a/b")
            self.assertEqual(urlopen.call_args[0][0].full_url, "https://api.github.com/repos/a/b")


class FingerprintTest(unittest.TestCase):
    def test_fingerprint_is_stable(self):
        # existing issues are matched by this value, so it must never change
        self.assertEqual(watch.fingerprint("a", "b"), "9abe6de24a871364")


if __name__ == "__main__":
    unittest.main()
