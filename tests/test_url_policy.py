"""URL policy on every hop, against real local HTTP servers. Run: python3 -m unittest discover -s tests"""
import http.server
import os
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "watcher"))

import watch  # noqa: E402

SECRET = "s3cr3t-token"


class Server:
    """Records (path, Authorization) of every request; /to?<url> redirects there."""

    def __init__(self, test):
        self.seen = seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get("Authorization")))
                _, sep, target = self.path.partition("?to=")
                self.send_response(302 if sep else 200)
                if sep:
                    self.send_header("Location", target.split("&")[0])
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            do_POST = do_GET

            def log_message(self, *args):
                pass

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        test.addCleanup(httpd.server_close)
        test.addCleanup(httpd.shutdown)
        self.port = httpd.server_port
        self.url = f"http://127.0.0.1:{self.port}"


class LocalServerTest(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ, {"no_proxy": "*", "NO_PROXY": "*"})
        env.start()
        self.addCleanup(env.stop)
        self.api = Server(self)
        self.other = Server(self)
        # same server under another host name, a different port, and non-http schemes
        self.foreign = [f"{self.other.url}/x", f"http://localhost:{self.api.port}/x",
                        "ftp://127.0.0.1:1/x", "file:///etc/passwd"]


class GitHubCredentialTest(LocalServerTest):
    def request(self, path):
        with mock.patch.object(watch, "API", self.api.url):
            return watch.GitHub(SECRET).request("GET", path)

    def test_redirect_off_origin_is_refused(self):
        for target in self.foreign:
            with self.subTest(target=target):
                self.api.seen.clear()
                with self.assertRaises((ValueError, RuntimeError)):
                    self.request(f"/r?to={target}")
                self.assertEqual(len(self.api.seen), 1)
                self.assertEqual(self.other.seen, [])

    def test_second_hop_is_checked_too(self):
        with self.assertRaises(ValueError):
            self.request(f"/r?to=/r2?to={self.other.url}/x")
        self.assertEqual(len(self.api.seen), 2)
        self.assertEqual(self.other.seen, [])

    def test_same_origin_redirect_keeps_the_token(self):
        self.request("/r?to=/moved")
        self.assertEqual(self.api.seen[-1], ("/moved", f"Bearer {SECRET}"))

    def test_token_is_not_sent_to_another_origin_directly(self):
        # absolute URLs arrive from the Link header; a path without "/" turns API into userinfo
        for path in [f"{self.other.url}/x", f"@127.0.0.1:{self.other.port}/x"]:
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    self.request(path)
                self.assertEqual(self.other.seen, [])


class NotifierRedirectTest(LocalServerTest):
    def test_redirect_off_origin_is_refused_and_not_logged(self):
        for target in self.foreign:
            with self.subTest(target=target), mock.patch.object(watch, "log") as log:
                watch.Notifier._post(f"{self.api.url}/bot{SECRET}?to={target}", {"text": "x"})
                self.assertEqual(self.other.seen, [])
                log.assert_called_once()
                self.assertNotIn(SECRET, log.call_args[0][0])
                self.assertNotIn(target, log.call_args[0][0])


class NotifierMalformedUrlTest(unittest.TestCase):
    def test_no_crash_and_no_secret_in_log(self):
        urls = [
            f"https://[{SECRET}",                        # urlparse itself raises
            f"https://host:{SECRET}/x",                  # nonnumeric port
            f"https://user:{SECRET}@[::1/x",
            f"https://user:{SECRET}@127.0.0.1:1/x",      # userinfo
            f"{SECRET}:whatever",                        # secret parsed as scheme
            f"https:/bot{SECRET}/sendMessage",           # no host
            f"https://127.0.0.1:1/a b{SECRET}",          # control/space in path
            SECRET,
            "",
        ]
        for url in urls:
            with self.subTest(url=url), mock.patch.object(watch, "log") as log, \
                    mock.patch.dict(os.environ, {"no_proxy": "*", "NO_PROXY": "*"}):
                watch.Notifier._post(url, {"text": "x"})  # must not raise
                log.assert_called_once()
                self.assertNotIn(SECRET.lower(), log.call_args[0][0].lower())


if __name__ == "__main__":
    unittest.main()
