"""Error reporting to Sentry: the real SDK against a local stand-in, one process per scenario."""
import ast
import gzip
import http.server
import importlib.util
import os
import re
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WATCHER = ROOT / "watcher"
RELEASE = "0123456789012345678901234567890123456789"  # all digits: looks like a phone number
SECRETS = ["jan.novak@example.com", "+420 777 123 456", "Jan Novak", "ghp_abcdefghijklmnop",
           "sessionid=c00kie", "card=4111-body", "?q=querysecret"]
LEAKY = " ".join(SECRETS)
HAS_SDK = importlib.util.find_spec("sentry_sdk") is not None


class FakeSentry(http.server.ThreadingHTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.bodies = []
        self.status = 200

    @property
    def dsn(self):
        return f"http://public@127.0.0.1:{self.server_address[1]}/1"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers["Content-Length"]))
        encoding = self.headers.get("Content-Encoding")
        if encoding == "gzip":
            body = gzip.decompress(body)
        elif encoding == "br":
            import brotli
            body = brotli.decompress(body)
        self.server.bodies.append(body.decode())
        self.send_response(self.server.status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


@unittest.skipUnless(HAS_SDK or os.environ.get("CI"), "sentry-sdk is not installed")
class ErrorReportingTest(unittest.TestCase):
    def setUp(self):
        self.sentry = FakeSentry()
        self.addCleanup(self.sentry.server_close)
        self.addCleanup(self.sentry.shutdown)
        threading.Thread(target=self.sentry.serve_forever, daemon=True).start()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = tmp.name

    def env(self, **extra):
        env = {k: v for k, v in os.environ.items() if not k.startswith("SENTRY_")}
        env.update(SENTRY_DSN=self.sentry.dsn, SENTRY_ENVIRONMENT="testing", SENTRY_RELEASE=RELEASE,
                   STATE_DIR=self.state, NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
        env.update(extra)
        return env

    def python(self, code, **env):
        prelude = f"import sys; sys.path.insert(0, {str(WATCHER)!r})\nimport error_reporting\nerror_reporting.init()\n"
        return subprocess.run([sys.executable, "-c", prelude + textwrap.dedent(code)], env=self.env(**env),
                              capture_output=True, text=True, timeout=60)

    def watch(self, *args, **env):
        return subprocess.run([sys.executable, str(WATCHER / "watch.py"), *args], env=self.env(**env),
                              capture_output=True, text=True, timeout=60)

    def sent(self):
        return "\n".join(self.sentry.bodies)

    def assert_tagged(self, count=1):
        self.assertEqual(len(self.sentry.bodies), count, self.sent())
        for body in self.sentry.bodies:
            self.assertIn('"environment":"testing"', body)
            self.assertIn(f'"release":"{RELEASE}"', body)

    def assert_clean(self):
        for secret in SECRETS:
            self.assertNotIn(secret, self.sent())

    def test_unhandled_error_arrives_with_environment_and_release(self):
        p = self.python("raise ValueError('boom')")
        self.assertEqual(p.returncode, 1)
        self.assert_tagged()
        self.assertIn('"type":"ValueError"', self.sent())

    def test_unhandled_error_in_a_thread_arrives(self):
        self.python("""
            import threading
            def work():
                raise KeyError('x')
            t = threading.Thread(target=work)
            t.start()
            t.join()
        """)
        self.assert_tagged()

    def test_caught_watcher_error_is_reported(self):
        p = self.python("""
            import argparse, watch
            def broken(*a):
                raise RuntimeError('boom')
            watch.load_repos = lambda: [dict(watch.DEFAULTS, repo='o/r')]
            watch.ai_pass = broken
            args = argparse.Namespace(repo=None, force_scan=False, dry_run=True)
            watch.one_pass(None, 'x', args, {'o/r': {'last_scan': 9e12}})
        """)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assert_tagged()
        self.assertIn('"type":"RuntimeError"', self.sent())

    def test_failed_patch_check_is_reported(self):
        p = self.python("""
            import os, patch_watch
            def broken():
                raise RuntimeError('boom')
            patch_watch.PatchWatch(broken, None, 't', print, os.environ['STATE_DIR'], dry_run=True).run_once()
        """)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assert_tagged()

    def test_personal_data_never_leaves_the_application(self):
        self.python(f"""
            import sentry_sdk
            LEAKY = {LEAKY!r}
            with sentry_sdk.new_scope() as scope:
                scope.set_user({{'email': LEAKY, 'ip_address': '10.1.2.3'}})
                scope.set_extra('request_body', LEAKY)
                scope.set_tag('cookie', 'sessionid=c00kie')
                scope.set_context('request', {{'data': LEAKY}})
                scope.add_breadcrumb(message=LEAKY)
                scope.add_event_processor(lambda event, hint: dict(event, request={{
                    'url': 'https://app.example/?q=querysecret', 'query_string': 'q=querysecret',
                    'cookies': {{'sessionid': 'c00kie'}}, 'headers': {{'Cookie': 'sessionid=c00kie'}},
                    'data': 'card=4111-body'}}))
                try:
                    local_variable = LEAKY
                    raise RuntimeError(LEAKY)
                except RuntimeError as e:
                    error_reporting.report(e)
            sentry_sdk.capture_message(LEAKY, level='error')
            sentry_sdk.capture_message('ORCA-SENTRY-TEST testing ' + LEAKY, level='error')
        """, SENTRY_ENVIRONMENT="testing")
        self.assert_tagged(2)  # both messages become "[removed]", so the second one is a repeat
        self.assert_clean()
        self.assertNotIn("10.1.2.3", self.sent())
        self.assertNotIn(socket.gethostname(), self.sent())
        self.assertNotIn(str(ROOT), self.sent())

    def test_non_error_events_are_dropped(self):
        p = self.python(f"""
            import sentry_sdk
            test = 'ORCA-SENTRY-TEST testing {RELEASE}'
            sentry_sdk.capture_message('hello')
            for level in ('debug', 'info', 'warning'):
                sentry_sdk.capture_message('hello ' + level, level=level)
                with sentry_sdk.new_scope() as scope:
                    scope.set_level(level)
                    sentry_sdk.capture_exception(ValueError(level))
            sentry_sdk.capture_message('ORCA-SENTRY-TEST testing other', level='info')
            sentry_sdk.capture_message(test + ' ', level='info')
            sentry_sdk.capture_message(test, level='warning')
        """)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.sentry.bodies, [])

    def test_scan_failure_arrives_with_a_stack_trace(self):
        p = self.python("""
            import watch
            watch.clone = lambda *a, **k: ('0' * 40, 'main')
            watch.scan_osv = lambda *a: (False, [])
            watch.scan_semgrep = lambda *a: (True, [])
            watch.ensure_labels = watch.sync_issues = lambda *a: None
            watch.scan_repo(None, dict(watch.DEFAULTS, repo='o/r', trivy_fs=False), 't')
        """)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assert_tagged()
        self.assertIn('"type":"ScanFailed"', self.sent())
        self.assertIn('"function":"scan_repo"', self.sent())
        self.assertIn('"fingerprint":["scan-failed","osv"]', self.sent())

    def test_failing_filter_drops_the_event(self):
        p = self.python("""
            def broken(*a):
                raise RuntimeError('filter')
            error_reporting._clean = broken
            error_reporting.report(ValueError('jan.novak@example.com'))
        """)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.sentry.bodies, [])

    def test_repeating_error_is_sent_once(self):
        self.python("""
            for i in range(5):
                try:
                    raise ValueError(str(i))
                except ValueError as e:
                    error_reporting.report(e)
        """)
        self.assert_tagged()

    def test_expected_errors_are_ignored(self):
        p = self.python("""
            import urllib.error, watch, patch_watch
            for e in (watch.GitHubError('no', 404), watch.GitHubError('no', 403),
                      urllib.error.HTTPError('http://x', 404, 'no', {}, None),
                      urllib.error.URLError(TimeoutError()), ConnectionResetError(), TimeoutError(),
                      patch_watch.Unavailable('later', deferred=True), KeyboardInterrupt()):
                error_reporting.report(e)
        """)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.sentry.bodies, [])

    def test_empty_dsn_sends_nothing_and_application_works(self):
        p = self.python("error_reporting.report(ValueError('x')); print('ok')", SENTRY_DSN="")
        self.assertEqual((p.returncode, p.stdout.strip(), p.stderr), (0, "ok", ""))
        self.assertEqual(self.watch("--notify-event", "self_update", SENTRY_DSN="").returncode, 0)
        self.assertEqual(self.sentry.bodies, [])

    def test_unreachable_sentry_does_not_break_or_stall_the_application(self):
        silent = socket.socket()  # accepts connections and never answers
        self.addCleanup(silent.close)
        silent.bind(("127.0.0.1", 0))
        silent.listen()
        for port in (silent.getsockname()[1], 1):
            started = time.monotonic()
            p = self.python("error_reporting.report(ValueError('x')); print('ok')",
                            SENTRY_DSN=f"http://public@127.0.0.1:{port}/1")
            self.assertEqual((p.returncode, p.stdout.strip()), (0, "ok"), p.stderr)
            self.assertLess(time.monotonic() - started, 15)

    def test_malformed_dsn_is_not_printed_and_application_works(self):
        p = self.python("print('ok')", SENTRY_DSN="not-a-dsn-SECRETKEY")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("ok", p.stdout)
        self.assertNotIn("SECRETKEY", p.stdout + p.stderr)

    def test_command_sends_the_exact_test_message(self):
        p = self.watch("--sentry-test")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assert_tagged()
        self.assertIn(f'"message":"ORCA-SENTRY-TEST testing {RELEASE}"', self.sent())
        self.assertIn('"level":"info"', self.sent())
        self.assertNotIn('"exception"', self.sent())
        self.assertNotIn('"threads"', self.sent())

    def assert_test_event_fails(self, **env):
        for flag in ("--sentry-test", "--sentry-test-deploy"):
            started = time.monotonic()
            p = self.watch(flag, SENTRY_RELEASE=f"{RELEASE}{flag}.{time.monotonic_ns()}", **env)  # the marker allows one try per release
            self.assertEqual(p.returncode, 1, (flag, env, p.stderr))
            self.assertIn("Sentry test event not sent", p.stderr)
            self.assertLess(time.monotonic() - started, 20)

    def test_command_fails_when_sentry_rejects_the_event(self):
        for status in (401, 429, 500):
            self.sentry.status = status
            self.assert_test_event_fails()

    def test_command_fails_when_sentry_is_unreachable(self):
        silent = socket.socket()  # accepts connections and never answers
        self.addCleanup(silent.close)
        silent.bind(("127.0.0.1", 0))
        silent.listen()
        for port in (silent.getsockname()[1], 1):
            self.assert_test_event_fails(SENTRY_DSN=f"http://public@127.0.0.1:{port}/1")

    def test_command_fails_when_the_filter_drops_the_event(self):
        p = self.python("""
            def broken(*a):
                raise RuntimeError('filter')
            error_reporting._clean = broken
            print(error_reporting.send_test())
        """)
        self.assertIn("dropped", p.stdout, p.stderr)
        self.assertEqual(self.sentry.bodies, [])

    def test_command_refuses_an_unknown_environment_or_release(self):
        for env in ({"SENTRY_ENVIRONMENT": "staging"}, {"SENTRY_RELEASE": ""},
                    {"SENTRY_RELEASE": "a b"}, {"SENTRY_DSN": ""}):
            self.assertNotEqual(self.watch("--sentry-test", **env).returncode, 0, env)
        self.assertEqual(self.sentry.bodies, [])

    def test_deploy_test_runs_on_testing_once_per_release(self):
        for _ in range(2):
            self.assertEqual(self.watch("--sentry-test-deploy").returncode, 0)
        self.assert_tagged()
        self.assertEqual(self.watch("--sentry-test-deploy", SENTRY_ENVIRONMENT="production",
                                    SENTRY_RELEASE="other").returncode, 0)
        self.assertEqual(self.watch("--sentry-test-deploy", SENTRY_DSN="", SENTRY_RELEASE="other").returncode, 0)
        self.assertEqual(len(self.sentry.bodies), 1)

    def test_ai_subprocess_does_not_get_the_dsn(self):
        p = self.python("import watch; print(any(k.startswith('SENTRY_') for k in watch.claude_env()))")
        self.assertEqual(p.stdout.strip(), "False", p.stderr)


class DeploymentScriptTest(unittest.TestCase):
    """Deployment bakes the release in and only logs a failing test event."""

    def test_self_update_sends_test_event_after_deploy_and_ignores_its_failure(self):
        script = (ROOT / "scripts" / "self-update.sh").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            (root / "scripts" / "self-update.sh").write_text(script)
            stub = root / "compose"
            stub.write_text('#!/bin/sh\necho "$SENTRY_RELEASE $*" >> calls.log\n'
                            'case "$*" in *sentry*) exit 1;; esac\n')
            stub.chmod(0o755)
            git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-C", tmp]
            for args in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "x"]):
                subprocess.run(git + args, check=True, capture_output=True)
            sha = subprocess.run(git + ["rev-parse", "HEAD"], check=True, capture_output=True,
                                 text=True).stdout.strip()
            (root / "docker").write_text("#!/bin/sh\n")
            (root / "docker").chmod(0o755)
            # the script resets PATH; keep the real docker (image prune) out of the test
            patched = re.sub(r'^export PATH=.*$', f'export PATH="{tmp}:/usr/bin:/bin"', script, flags=re.M)
            (root / "scripts" / "self-update.sh").write_text(patched)
            p = subprocess.run(["bash", "scripts/self-update.sh"], cwd=tmp, timeout=60,
                               env={"PATH": os.environ["PATH"], "COMPOSE": str(stub)})
            calls = (root / "calls.log").read_text().splitlines()
            self.assertEqual(p.returncode, 0)
            up = calls.index(f"{sha} up -d --remove-orphans")
            self.assertGreater(calls.index(f"{sha} run --rm --no-deps watcher --sentry-test-deploy"), up)
            self.assertIn("Sentry test event failed", (root / "state" / "self-update.log").read_text())

    def test_make_update_releases_the_commit_it_pulled(self):
        with tempfile.TemporaryDirectory() as tmp:
            origin, checkout = Path(tmp, "origin"), Path(tmp, "checkout")
            env = {k: v for k, v in os.environ.items() if not k.startswith(("SENTRY_", "GIT_", "MAKE"))}

            def git(cwd, *args):
                return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-C", str(cwd),
                                       *args], check=True, capture_output=True, text=True, env=env).stdout.strip()

            origin.mkdir()
            git(origin, "init", "-q")
            (origin / "Makefile").write_text((ROOT / "Makefile").read_text())
            git(origin, "add", "Makefile")
            git(origin, "commit", "-q", "-m", "a")
            git(tmp, "clone", "-q", str(origin), str(checkout))
            git(origin, "commit", "-q", "--allow-empty", "-m", "b")
            new = git(origin, "rev-parse", "HEAD")
            (checkout / ".env").write_text("GITHUB_TOKEN=x\n")
            (checkout / "repos.json").write_text("{}")
            stub = checkout / "compose"
            stub.write_text('#!/bin/sh\necho "$SENTRY_RELEASE $*" >> calls.log\n')
            stub.chmod(0o755)
            p = subprocess.run(["make", "update", "COMPOSE=./compose"], cwd=checkout, env=env,
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, 0, p.stderr)
            calls = (checkout / "calls.log").read_text().splitlines()
            self.assertIn(f"{new} up -d --build", calls)
            self.assertIn(f"{new} run --rm --no-deps watcher --sentry-test-deploy", calls)

    def test_reported_exceptions_are_never_built_in_place(self):
        """An exception that was never raised has no stack trace."""
        for path in WATCHER.glob("*.py"):
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.Call) and getattr(node.func, "attr", None) == "report" \
                        and getattr(node.func.value, "id", None) == "error_reporting":
                    self.assertIsInstance(node.args[0], ast.Name, f"{path.name}:{node.lineno}")

    def test_release_is_baked_into_the_image_by_compose_and_make(self):
        self.assertIn("SENTRY_RELEASE: ${SENTRY_RELEASE:-}", (ROOT / "docker-compose.yml").read_text())
        self.assertIn("ENV SENTRY_RELEASE=$SENTRY_RELEASE", (WATCHER / "Dockerfile").read_text())
        self.assertIn("export SENTRY_RELEASE", (ROOT / "Makefile").read_text())


if __name__ == "__main__":
    unittest.main()
