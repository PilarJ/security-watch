"""Tests for the patch-availability check. Run: python3 -m unittest discover -s tests"""
import base64
import json
import os
import sys
import tempfile
import time
import threading
import unittest
import urllib.parse
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "watcher"))

import patch_watch  # noqa: E402
import watch  # noqa: E402

REPO = "your-org/app"
GHSA = "GHSA-aaaa-bbbb-cccc"
CVE = "CVE-2030-0001"


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


class FakeSources:
    """In-memory GitHub + OSV behind the module's `fetch` function."""

    def __init__(self):
        self.files = {"composer.lock": composer(("acme/lib", "1.0.0"))}
        self.osv = {}          # (name, version) -> [vuln id]
        self.vulns = {}        # id -> OSV record
        self.ghsa = []         # global advisories
        self.repo_advisories = []
        self.releases = []
        self.down = set()      # substrings of URLs that fail
        self.responses = {}    # substring -> (status, headers, body)
        self.calls = []
        self.posts = []
        self.fail_posts = False

    def publish(self, fixed=None, modified="1"):
        events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
        self.osv[("acme/lib", "1.0.0")] = [GHSA]
        self.vulns[GHSA] = {
            "id": GHSA, "modified": modified, "aliases": [CVE],
            "affected": [{"package": {"ecosystem": "Packagist", "name": "acme/lib"},
                          "ranges": [{"type": "ECOSYSTEM", "events": events}]}],
        }
        self.ghsa = [{
            "ghsa_id": GHSA, "cve_id": CVE, "html_url": "https://github.com/advisories/" + GHSA,
            "withdrawn_at": None,
            "vulnerabilities": [{"package": {"ecosystem": "composer", "name": "acme/lib"},
                                 "vulnerable_version_range": f"< {fixed}" if fixed else ">= 0",
                                 "first_patched_version": fixed}],
        }]

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append((method, url, headers))
        if "hooks.slack" in url:
            if self.fail_posts:
                raise OSError("slack down")
            self.posts.append(json.loads(body)["text"])
            return 200, {}, b"ok"
        for part in self.down:
            if part in url:
                raise OSError("unreachable")
        for part, resp in self.responses.items():
            if part in url:
                return resp
        payload = self.route(method, url, body)
        raw = json.dumps(payload).encode()
        etag = f'"{hash(raw)}"'
        if method == "GET" and headers.get("If-None-Match") == etag:
            return 304, {}, b""
        return 200, {"ETag": etag}, raw

    def route(self, method, url, body):
        path = urllib.parse.urlparse(url).path
        if "/git/trees/" in path:
            return {"truncated": False, "tree": [
                {"path": p, "type": "blob", "sha": str(abs(hash(c)))} for p, c in self.files.items()]}
        if "/git/blobs/" in path:
            sha = path.rsplit("/", 1)[1]
            content = next(c for c in self.files.values() if str(abs(hash(c))) == sha)
            return {"encoding": "base64", "content": base64.b64encode(content.encode()).decode()}
        if path == "/v1/querybatch":
            return {"results": [
                {"vulns": [{"id": i, "modified": self.vulns[i]["modified"]}
                           for i in self.osv.get((q["package"]["name"], q["version"]), [])]}
                for q in json.loads(body)["queries"]]}
        if path.startswith("/v1/vulns/"):
            return self.vulns[path.rsplit("/", 1)[1]]
        if path == "/advisories":
            return self.ghsa
        if path.endswith("/security-advisories"):
            return self.repo_advisories
        if path.endswith("/releases"):
            return self.releases
        raise AssertionError("unexpected " + url)


def composer(*packages):
    return json.dumps({"packages": [{"name": n, "version": v} for n, v in packages]})


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.clock = Clock()
        self.src = FakeSources()
        self.repos = [{"repo": REPO}]
        self.logs = []

    def notifier(self, dry_run=False):
        with mock.patch.dict(os.environ, {"SLACK_WEBHOOK_URL": "https://hooks.slack.test/x"}, clear=True):
            return watch.Notifier(dry_run)

    def watcher(self, **kw):
        return patch_watch.PatchWatch(
            lambda: self.repos, self.notifier(), "tok", self.logs.append, self.dir,
            fetch=self.src, clock=self.clock, **kw)

    def cycle(self, **kw):
        self.clock.t += 900
        return self.watcher(**kw).run_cycle()

    def state(self):
        with open(os.path.join(self.dir, "patch_watch.json")) as f:
            return json.load(f)

    def statuses(self, report):
        return sorted((t["name"], t["status"]) for t in report["targets"].values())


class LifecycleTest(Base):
    def test_advisory_without_fix_then_fix_notifies_once(self):
        self.src.publish(fixed=None)
        r = self.cycle()
        self.assertEqual(self.statuses(r), [("acme/lib", "vulnerable_no_fix")])
        self.assertEqual(self.src.posts, [])

        self.src.down.add("api.osv.dev")          # outage in between
        r = self.cycle()
        self.assertEqual(self.statuses(r), [("acme/lib", "vulnerable_no_fix")])
        self.src.down.clear()
        self.src.posts.clear()                    # the outage alert

        self.src.publish(fixed="1.0.1", modified="2")
        self.src.fail_posts = True                # notification fails...
        r = self.cycle()
        self.assertEqual(self.statuses(r), [("acme/lib", "fix_available")])
        self.assertEqual(self.src.posts, [])

        self.src.fail_posts = False               # ...and is retried after a "restart"
        self.cycle()
        self.cycle()
        self.assertEqual(len(self.src.posts), 1)
        self.assertIn("1.0.1", self.src.posts[0])

    def test_aliases_collapse_to_one_finding(self):
        self.src.publish(fixed="1.0.1")
        self.src.osv[("acme/lib", "1.0.0")].append(CVE)
        self.src.vulns[CVE] = {**self.src.vulns[GHSA], "id": CVE, "aliases": []}
        r = self.cycle()
        (target,) = r["targets"].values()
        self.assertEqual(len(target["findings"]), 1)
        self.assertEqual(sorted(target["findings"][0]["ids"]), [CVE, GHSA])

    def test_clean_and_unchanged_lockfile_is_not_downloaded_again(self):
        r = self.cycle()
        self.assertEqual(self.statuses(r), [("acme/lib", "no_known_vulnerability")])
        self.src.calls.clear()
        self.cycle()
        self.assertEqual([u for _, u, _ in self.src.calls if "/git/blobs/" in u], [])
        self.assertTrue(all("If-None-Match" in h for m, u, h in self.src.calls
                            if m == "GET" and "/git/trees/" in u))

    def test_resolved_then_reintroduced_notifies_again(self):
        self.src.publish(fixed="1.0.1")
        self.cycle()
        self.src.files["composer.lock"] = composer(("acme/lib", "1.0.1"))
        self.cycle()
        self.src.files["composer.lock"] = composer(("acme/lib", "1.0.0"))
        self.cycle()
        self.assertEqual(len(self.src.posts), 2)

    def test_first_run_backlog_sends_one_summary(self):
        names = [f"acme/p{i}" for i in range(40)]
        self.src.files["composer.lock"] = composer(*[(n, "1.0.0") for n in names])
        self.src.publish(fixed="2.0.0")
        record = self.src.vulns[GHSA]
        record["affected"] = [{**record["affected"][0], "package": {"ecosystem": "Packagist", "name": n}}
                              for n in names]
        self.src.osv = {(n, "1.0.0"): [GHSA] for n in names}
        self.cycle()
        self.assertEqual(len(self.src.posts), 1)
        self.assertIn("40 fix available", self.src.posts[0])

    def test_dry_run_same_plan_and_writes_nothing(self):
        self.src.publish(fixed="1.0.1")
        dry = self.cycle(dry_run=True)
        self.assertEqual(os.listdir(self.dir), [])
        self.assertEqual(self.src.posts, [])
        self.clock.t -= 900
        real = self.cycle()
        self.assertEqual(dry["targets"], real["targets"])
        self.assertEqual(dry["notify"], real["notify"])


class NeverZeroOnFailureTest(Base):
    def test_every_source_failure_is_source_unavailable_and_keeps_findings(self):
        for part in ("/git/trees/", "/git/blobs/", "/v1/querybatch", "/v1/vulns/", "/advisories"):
            with self.subTest(part):
                self.setUp()
                self.src.publish(fixed="1.0.1")
                self.src.down.add(part)
                r = self.cycle()
                self.assertNotIn("no_known_vulnerability", [t["status"] for t in r["targets"].values()])
                self.src.down.clear()
                self.cycle()
                self.src.down.add(part)
                self.src.files["other/composer.lock"] = composer(("acme/x", "1.0.0"))
                self.src.vulns[GHSA]["modified"] = "9"
                r = self.cycle()
                lib = [t for t in r["targets"].values() if t["name"] == "acme/lib"]
                self.assertEqual(lib[0]["status"], "fix_available")

    def test_unknown_versions(self):
        self.src.files = {"requirements.txt": "requests>=2\n", "bun.lockb": "x"}
        self.repos = [{"repo": REPO, "assets": [
            {"name": "shop", "type": "app"},
            {"name": "web", "type": "image", "version": "1.0", "source": "github:vendor/web"},
            {"name": "", "type": "module"},
            {"name": "nosource", "type": "module", "version": "1.0"},
            {"name": "badsource", "type": "module", "version": "1.0", "source": "https://vendor.test"},
        ]}]
        r = self.cycle()
        self.assertEqual(self.statuses(r), [
            ("?", "unknown_version"), ("badsource", "source_unavailable"), ("bun.lockb", "unknown_version"),
            ("nosource", "source_unavailable"), ("requests", "unknown_version"),
            ("shop", "unknown_version"), ("web", "unknown_version")])

    def test_repo_without_lockfile_or_assets_is_unknown(self):
        self.src.files = {"index.php": "x"}
        self.assertEqual([s for _, s in self.statuses(self.cycle())], ["unknown_version"])

    def test_corrupt_state_is_kept_aside_and_reported(self):
        for content in ("{not json", "[]", '{"version": 1, "targets": []}'):
            with self.subTest(content):
                self.setUp()
                with open(os.path.join(self.dir, "patch_watch.json"), "w") as f:
                    f.write(content)
                self.cycle(dry_run=True)
                self.assertEqual(os.listdir(self.dir), ["patch_watch.json"])
                self.cycle()
                kept = [n for n in os.listdir(self.dir) if ".corrupt-" in n]
                self.assertEqual(len(kept), 1)
                with open(os.path.join(self.dir, kept[0])) as f:
                    self.assertEqual(f.read(), content)
                self.assertIn("corrupt", self.src.posts[0])

    def test_interrupted_write_keeps_previous_state(self):
        self.cycle()
        before = self.state()
        self.src.publish(fixed="1.0.1")
        with mock.patch("patch_watch.os.replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.cycle()
        self.assertEqual(self.state(), before)

    def test_overlapping_cycle_is_skipped(self):
        first = self.watcher()
        inner = []
        real = self.src.route

        def route(*a):
            if not inner:
                inner.append(self.watcher().run_cycle())
            return real(*a)

        self.src.route = route
        self.assertIsNotNone(first.run_cycle())
        self.assertEqual(inner, [None])


class LimitsTest(Base):
    def test_retry_after_and_reset_are_honoured_across_restarts(self):
        cases = [
            (429, {"Retry-After": "3600"}),
            (503, {"Retry-After": "Thu, 01 Jan 2099 00:00:00 GMT"}),
            (403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1003700"}),
        ]
        for status, headers in cases:
            with self.subTest(status):
                self.setUp()
                self.src.responses["api.github.com"] = (status, headers, b"{}")
                self.cycle()
                self.src.responses.clear()
                self.src.calls.clear()
                r = self.cycle()
                self.assertEqual([u for _, u, _ in self.src.calls if "api.github.com" in u], [])
                self.assertEqual({t["status"] for t in r["targets"].values()}, {"source_unavailable"})
        self.clock.t += 7200
        self.assertEqual(self.statuses(self.cycle()), [("acme/lib", "no_known_vulnerability")])

    def test_budget_is_respected_and_backlog_progresses(self):
        self.src.publish(fixed="1.0.1")
        r = self.cycle(budget=2)
        self.assertLessEqual(len(self.src.calls), 3)  # 2 source requests + 1 alert post
        self.assertNotIn("no_known_vulnerability", [t["status"] for t in r["targets"].values()])
        for _ in range(3):
            r = self.cycle(budget=4)
        self.assertEqual(self.statuses(r), [("acme/lib", "fix_available")])

    def test_token_goes_only_to_github_and_only_http_urls(self):
        self.cycle()
        for _, url, headers in self.src.calls:
            self.assertEqual("Authorization" in headers, "api.github.com" in url, url)
        with self.assertRaises(ValueError):
            patch_watch.http_fetch("GET", "file:///etc/passwd", {}, None, 1)


class SafetyTest(Base):
    def test_no_llm_or_subprocess_and_github_is_read_only(self):
        self.src.publish(fixed="1.0.1")
        boom = AssertionError("subprocess (Claude, git, scanners) must not be reached")
        with mock.patch("subprocess.run", side_effect=boom) as run, \
                mock.patch("subprocess.Popen", side_effect=boom) as popen, \
                mock.patch.object(watch, "ai_pass", side_effect=boom) as ai_pass, \
                mock.patch.object(watch, "scan_repo", side_effect=boom) as scan_repo:
            self.cycle(dry_run=True)
            self.cycle()
        for forbidden in (run, popen, ai_pass, scan_repo):
            forbidden.assert_not_called()  # a broad except in the check could swallow the error
        for method, url, _ in self.src.calls:
            self.assertNotIn("anthropic", url)
            self.assertNotIn("dependabot", url)
            if "api.github.com" in url:
                self.assertEqual(method, "GET", url)

    def test_own_entry_point_dry_run_writes_nothing(self):
        self.src.publish(fixed="1.0.1")
        boom = AssertionError("daily scan reached")
        with mock.patch.object(watch, "load_repos", lambda: self.repos), \
                mock.patch.object(watch, "STATE_DIR", self.dir), \
                mock.patch.object(watch, "one_pass", side_effect=boom) as one_pass, \
                mock.patch.object(watch, "ai_pass", side_effect=boom) as ai_pass, \
                mock.patch.object(patch_watch, "http_fetch", self.src), \
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "tok", "SLACK_WEBHOOK_URL": "https://hooks.slack.test/x",
                                             "PATCH_WATCH": "true"}):
            patch_watch.main(["--dry-run"])
        one_pass.assert_not_called()
        ai_pass.assert_not_called()
        self.assertTrue(self.src.calls)
        self.assertEqual(os.listdir(self.dir), [])
        self.assertEqual(self.src.posts, [])

    def test_unchanged_data_writes_no_state_and_sends_nothing(self):
        self.src.publish(fixed="1.0.1")
        self.cycle()
        self.src.posts.clear()
        with mock.patch("patch_watch.os.replace", side_effect=AssertionError("state written")) as replace:
            self.cycle()
            self.cycle()
        replace.assert_not_called()
        self.assertEqual(self.src.posts, [])

    def test_fixture_no_fix_then_fix_then_restart_is_one_notification(self):
        self.src.publish(fixed=None)
        self.cycle()
        self.assertEqual(len(self.src.posts), 0)
        self.src.publish(fixed="1.0.1", modified="2")
        self.cycle()
        self.cycle()   # every cycle() is a new instance = a restart
        self.assertEqual(len(self.src.posts), 1)

    def test_first_run_split_by_budget_is_still_one_summary(self):
        names = [f"acme/p{i}" for i in range(6)]
        self.src.files["composer.lock"] = composer(*[(n, "1.0.0") for n in names])
        for i, n in enumerate(names):
            self.src.osv[(n, "1.0.0")] = [f"X-{i}"]
            self.src.vulns[f"X-{i}"] = {"id": f"X-{i}", "modified": "1", "affected": [
                {"package": {"ecosystem": "Packagist", "name": n},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}]}
        for _ in range(5):
            self.cycle(budget=6)
        fixes = [p for p in self.src.posts if "fix available" in p]
        self.assertEqual(len(fixes), 1, self.src.posts)
        self.assertIn("6 fix available", fixes[0])

    def test_local_image_is_never_clean(self):
        self.src.files = {}
        base = {"type": "image", "version": "1.0.0", "ecosystem": "npm", "package": "x"}
        self.repos = [{"repo": REPO, "assets": [
            {**base, "name": "nodigest"},
            {**base, "name": "shortid", "digest": "1a2b3c4d5e6f"},
            {**base, "name": "tag", "digest": "local/web:latest"},
            {**base, "name": "registry", "digest": "sha256:" + "a" * 64},
        ]}]
        self.assertEqual(self.statuses(self.cycle()), [
            ("nodigest", "unknown_version"), ("registry", "no_known_vulnerability"),
            ("shortid", "unknown_version"), ("tag", "unknown_version")])

    def test_empty_and_inaccessible_repos_do_not_fail_the_cycle(self):
        self.repos = [{"repo": "your-org/empty"}, {"repo": "your-org/gone"}, {"repo": REPO}]
        self.src.responses["your-org/empty/git/trees"] = (409, {}, b'{"message":"Git Repository is empty."}')
        self.src.responses["your-org/gone/git/trees"] = (404, {}, b"{}")
        r = self.cycle()
        got = sorted((t["repo"], t["status"]) for t in r["targets"].values())
        self.assertEqual(got, [(REPO, "no_known_vulnerability"), ("your-org/empty", "unknown_version"),
                               ("your-org/gone", "source_unavailable")])
        self.assertEqual([e for e in r["errors"] if "empty" in e], [])


class HostileInputTest(Base):
    def test_requirement_urls_never_keep_credentials(self):
        for line in ("https://user:s3cret@x.test/pkg.tar.gz?token=s3cret#s3cret",
                     "pkg @ git+https://s3cret@x.test/pkg.git",
                     "git+https://s3cret@x.test/r.git#egg=pkg&s3cret=1"):
            with self.subTest(line):
                got = patch_watch.parse_lockfile("requirements.txt", line + "\n")
                self.assertEqual([p[2] for p in got], [None])
                self.assertNotIn("s3cret", got[0][1])

    def test_invalid_names_and_versions_are_unknown_not_queried(self):
        content = json.dumps({"packages": {
            "node_modules/a": {"name": 7, "version": "1.0.0"},
            "node_modules/b": {"name": "b\ud800", "version": "1.0.0"},
            "node_modules/c": {"name": "c,d", "version": "1.0.0"},
            "node_modules/e": {"version": "1.0.0 " + "x" * 500},
            "node_modules/ok": {"version": "1.0.0"}}})
        got = patch_watch.parse_lockfile("package-lock.json", content)
        self.assertEqual([(n, v) for _, n, v in got if v], [("ok", "1.0.0")])
        self.assertEqual(len([1 for _, _, v in got if v is None]), 2)   # "invalid-name" and "e"

    def test_one_broken_repo_does_not_stop_the_others(self):
        self.src.publish(fixed="1.0.1")
        self.repos = [{"repo": "your-org/bad", "exclude_paths": 5}, {"repo": REPO}]
        r = self.cycle()
        got = sorted((t["repo"], t["status"]) for t in r["targets"].values())
        self.assertIn((REPO, "fix_available"), got)
        self.assertIn(("your-org/bad", "source_unavailable"), got)

    def test_deeply_nested_lockfile_marks_only_that_file(self):
        self.src.files["package-lock.json"] = '{"dependencies":' + "[" * 100000 + "]" * 100000 + "}"
        r = self.cycle()
        statuses = {t["name"]: t["status"] for t in r["targets"].values()}
        self.assertEqual(statuses["package-lock.json"], "source_unavailable")
        self.assertIn("no_known_vulnerability", statuses.values())

    def test_failed_cycle_is_reported_once_a_day(self):
        with mock.patch.object(patch_watch.PatchWatch, "_cycle", side_effect=RuntimeError("boom")):
            self.watcher().run_once()
            self.watcher().run_once()
        self.assertEqual(len(self.src.posts), 1)

    def test_rejected_batch_is_split_so_only_the_bad_query_fails(self):
        self.src.files["composer.lock"] = composer(("acme/a", "1.0.0"), ("acme/bad", "1.0.0"), ("acme/c", "1.0.0"))
        real = self.src.__call__

        def fetch(method, url, headers, body, timeout):
            if "acme/bad" in (body or b"").decode() + url.replace("%2F", "/") and "slack" not in url:
                return 400, {}, b"{}"
            return real(method, url, headers, body, timeout)

        w = self.watcher()
        w.fetch = fetch
        statuses = {t["name"]: t["status"] for t in w.run_cycle()["targets"].values()}
        self.assertEqual(statuses, {"acme/a": "no_known_vulnerability", "acme/c": "no_known_vulnerability",
                                    "acme/bad": "source_unavailable"})

    def test_declared_case_sensitive_package_is_queried_as_written(self):
        self.src.files = {}
        self.repos = [{"repo": REPO, "assets": [{"name": "x", "type": "module", "version": "1.0.0",
                                                 "ecosystem": "nuget", "package": "Newtonsoft.Json"}]}]
        sent, real = [], self.src.__call__

        def fetch(method, url, headers, body, timeout):
            sent.append(body or b"")
            return real(method, url, headers, body, timeout)

        w = self.watcher()
        w.fetch = fetch
        w.run_cycle()
        self.assertTrue(any(b"Newtonsoft.Json" in b for b in sent))

    def test_go_replace_respects_version_and_local_paths(self):
        mod = ("require (\n a.test/x v1.0.0\n a.test/y v1.0.0\n)\n"
               "replace a.test/x v0.9.0 => a.test/z v2.0.0\n"
               "replace a.test/y => ../y\n")
        self.assertEqual(patch_watch.parse_lockfile("go.mod", mod),
                         [("Go", "a.test/x", "1.0.0"), ("Go", "a.test/y", None)])

    def test_url_requirement_never_keeps_any_part_of_the_url(self):
        for line in ("https://x.test/token/s3cret/pkg.tar.gz", "https://user:s3/cret@x.test/pkg.tar.gz"):
            with self.subTest(line):
                name = patch_watch.parse_lockfile("requirements.txt", line + "\n")[0][1]
                self.assertRegex(name, r"^url-requirement-[0-9a-f]{8}$")

    def test_overlong_requirement_line_is_cheap_and_unknown(self):
        for line in ("a" + " " * 200000 + "x", "https://x.test/#" * 20000):
            started = time.time()
            got = patch_watch.parse_lockfile("requirements.txt", line + "\n")
            self.assertLess(time.time() - started, 1)
            self.assertEqual([p[2] for p in got], [None])

    def test_splitting_a_rejected_batch_is_bounded(self):
        self.src.files["composer.lock"] = composer(*[(f"acme/p{i}", "1.0.0") for i in range(400)])
        real, asked = self.src.__call__, []

        def fetch(method, url, headers, body, timeout):
            if "querybatch" in url or "/advisories?" in url:
                asked.append(url)
                return 400, {}, b"{}"
            return real(method, url, headers, body, timeout)

        w = self.watcher()
        w.fetch = fetch
        report = w.run_cycle()
        self.assertLessEqual(len(asked), 2 * patch_watch.MAX_SPLITS + 8)
        self.assertEqual(report["counts"]["source_unavailable"], 400)

    def test_go_replace_keeps_every_versioned_directive_and_does_not_chain(self):
        mod = ("require (\n a.test/x v1.0.0\n a.test/y v1.0.0\n)\n"
               "replace a.test/x v1.0.0 => a.test/y v3.0.0\n"
               "replace a.test/x v9.0.0 => a.test/z v2.0.0\n"
               "replace a.test/y v1.0.0 => a.test/w v4.0.0\n")
        self.assertEqual(patch_watch.parse_lockfile("go.mod", mod),
                         [("Go", "a.test/w", "4.0.0"), ("Go", "a.test/y", "3.0.0")])


class AssetTest(Base):
    def setUp(self):
        super().setUp()
        self.src.files = {}
        self.repos = [{"repo": REPO, "assets": [
            {"name": "shop", "type": "app", "version": "3.1.0", "source": "github:vendor/shop"}]}]

    def advisory(self, rng, patched):
        self.src.repo_advisories = [{"ghsa_id": GHSA, "cve_id": CVE, "html_url": "https://github.com/x",
                                     "vulnerabilities": [{"package": {"name": "vendor/shop"},
                                                          "vulnerable_version_range": rng,
                                                          "patched_versions": patched}]}]

    def test_vendor_advisory_fix(self):
        self.advisory(">= 3.0.0, < 3.1.7", "3.1.7")
        self.assertEqual(self.statuses(self.cycle()), [("shop", "fix_available")])

    def test_vendor_release_mentioning_advisory_is_the_fix(self):
        self.advisory("<= 3.1.0", "")
        self.assertEqual(self.statuses(self.cycle()), [("shop", "vulnerable_no_fix")])
        self.src.releases = [{"tag_name": "v3.1.1", "body": f"Fixes {CVE}", "draft": False, "prerelease": False}]
        self.assertEqual(self.statuses(self.cycle()), [("shop", "fix_available")])

    def test_unreadable_range_is_not_clean(self):
        self.advisory("all versions before the patch", "")
        self.assertEqual(self.statuses(self.cycle()), [("shop", "source_unavailable")])


class ParserTest(unittest.TestCase):
    def test_lockfile_formats(self):
        cases = {
            "package-lock.json": json.dumps({"packages": {"": {}, "node_modules/a/node_modules/@s/b": {"version": "1.2.3"}}}),
            "yarn.lock": '"@s/b@^1.0.0", "@s/b@~1.2":\n  version "1.2.3"\n',
            "pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n\n  '@s/b@1.2.3':\n    resolution: {}\n",
            "poetry.lock": '[[package]]\nname = "A_b"\nversion = "1.2.3"\n',
            "Pipfile.lock": json.dumps({"default": {"a": {"version": "==1.2.3"}}}),
            "requirements.txt": "# x\n-r base.txt\na[extra]==1.2.3 ; python_version > '3' \\\n    --hash=sha256:0\n",
            "go.mod": "module x\nrequire (\n\texample.com/a v1.2.3 // indirect\n)\n",
            "Cargo.lock": '[[package]]\nname = "a"\nversion = "1.2.3"\nsource = "registry+https://x"\n',
            "Gemfile.lock": "GEM\n  specs:\n    a (1.2.3)\n      b (>= 1)\n\nPLATFORMS\n",
            "composer.lock": composer(("a/b", "v1.2.3")),
        }
        for name, content in cases.items():
            with self.subTest(name):
                self.assertEqual([p[2] for p in patch_watch.parse_lockfile(name, content)], ["1.2.3"])

    def test_non_registry_dependencies_are_not_silently_dropped(self):
        cases = {
            "pnpm-lock.yaml": "packages:\n\n  a@https://x.test/a.tgz:\n    resolution: {}\n",
            "Cargo.lock": '[[package]]\nname = "a"\nversion = "1.0.0"\nsource = "git+https://x.test/a"\n',
            "Gemfile.lock": "GIT\n  specs:\n    a (1.0.0)\n",
            "requirements.txt": "git+https://x.test/a.git\n",
        }
        for name, content in cases.items():
            with self.subTest(name):
                self.assertEqual([p[2] for p in patch_watch.parse_lockfile(name, content)], [None])

    def test_yarn_alias_uses_the_real_package(self):
        content = '"b-cjs@npm:b@^4.0.0":\n  version "4.2.0"\n'
        self.assertEqual(patch_watch.parse_lockfile("yarn.lock", content), [("npm", "b", "4.2.0")])

    def test_vendor_written_ranges(self):
        r = patch_watch.in_range
        self.assertTrue(r("3.1.0", ">= 3.0.0 and < 3.1.1"))
        self.assertFalse(r("3.1.1", ">= 3.0.0 and < 3.1.1"))
        # one upper bound per major branch
        for spec in ("< 3.2.4 and < 4.0.3", "< 3.2.4, < 4.0.3"):
            with self.subTest(spec):
                self.assertEqual([r(v, spec) for v in ("1.2.8", "3.2.3", "3.2.4", "4.0.2", "4.0.3", "5.0.0")],
                                 [True, True, False, True, False, False])
        with self.assertRaises(ValueError):
            r("1.3", "< 1.2 and < 1.5")  # two bounds in one branch: meaning unknown

    def test_open_ended_range_is_closed_by_the_patched_version(self):
        r = patch_watch.in_range
        self.assertTrue(r("1.2.8.0", ">= 1.0.0.10", "1.2.8.7"))
        self.assertFalse(r("1.2.8.7", ">= 1.0.0.10", "1.2.8.7"))
        self.assertFalse(r("3.1.0", "> 1.5.0.0", "1.2.7.2"))
        self.assertTrue(r("4.0.1", ">= 1.0", "3.2.4, 4.0.3"))
        self.assertFalse(r("3.2.4", ">= 1.0", "3.2.4, 4.0.3"))
        self.assertTrue(r("3.1.0", ">= 1.0.0.10", None))   # nothing patched: still affected
        self.assertTrue(r("3.1.0", "<= 3.1.0", "1.2.8.7"))  # an explicit upper bound wins

    def test_version_order(self):
        order = ["1.0.0-alpha", "1.0.0-rc1", "1.0", "1.0.0-p1", "1.0.1", "1.2", "1.10"]
        self.assertEqual(sorted(order[::-1], key=patch_watch.vkey), order)


class HookTest(Base):
    def test_env_switch_and_non_boolean_repo_switch(self):
        args = (lambda: self.repos, self.notifier(), "tok", self.logs.append, self.dir)
        for value in ("false", "0", "off", "no"):
            with mock.patch.dict(os.environ, {"PATCH_WATCH": value}):
                self.assertIsNone(patch_watch.from_env(*args))
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNotNone(patch_watch.from_env(*args))
        self.repos = [{"repo": REPO, "patch_watch": False}]
        self.assertEqual(self.cycle()["targets"], {})

    def test_runs_while_daily_scan_is_blocked(self):
        ran = threading.Event()
        stop = threading.Event()

        def one_pass(*a):
            self.assertTrue(ran.wait(5), "patch check did not run during a blocked scan")
            stop.set()
            raise KeyboardInterrupt

        def cycle(self_):
            ran.set()

        with mock.patch.object(watch, "one_pass", one_pass), \
                mock.patch.object(watch.GitHub, "get", return_value={"login": "bot"}), \
                mock.patch.object(patch_watch.PatchWatch, "run_cycle", cycle), \
                mock.patch.object(watch, "STATE_DIR", self.dir), \
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "tok", "PATCH_WATCH": "true"}), \
                mock.patch.object(sys, "argv", ["watch.py"]):
            with self.assertRaises(KeyboardInterrupt):
                watch.main()

    def test_schedule_is_900_seconds_and_survives_failures(self):
        waits = []

        class Stop:
            def is_set(self):
                return len(waits) >= 3

            def wait(self, seconds):
                waits.append(seconds)

        w = self.watcher()
        with mock.patch.object(w, "run_cycle", side_effect=RuntimeError("boom")):
            w.run_forever(Stop())
        self.assertEqual(waits, [900, 900, 900])


if __name__ == "__main__":
    unittest.main()
