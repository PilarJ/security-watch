"""Review fixes of the patch check: long requirement lines, split budget per repository, derived caches.
Run: python3 -m unittest discover -s tests"""
import fcntl
import json
import os
import sys
import threading
import time
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "watcher"))

import patch_watch  # noqa: E402
from test_patch_watch import Base, FakeSources, GHSA, composer  # noqa: E402

HASHES = " ".join(f"--hash=sha256:{i:064x}" for i in range(40))  # about 3,000 characters


class LongLineTest(unittest.TestCase):
    def parse(self, text):
        return patch_watch.parse_lockfile("requirements.txt", text)

    def test_pinned_requirement_longer_than_the_limit_is_checked(self):
        marker = 'os_name == "nt" or ' * 200  # outside the f-string: Python 3.11 allows no backslash in it
        lines = [
            f"alpha==1.2.3 {HASHES}",                               # many hash options
            f"beta==2.0.0  # {'note ' * 600}",                      # long trailing comment
            f"gamma==3.1.4 ; {marker}python_version >= \"3\"",  # long marker
            f"delta[extra]==4.0.0 ; python_version >= '3' {HASHES}",
        ]
        for line in lines:
            self.assertGreater(len(line), patch_watch.MAX_LINE)
        self.assertEqual(self.parse("\n".join(lines)), [
            ("PyPI", "alpha", "1.2.3"), ("PyPI", "beta", "2.0.0"),
            ("PyPI", "delta", "4.0.0"), ("PyPI", "gamma", "3.1.4")])

    def test_long_comment_and_option_lines_are_not_requirements(self):
        text = f"# {'x' * 3000}\n-r {'y' * 3000}\nok==1.0.0\n"
        self.assertEqual(self.parse(text), [("PyPI", "ok", "1.0.0")])

    def test_long_url_requirement_never_leaks_the_url(self):
        line = f"pkg @ https://user:hunter2@host.test/p.tar.gz?token=s3cret {HASHES}"
        ((eco, name, version),) = self.parse(line)
        self.assertEqual((eco, version), ("PyPI", None))
        self.assertNotIn("hunter2", name + "s3cret")
        self.assertTrue(name == "pkg" or name.startswith("url-requirement-"))
        self.assertNotIn("s3cret", name)

    def test_hostile_requirement_part_is_opaque_and_fast(self):
        for line in ("a" * 1_000_000, "=" * 1_000_000, "a==" + "1" * 1_000_000, "a @ https://h/" + "b" * 1_000_000):
            started = time.monotonic()
            ((eco, name, version),) = self.parse(line)
            self.assertLess(time.monotonic() - started, 2.0)
            self.assertEqual(version, None)
            self.assertTrue(name.startswith("url-requirement-"), name)

    def test_many_separators_stay_linear(self):
        started = time.monotonic()
        self.parse("a ; " * 250_000)
        self.parse("a #" * 330_000)
        self.assertLess(time.monotonic() - started, 5.0)

    def test_long_lines_in_every_line_based_parser(self):
        pad = "x" * 3000
        cases = {
            "requirements.txt": (f"pkg==1.2.3 # {pad}", ("PyPI", "pkg", "1.2.3")),
            "yarn.lock": (f'pkg@^1.0.0:\n  version "1.2.3"\n  resolved "https://r.test/{pad}"\n', ("npm", "pkg", "1.2.3")),
            "pnpm-lock.yaml": (f"packages:\n  /pkg@1.2.3({pad}):\n    resolution: {{integrity: x}}\n",
                               ("npm", "pkg", "1.2.3")),
            "go.mod": (f"require (\n\ta.test/pkg v1.2.3 // {pad}\n)\n", ("Go", "a.test/pkg", "1.2.3")),
            "Gemfile.lock": (f"GEM\n  specs:\n    pkg (1.2.3) {pad}\n", ("RubyGems", "pkg", "1.2.3")),
        }
        self.assertEqual(set(cases) | {"composer.lock", "package-lock.json", "npm-shrinkwrap.json", "poetry.lock",
                                       "uv.lock", "Pipfile.lock", "Cargo.lock"}, set(patch_watch.PARSERS))
        for kind, (text, expected) in cases.items():
            self.assertGreater(max(map(len, text.splitlines())), patch_watch.MAX_LINE, kind)
            self.assertIn(expected, patch_watch.parse_lockfile(kind, text), kind)

    def test_hostile_line_is_bounded_in_every_line_based_parser(self):
        big = 1_000_000
        hostile = {
            "requirements.txt": "a" * big,
            "yarn.lock": "pkg@1:\n  version " + " " * big + "\n" + " " * big,
            "pnpm-lock.yaml": "packages:\n  " + "@" * big + "\n  /" + "a" * big,
            "go.mod": "require " + "a " * (big // 2),
            "Gemfile.lock": "GEM\n    " + "a" * big + "\n    " + "(" * big,
        }
        for kind, text in hostile.items():
            started = time.monotonic()
            try:
                patch_watch.parse_lockfile(kind, text)
            except ValueError:
                pass
            self.assertLess(time.monotonic() - started, 5.0, kind)


class RequirementOptionTest(unittest.TestCase):
    def test_url_in_an_option_does_not_make_the_requirement_a_url(self):
        for option in ('--config-settings="index=https://x.test/s"', "\t--global-option=https://x.test/s"):
            for line in (f"alpha==1.2.3 {option}", f"alpha==1.2.3 ; python_version >= '3' {option}"):
                with self.subTest(line):
                    self.assertEqual(patch_watch.parse_lockfile("requirements.txt", line + "\n"),
                                     [("PyPI", "alpha", "1.2.3")])

    def test_url_requirement_with_options_stays_a_url(self):
        line = "https://x.test/a--b.tar.gz --config-settings=k=v"
        ((_, name, version),) = patch_watch.parse_lockfile("requirements.txt", line + "\n")
        self.assertEqual(version, None)
        self.assertTrue(name.startswith("url-requirement-"), name)


class RetryAfterTest(Base):
    def test_relative_delay_starts_when_the_response_arrives(self):
        for status, headers, delay in ((429, {"Retry-After": "60"}, 60), (503, {"Retry-After": "junk"}, 900),
                                       (429, {}, 900)):
            with self.subTest(headers):
                self.setUp()

                def fetch(method, url, sent, body, timeout):
                    self.clock.t += 25  # a slow answer
                    return status, headers, b"{}"

                state = patch_watch.new_state()
                client = patch_watch.Client(fetch, state, "tok", self.clock, 10, lambda: None)
                with self.assertRaises(patch_watch.Unavailable):
                    client.request("GET", patch_watch.GITHUB + "/x")
                self.assertEqual(state["blocked"]["api.github.com"], self.clock.t + delay)


class FailureReportTest(Base):
    def test_failure_report_waits_for_a_concurrent_cycle_and_keeps_its_state(self):
        path = os.path.join(self.dir, "patch_watch.json")
        with open(os.path.join(self.dir, "patch_watch.lock"), "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)  # another process is checking
            report = threading.Thread(target=self.watcher()._report_failure, args=("RuntimeError",), daemon=True)
            report.start()
            report.join(0.5)
            self.assertTrue(report.is_alive(), "the report did not wait for the running check")
            self.assertFalse(os.path.exists(path))
            state = patch_watch.new_state()
            state["notified"] = {"k": ["X-1"]}
            with open(path, "w") as f:
                json.dump(state, f)
        report.join(5)
        self.assertFalse(report.is_alive())
        self.assertEqual(self.state()["notified"], {"k": ["X-1"]})
        self.assertEqual(len(self.src.posts), 1)


class FirstSummaryTest(Base):
    def summaries(self):
        return [p for p in self.src.posts if "first check:" in p]

    def test_outage_in_the_first_check_keeps_the_summary_pending(self):
        self.src.publish(fixed="1.0.1")
        self.src.down.update({"api.osv.dev", "/advisories"})
        for _ in range(patch_watch.FIRST_HOLD_CYCLES + 2):  # also an outage longer than the hold
            self.cycle()
        self.assertEqual(self.summaries(), [])
        self.src.down.clear()
        self.cycle()
        self.cycle()
        self.assertEqual(len(self.summaries()), 1, self.src.posts)

    def test_partial_outage_with_findings_sends_the_summary_once(self):
        self.src.publish(fixed="1.0.1")
        self.src.down.add("api.osv.dev")
        self.cycle()
        self.src.down.clear()
        self.cycle()
        self.assertEqual(len(self.summaries()), 1, self.src.posts)

    def test_clean_first_check_needs_no_later_summary(self):
        self.cycle()
        self.src.publish(fixed="1.0.1")
        self.cycle()
        self.assertEqual(self.summaries(), [])
        self.assertEqual(len(self.src.posts), 1)


class MultiRepoFake(FakeSources):
    """Several repositories; rejects (400) every OSV batch / GHSA query that contains a package with 'bad' in it."""

    def __init__(self, reject_osv=True, reject_ghsa=True):
        super().__init__()
        self.repo_files = {}
        self.reject_osv, self.reject_ghsa = reject_osv, reject_ghsa
        self.rejected = 0

    def __call__(self, method, url, headers, body, timeout):
        if "hooks.slack" not in url:
            if self.reject_osv and url.endswith("/v1/querybatch") and "bad" in body.decode():
                self.rejected += 1
                self.calls.append((method, url, headers))
                return 400, {}, b"{}"
            if self.reject_ghsa and "/advisories?" in url and "bad" in urllib.parse.unquote(url):
                self.rejected += 1
                self.calls.append((method, url, headers))
                return 422, {}, b"{}"
        return super().__call__(method, url, headers, body, timeout)

    def route(self, method, url, body):
        path = urllib.parse.urlparse(url).path
        if "/git/trees/" in path:
            repo = "/".join(path.split("/")[2:4])
            return {"truncated": False, "tree": [
                {"path": p, "type": "blob", "sha": str(abs(hash(c)))} for p, c in self.repo_files[repo].items()]}
        self.files = {f"{r}/{p}": c for r, files in self.repo_files.items() for p, c in files.items()}
        return super().route(method, url, body)

    def requests(self):
        return [c for c in self.calls if "hooks.slack" not in c[1]]


class SplitIsolationTest(Base):
    def setUp(self):
        super().setUp()
        self.src = MultiRepoFake()

    def build(self):
        """Healthy repos h0..h5 (one holds the patched package) and bad repos with 1, 3 and 80 bad packages."""
        files = {}
        for i in range(6):
            pkgs = [(f"acme/h{i}p{j}", "1.0.0") for j in range(6)]
            if i == 2:
                pkgs.append(("acme/lib", "1.0.0"))
            files[f"org/h{i}"] = composer(*pkgs)
        files["org/b0"] = composer(("acme/bad-0", "1.0.0"), *[(f"acme/b0ok{j}", "1.0.0") for j in range(3)])
        files["org/b1"] = composer(*[(f"acme/bad-1-{j}", "1.0.0") for j in range(3)],
                                   *[(f"acme/b1ok{j}", "1.0.0") for j in range(3)])
        files["org/b2"] = composer(*[(f"acme/bad-2-{j}", "1.0.0") for j in range(80)],
                                   *[(f"acme/b2ok{j}", "1.0.0") for j in range(5)])
        self.src.repo_files = {r: {"composer.lock": c} for r, c in files.items()}
        order = ["org/b2", "org/h0", "org/h1", "org/b0", "org/h2", "org/h3", "org/b1", "org/h4", "org/h5"]
        self.repos = [{"repo": r} for r in order]
        self.src.publish(fixed="1.0.1")

    def check(self, report):
        by_repo = {}
        for t in report["targets"].values():
            by_repo.setdefault(t["repo"], []).append(t)
        for repo, targets in by_repo.items():
            for t in targets:
                bad = "bad" in t["name"]
                if repo.startswith("org/h"):
                    want = "fix_available" if t["name"] == "acme/lib" else "no_known_vulnerability"
                    self.assertEqual(t["status"], want, (repo, t["name"], t["reason"]))
                elif bad:
                    self.assertEqual(t["status"], "source_unavailable", (repo, t["name"]))
        self.assertEqual(sum(len(v) for r, v in by_repo.items() if r.startswith("org/h")), 37)
        lib_posts = [p for p in self.src.posts if "acme/lib" in p]
        self.assertEqual(len(lib_posts), 1, self.src.posts)
        self.assertLessEqual(len(self.src.requests()), patch_watch.DEFAULT_BUDGET)
        self.assertGreater(self.src.rejected, 0)

    def test_bad_osv_inputs_never_fail_other_repositories(self):
        self.src.reject_ghsa = False
        self.build()
        self.check(self.cycle())

    def test_bad_ghsa_inputs_never_fail_other_repositories(self):
        self.src.reject_osv = False
        self.build()
        self.check(self.cycle())

    def test_both_sources_reject_and_the_next_cycle_notifies_nothing_twice(self):
        self.build()
        self.check(self.cycle())
        self.cycle()
        self.assertEqual(len([p for p in self.src.posts if "acme/lib" in p]), 1)

    def test_budget_cut_keeps_the_cycle_incomplete(self):
        self.build()
        report = self.watcher(budget=12).run_cycle()
        self.assertTrue(report["errors"])
        self.assertTrue(all(t["status"] != "no_known_vulnerability" for t in report["targets"].values()
                            if t.get("complete") is False))
        self.assertLessEqual(len(self.src.requests()), 12)


class DerivedCacheTest(Base):
    LONG = f"longpkg==1.2.3 {HASHES}\n"

    def setUp(self):
        super().setUp()
        self.src.files["requirements.txt"] = self.LONG
        self.src.publish(fixed="1.0.1")

    def stored(self):
        path = os.path.join(self.dir, "patch_watch.json")
        with open(path) as f:
            return json.load(f), path

    def blob_key(self, state):
        return next(k for k in state["blobs"] if k.startswith("requirements.txt:"))

    def test_stale_derived_cache_is_rebuilt_and_notifications_are_untouched(self):
        self.src.fail_posts = True            # leaves a pending outbox entry
        self.cycle()
        state, path = self.stored()
        key = self.blob_key(state)
        self.assertEqual(state["blobs"][key], [["PyPI", "longpkg", "1.2.3"]])
        self.assertTrue(state["outbox"])
        notified, outbox = state["notified"], state["outbox"]
        # the layout written before the derived version existed, with a parse result of the old parser
        state.pop("derived", None)
        state["blobs"][key] = [["PyPI", "url-requirement-deadbeef", None]]
        state["osv"]["STALE"] = {"modified": "1"}
        with open(path, "w") as f:
            json.dump(state, f)
        self.src.fail_posts = False
        self.cycle()
        after, _ = self.stored()
        self.assertEqual(after["blobs"][key], [["PyPI", "longpkg", "1.2.3"]])
        self.assertNotIn("STALE", after["osv"])
        self.assertEqual(after["notified"], notified)
        self.assertEqual(len([p for p in self.src.posts if "acme/lib" in p]), 1)  # delivered once after the restart
        self.assertFalse(any(after["outbox"].values()))
        self.assertTrue(any(outbox.values()))
        self.cycle()
        self.assertEqual(len([p for p in self.src.posts if "acme/lib" in p]), 1)

    def test_current_version_keeps_the_caches(self):
        self.cycle()
        state, path = self.stored()
        key = self.blob_key(state)
        state["blobs"][key] = [["PyPI", "sentinel", "9.9.9"]]
        with open(path, "w") as f:
            json.dump(state, f)
        self.src.calls.clear()
        self.cycle()
        self.assertEqual([u for _, u, _ in self.src.calls if "/git/blobs/" in u], [])
        after, _ = self.stored()
        self.assertEqual(after["blobs"][key], [["PyPI", "sentinel", "9.9.9"]])

    def test_old_version_value_drops_only_the_derived_data(self):
        self.cycle()
        state, path = self.stored()
        self.assertEqual(state["derived"], patch_watch.DERIVED_VERSION)
        state["derived"] = patch_watch.DERIVED_VERSION - 1
        keep = {k: state[k] for k in ("targets", "notified", "outbox", "blocked", "cursor", "alerted_at")}
        with open(path, "w") as f:
            json.dump(state, f)
        self.cycle()
        after, _ = self.stored()
        self.assertEqual(after["derived"], patch_watch.DERIVED_VERSION)
        self.assertEqual(after["notified"], keep["notified"])
        self.assertFalse(os.path.exists(path + ".corrupt"), "state must not be reset")
        self.assertEqual([n for n in os.listdir(self.dir) if "corrupt" in n], [])


if __name__ == "__main__":
    unittest.main()
