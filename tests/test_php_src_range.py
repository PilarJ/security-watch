"""php/php-src CVE-2024-5458 writes its range as "A - B" intervals joined by commas (meaning OR).

The fixture is the real published advisory (only the fields the watcher reads).
Genuinely unreadable ranges must stay errors: the cycle stays incomplete and alerts.

Run: python3 -m unittest -v tests.test_php_src_range
"""
import json
import os
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "watcher"))
sys.path.insert(0, HERE)

import patch_watch  # noqa: E402
from test_patch_watch import Base  # noqa: E402

with open(os.path.join(HERE, "fixtures", "php_src_cve_2024_5458.json")) as f:
    ADVISORY = json.load(f)
SPEC = ADVISORY["vulnerabilities"][0]["vulnerable_version_range"]
PATCHED = ADVISORY["vulnerabilities"][0]["patched_versions"]
in_range = patch_watch.in_range

# (version, affected): one below, at, one above each bound of the fixture; 8.5.x is newer than every range
FIXTURE_BOUNDS = [
    ("7.3.26", False), ("7.3.27", True), ("7.3.33", True), ("7.3.34", False),
    ("7.4.14", False), ("7.4.15", True), ("7.4.33", True), ("7.4.34", False),
    ("8.0.1", False), ("8.0.2", True), ("8.0.30", True), ("8.0.31", False),
    ("8.0.99", False), ("8.1.0", True), ("8.1.28", True), ("8.1.29", False),
    ("8.1.99", False), ("8.2.0", True), ("8.2.19", True), ("8.2.20", False),
    ("8.2.99", False), ("8.3.0", True), ("8.3.7", True), ("8.3.8", False),
    ("8.5.13", False), ("8.5.14", False),  # above the highest range (8.3.7): not affected
]

# generic interval / operator boundaries: (spec, [(version, affected), ...])
OPERATORS = [
    ("1.0 - 2.0", [("0.9", False), ("1.0", True), ("2.0", True), ("2.0.1", False)]),
    ("  1.0   -   2.0  ", [("1.0", True), ("2.0", True), ("2.1", False)]),
    ("1.0 - 2.0,3.0 - 4.0", [("2.5", False), ("3.0", True), ("4.0", True), ("4.1", False)]),
    ("1.0 - 2.0 || 3.0 - 4.0", [("1.5", True), ("2.5", False), ("3.5", True)]),
    (">= 1.0, < 2.0", [("0.9", False), ("1.0", True), ("1.9", True), ("2.0", False)]),
    ("> 1.0, <= 2.0", [("1.0", False), ("1.1", True), ("2.0", True), ("2.1", False)]),
    ("= 1.5", [("1.4", False), ("1.5", True), ("1.6", False)]),
    ("< 2.0", [("1.9", True), ("2.0", False)]),
    ("<= 2.0", [("2.0", True), ("2.1", False)]),
    ("> 2.0", [("2.0", False), ("2.1", True)]),
    (">= 2.0", [("1.9", False), ("2.0", True), ("99", True)]),  # open-ended, nothing patched
]

# must stay errors
UNREADABLE = ["", "   ", "all versions before the patch", "1.0 -", "- 2.0", "1.0 - ", "1.0 - 2.0 - 3.0",
              "1.0 - abc", ">= 1.0 - 2.0", "1.0 - 2.0, >= 3.0", "1.0 - 2.0 and < 3.0", ">= 1.0,", "1.0 -- 2.0"]

# explicit "and" between intervals is not OR; reversed or contradictory bounds can never match
AND_BETWEEN_INTERVALS = ["1.0 - 2.0 and 3.0 - 4.0", "1.0 - 2.0 AND 3.0 - 4.0", "1.0 - 2.0 And 3.0 - 4.0",
                         "1.0 - 2.0, 3.0 - 4.0 and 5.0 - 6.0", "1.0 - 2.0   and   3.0 - 4.0",
                         "1.0 - 2.0 and 3.0 - 4.0, 5.0 - 6.0", "1.0 - 2.0\tand\t3.0 - 4.0"]
REVERSED_OR_CONTRADICTORY = ["2.0 - 1.0", "8.1.28 - 8.1.0", "1.0 - 2.0, 4.0 - 3.0", "2.0 - 1.0 || 1.0 - 2.0",
                             ">= 3.0, < 2.0", ">= 2.0, < 2.0", "> 2.0, <= 2.0", "> 2.0, < 2.0", "<= 1.0, >= 2.0",
                             "= 1.0, = 2.0", "= 3.0, < 2.0", "> 2.0 and < 1.0", ">= 1.0, < 3.0, > 4.0"]
BROKEN_RANGES = UNREADABLE + AND_BETWEEN_INTERVALS + REVERSED_OR_CONTRADICTORY

# endpoints outside the supported grammar (v?digits(.digits)*(-|+ alnum parts)?, ASCII digits only)
BAD_ENDPOINTS = ["8.1.0+", "8.1.0-", "8.*", "8.x", "8.X", "*", "8.1.", "8..1", "8.1..0", "+", "-", "",
                 "8.1.0++1", "8.1.0+-", "8.1 0", "8.1.0!", "8.1.0$", "(8.1.0)", "x8.1.0", "vv8.1.0",
                 "\u0663.0", "8.\u0661", "8.1.0+\u0661", "\uff18.1.0", "8.1.0+build\u00e9"]
# the same bad endpoint in every position the parser reads one
UNSUPPORTED_BOUNDS = (
    [f"{bad} - 9.0" for bad in BAD_ENDPOINTS] + [f"1.0 - {bad}" for bad in BAD_ENDPOINTS]
    + [f"1.0 - 2.0, {bad} - 9.0" for bad in BAD_ENDPOINTS if bad]
    + [f"{op} {bad}" for bad in BAD_ENDPOINTS for op in (">=", "<", "=")]
    + [f">= 1.0, < {bad}" for bad in BAD_ENDPOINTS] + [f"1.0 - 2.0 || {bad}" for bad in BAD_ENDPOINTS]
)
# endpoints that stay readable: what the main branch accepted for real versions
GOOD_ENDPOINTS = ["8", "8.1", "8.1.0", "v8.1.0", "8.1.0-rc1", "8.1.0-rc.1", "8.1.0+build5", "8.1.0+build.5",
                  "8.1.0-rc1+build5"]

# attached and separated prerelease/post suffixes: (endpoint, is_prerelease); "5.0" sorts above a prerelease
# and below a post release of the same number (same vkey the code compares with)
PRERELEASE_FORMS = [("5.0a1", True), ("5.0b2", True), ("5.0rc1", True), ("5.0dev1", True), ("5.0.dev1", True),
                    ("5.0.post1", False), ("5.0post1", False), ("5.0a1.dev2", True), ("5.0A1", True),
                    ("5.0RC1", True), ("5.0.DEV1", True), ("5.0.Post1", False), ("v5.0a1", True),
                    ("5.0-a1", True), ("5.0.a1", True), ("5.0_a1", True), ("5.0-rc1", True), ("5.0_rc1", True),
                    ("5.0-rc.1", True), ("5.0-post1", False), ("5.0_post.1", False), ("5.0.0rc1", True),
                    ("5.0a1+local1", True)]
# malformed look-alikes that must stay unsupported
BAD_PRERELEASE_ENDPOINTS = ["5.0a1.", "5.0a1..2", "5.0a1-", "5.0_", "5.0.", "5.0abc", "5.0a1 b2", "5.0a1!", "5.0xyz1",
                            "5.0a\u0661", "5.0po\u017ft1", "5.0\u212a1", "5.0\u0131", "5.0d\u0130v1", "5.0\u017fnapshot1", "5.0\u0430\u0031", "5.0a1+", "5.0a1*", "5.0.x", "5.0__a1"]


class PhpSrcRangeTest(unittest.TestCase):
    def test_fixture_range_bounds_and_php_85(self):
        for version, affected in FIXTURE_BOUNDS:
            with self.subTest(version=version):
                self.assertEqual(in_range(version, SPEC, PATCHED), affected)

    def test_operators_and_intervals(self):
        for spec, cases in OPERATORS:
            for version, affected in cases:
                with self.subTest(spec=spec, version=version):
                    self.assertEqual(in_range(version, spec), affected)

    def test_unreadable_ranges_still_raise(self):
        for spec in BROKEN_RANGES:
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                in_range("1.5", spec)

    def test_every_unsupported_bound_raises(self):
        for spec in UNSUPPORTED_BOUNDS:
            with self.subTest(spec=spec):
                with self.assertRaises(ValueError):
                    in_range("8.1.5", spec)

    def test_supported_endpoints_are_still_read(self):
        for endpoint in GOOD_ENDPOINTS:
            with self.subTest(endpoint=endpoint):
                in_range("8.1.5", f"{endpoint} - 99")
                in_range("8.1.5", f">= {endpoint}")

    def test_attached_prerelease_forms_in_every_position(self):
        for endpoint, pre in PRERELEASE_FORMS:
            above_low = ("5.0", "5.1") if pre else ("5.1",)   # installed versions at or above the endpoint
            below_low = ("4.9",) if pre else ("4.9", "5.0")
            with self.subTest(endpoint=endpoint):
                for spec in (f"{endpoint} - 99", f">= {endpoint}", f">= {endpoint}, < 99", f"1.0 - 2.0 || {endpoint} - 99"):
                    for version in above_low:
                        self.assertTrue(in_range(version, spec), (spec, version))
                    for version in below_low:
                        self.assertFalse(in_range(version, spec), (spec, version))
                for spec in (f"1 - {endpoint}", f"<= {endpoint}", f"< {endpoint}", f">= 1, < {endpoint}"):
                    for version in below_low:
                        self.assertTrue(in_range(version, spec), (spec, version))
                    for version in above_low:
                        self.assertFalse(in_range(version, spec), (spec, version))
                self.assertTrue(in_range(endpoint, f"= {endpoint}"))

    def test_django_attached_prerelease_bound(self):  # GHSA-frmv-pr5f-9mcr
        self.assertTrue(in_range("5.1.13", ">= 5.0a1, < 5.1.14"))
        self.assertFalse(in_range("5.1.14", ">= 5.0a1, < 5.1.14"))
        self.assertFalse(in_range("4.2.9", ">= 5.0a1, < 5.1.14"))

    def test_malformed_prerelease_look_alikes_raise(self):
        for bad in BAD_PRERELEASE_ENDPOINTS:
            for spec in (f"{bad} - 99", f"1 - {bad}", f">= {bad}", f"< {bad}", f">= 1, < {bad}"):
                with self.subTest(spec=spec), self.assertRaises(ValueError):
                    in_range("5.0", spec)

    def test_long_suffix_is_checked_in_linear_time(self):
        start = time.monotonic()
        for spec in ("5.0" + "a1" * 5000 + "!", "5.0" + "-a" * 5000 + "-"):
            with self.assertRaises(ValueError):
                in_range("5.0", f">= {spec}")
        self.assertLess(time.monotonic() - start, 2.0)

    def test_many_comparators_are_checked_in_linear_time(self):
        spec = ", ".join([">= 1.0"] * 2500 + ["<= 9.0"] * 2500)  # 5000 consistent comparators
        start = time.monotonic()
        self.assertTrue(in_range("5.0", spec))
        self.assertFalse(in_range("9.1", spec))
        self.assertLess(time.monotonic() - start, 2.0)  # a pairwise check needs 25M comparisons (~10 s)

    def test_none_range_still_raises(self):
        with self.assertRaises(ValueError):
            in_range("1.5", None)


class PhpSrcCycleTest(Base):
    """Whole cycle against a fake GitHub: the real advisory is read; broken ones keep the alert."""

    def setUp(self):
        super().setUp()
        self.src.files = {}
        self.repos = [{"repo": "acme/shop", "assets": [
            {"name": "php", "type": "app", "version": "8.1.20", "source": "github:vendor/shop"}]}]

    def publish(self, *vulns, ghsa="GHSA-aaaa-bbbb-cccc", cve="CVE-2099-0001"):
        self.src.repo_advisories = [{"ghsa_id": ghsa, "cve_id": cve, "html_url": "https://github.com/x",
                                     "vulnerabilities": list(vulns)}]

    @staticmethod
    def vuln(rng, patched=""):
        return {"package": {"ecosystem": "", "name": ""}, "vulnerable_version_range": rng,
                "patched_versions": patched}

    def test_real_advisory_is_read_and_cycle_is_complete(self):
        self.src.repo_advisories = [ADVISORY]
        report = self.cycle()
        self.assertEqual(self.statuses(report), [("php", "fix_available")])  # 8.1.20 is inside 8.1.0 - 8.1.28
        self.assertFalse(any("unreadable" in line for line in self.logs), self.logs)

    def test_real_advisory_for_php_85_is_clean_and_complete(self):
        self.repos[0]["assets"][0]["version"] = "8.5.13"
        self.src.repo_advisories = [ADVISORY]
        self.assertEqual(self.statuses(self.cycle()), [("php", "no_known_vulnerability")])

    def test_other_malformed_range_stays_incomplete_and_alerts(self):
        self.publish(self.vuln("1.0 - banana"))
        report = self.cycle()
        self.assertEqual(self.statuses(report), [("php", "source_unavailable")])
        self.assertTrue(any("unreadable version range" in line for line in self.logs), self.logs)
        self.assertTrue(self.src.posts, "the incomplete cycle must still alert")

    def test_one_readable_and_one_unreadable_range_is_incomplete(self):
        self.publish(self.vuln("8.1.0 - 8.1.28"), self.vuln("garbage"))
        self.assertEqual(self.statuses(self.cycle()), [("php", "source_unavailable")])
        self.assertTrue(self.src.posts)

    def test_every_broken_range_marks_source_unavailable_and_alerts(self):
        for spec in AND_BETWEEN_INTERVALS + REVERSED_OR_CONTRADICTORY:
            with self.subTest(spec=spec):
                self.logs.clear()
                self.src.posts.clear()
                tmp = tempfile.TemporaryDirectory()  # fresh state: alerts are deduplicated per state
                self.addCleanup(tmp.cleanup)
                self.dir = tmp.name
                self.publish(self.vuln(spec))
                self.assertEqual(self.statuses(self.cycle()), [("php", "source_unavailable")])
                self.assertTrue(any("unreadable version range" in line for line in self.logs), self.logs)
                self.assertTrue(self.src.posts, "the incomplete cycle must still alert")

    def test_every_unsupported_bound_marks_source_unavailable_and_alerts(self):
        for spec in UNSUPPORTED_BOUNDS:
            with self.subTest(spec=spec):
                self.logs.clear()
                self.src.posts.clear()
                tmp = tempfile.TemporaryDirectory()  # fresh state: alerts are deduplicated per state
                self.addCleanup(tmp.cleanup)
                self.dir = tmp.name
                self.publish(self.vuln(spec))
                self.assertEqual(self.statuses(self.cycle()), [("php", "source_unavailable")])
                self.assertTrue(any("unreadable version range" in line for line in self.logs), self.logs)
                self.assertTrue(self.src.posts, "the incomplete cycle must still alert")

    def assert_affected_and_complete(self, installed, spec, patched="99"):
        self.logs.clear()
        self.src.posts.clear()
        tmp = tempfile.TemporaryDirectory()  # fresh state per case
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.repos[0]["assets"][0]["version"] = installed
        self.publish(self.vuln(spec, patched))
        self.assertEqual(self.statuses(self.cycle()), [("php", "fix_available")], spec)
        self.assertFalse(any("unreadable" in line for line in self.logs), self.logs)

    def test_attached_prerelease_bounds_are_reported_and_cycle_is_complete(self):
        for endpoint, pre in PRERELEASE_FORMS:
            installed = "5.0" if pre else "5.1"  # at/above the endpoint, so the lower bound matches
            for spec in (f">= {endpoint}, < 99", f"{endpoint} - 99", f"1 - {endpoint} || {endpoint} - 99"):
                with self.subTest(spec=spec):
                    self.assert_affected_and_complete(installed, spec)
            below = "4.9" if pre else "5.0"  # below the endpoint, so the upper bound matches
            for spec in (f"1 - {endpoint}", f">= 1, < {endpoint}", f"< {endpoint}"):
                with self.subTest(spec=spec):
                    self.assert_affected_and_complete(below, spec)

    def test_django_headline_case_is_affected_and_cycle_complete(self):  # GHSA-frmv-pr5f-9mcr
        self.assert_affected_and_complete("5.1.13", ">= 5.0a1, < 5.1.14", "5.1.14")

    def test_malformed_prerelease_look_alikes_mark_source_unavailable_and_alert(self):
        for bad in BAD_PRERELEASE_ENDPOINTS:
            for spec in (f">= {bad}, < 99", f"{bad} - 99", f"1 - {bad}"):
                with self.subTest(spec=spec):
                    self.logs.clear()
                    self.src.posts.clear()
                    tmp = tempfile.TemporaryDirectory()
                    self.addCleanup(tmp.cleanup)
                    self.dir = tmp.name
                    self.publish(self.vuln(spec))
                    self.assertEqual(self.statuses(self.cycle()), [("php", "source_unavailable")])
                    self.assertTrue(any("unreadable version range" in line for line in self.logs), self.logs)
                    self.assertTrue(self.src.posts, "the incomplete cycle must still alert")

    def test_comma_separated_fixture_is_still_or_with_inclusive_bounds(self):
        for version, affected in [("7.3.27", True), ("7.4.33", True), ("8.0.2", True), ("8.1.28", True),
                                  ("8.2.19", True), ("8.3.7", True), ("8.5.13", False), ("8.5.14", False)]:
            with self.subTest(version=version):
                self.repos[0]["assets"][0]["version"] = version
                self.src.repo_advisories = [ADVISORY]
                want = "fix_available" if affected else "no_known_vulnerability"
                self.assertEqual(self.statuses(self.cycle()), [("php", want)])


if __name__ == "__main__":
    unittest.main()
