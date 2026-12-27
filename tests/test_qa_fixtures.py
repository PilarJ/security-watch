"""Synthetic QA fixtures for the patch-availability check: scheduling, state, notifications.

No network, no containers, no real tokens: every outbound call goes through the injectable
`fetch` / clock / notifier seams, and a socket guard fails any test that tries a real connection.
Each scenario prints one readable line (`QA-FIXTURE ...`).

Run: make qa-fixtures   (or: python3 -m unittest -v tests.test_qa_fixtures)
"""
import json
import os
import socket
import sys
import threading
import unittest
import urllib.request
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "watcher"))
sys.path.insert(0, HERE)

import patch_watch  # noqa: E402
from test_patch_watch import CVE, GHSA, REPO, Base, composer  # noqa: E402

FIXED = "1.0.1"
EXPECTED_TEXT = f"{REPO}: acme/lib 1.0.0 → {FIXED} ({CVE})"
WEBHOOK_HOST = "hooks.slack.test"
TOKEN = "tok"


class QABase(Base):
    """Base + a socket guard: any real connection attempt is recorded and fails the test."""

    def setUp(self):
        super().setUp()
        self.network_attempts = []

        def refuse(*args, **kwargs):
            self.network_attempts.append(args[:2])
            raise AssertionError("QA fixture tried to use the real network")

        for target, name in ((socket.socket, "connect"), (socket.socket, "connect_ex"),
                             (socket, "create_connection"), (socket, "getaddrinfo")):
            patcher = mock.patch.object(target, name, refuse)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(self.assert_no_network)

    def assert_no_network(self):
        self.assertEqual(self.network_attempts, [], "real network attempt detected")

    def say(self, area, scenario, observed):
        print(f"\nQA-FIXTURE [{area}] {scenario}: OK - {observed}", flush=True)

    def sent(self):
        return len(self.src.posts)


class SocketGuardTest(QABase):
    def test_real_connection_attempt_fails_the_test(self):
        with self.assertRaises(Exception):
            urllib.request.urlopen("http://example.invalid/", timeout=1)  # nosemgrep
        with self.assertRaises(Exception):
            patch_watch.http_fetch("GET", "https://api.github.com/user", {}, None, 1)
        with self.assertRaises(AssertionError):
            socket.create_connection(("127.0.0.1", 9))
        self.assertGreaterEqual(len(self.network_attempts), 2)
        # the guard would otherwise fail this very test in cleanup
        self.say("guard", "real socket attempt", f"{len(self.network_attempts)} attempts refused")
        self.network_attempts.clear()

    def test_fixtures_are_wired_to_the_fake_not_the_network(self):
        self.src.publish(fixed=FIXED)
        self.cycle()
        self.assertTrue(self.src.calls)
        self.assertEqual(self.network_attempts, [])
        self.say("guard", "cycle through fake sources", f"{len(self.src.calls)} fake calls, 0 sockets")


class SchedulingTest(QABase):
    """run_forever with a fake clock; Stop.wait() stands in for sleeping and moves the clock."""

    def loop(self, wait_jumps, cycle_seconds=0, stop_after=None):
        """Run the real loop. wait_jumps[i] = how far the clock moves during the i-th wait (None = what
        was asked). Returns (cycle start times, wait lengths asked, outbound calls seen at each wait)."""
        starts, waits, calls_at_wait = [], [], []
        w = self.watcher()
        real = w.run_cycle
        test = self

        def cycle():
            starts.append(test.clock.t)
            result = real()
            test.clock.t += cycle_seconds
            return result

        class Stop:
            def is_set(self_):
                return len(waits) >= (stop_after if stop_after is not None else len(wait_jumps))

            def wait(self_, seconds):
                waits.append(seconds)
                calls_at_wait.append(len(test.src.calls))
                jump = wait_jumps[len(waits) - 1]
                test.clock.t += seconds if jump is None else jump

        with mock.patch.object(w, "run_cycle", cycle):
            w.run_forever(Stop())
        return starts, waits, calls_at_wait

    def test_cycles_start_exactly_15_minutes_apart(self):
        self.src.publish(fixed=FIXED)
        t0 = self.clock.t
        starts, waits, _ = self.loop([None, None, None], cycle_seconds=120)
        self.assertEqual(starts, [t0, t0 + 900, t0 + 1800])
        self.assertEqual(waits, [780, 780, 780])  # 900 s interval minus the 120 s the cycle took
        self.say("scheduling", "15 minute interval", f"cycle starts {[s - t0 for s in starts]} s, one cycle each")

    def test_stopping_before_15_minutes_have_elapsed_runs_nothing(self):
        self.src.publish(fixed=FIXED)
        t0 = self.clock.t
        starts, waits, calls_at_wait = self.loop([899], stop_after=1)
        self.assertEqual(starts, [t0])  # the first cycle only
        self.assertEqual(waits, [900])
        self.assertEqual(len(self.src.calls), calls_at_wait[0], "outbound call after the wait began")
        self.assertEqual(self.clock.t - t0, 899)
        self.say("scheduling", "stop at 14:59", "no second cycle, 0 outbound calls after the first cycle")

    def test_long_clock_gap_runs_one_cycle_not_a_burst(self):
        self.src.publish(fixed=FIXED)
        t0 = self.clock.t
        starts, waits, _ = self.loop([5 * 3600, None, None])
        self.assertEqual(starts, [t0, t0 + 5 * 3600, t0 + 5 * 3600 + 900])
        self.assertEqual(waits, [900, 900, 900])
        self.say("scheduling", "clock jumps 5 h", f"one cycle after the jump, next wait {waits[1]} s, no catch-up burst")

    def test_cycle_longer_than_interval_does_not_pile_up(self):
        t0 = self.clock.t
        starts, waits, _ = self.loop([None, None, None], cycle_seconds=1000)
        self.assertEqual(waits, [0, 0, 0])
        self.assertEqual(starts, [t0, t0 + 1000, t0 + 2000])  # strictly one after another
        self.say("scheduling", "cycle takes 1000 s", "next cycle starts after it ends, never in parallel")

    def test_overlapping_cycle_is_skipped_without_outbound_calls(self):
        self.src.publish(fixed=FIXED)
        first = self.watcher()
        seen = {}
        real = self.src.route

        def route(*args):
            if not seen:
                before = len(self.src.calls)
                seen["result"] = self.watcher().run_cycle()
                seen["calls"] = len(self.src.calls) - before
            return real(*args)

        self.src.route = route
        self.assertIsNotNone(first.run_cycle())
        self.assertIsNone(seen["result"])
        self.assertEqual(seen["calls"], 0)
        self.assertTrue(any("skipped, another check is still running" in line for line in self.logs))
        self.assertIsNotNone(self.cycle(), "lock must be released afterwards")
        self.say("scheduling", "overlapping cycles", "second cycle skipped, 0 outbound calls, lock released")

    def test_dry_run_decides_like_a_real_run_and_writes_nothing(self):
        self.src.publish(fixed=FIXED)
        dry = self.cycle(dry_run=True)
        self.assertEqual(os.listdir(self.dir), [])
        self.assertEqual(self.src.posts, [])
        self.assertEqual([u for _, u, _ in self.src.calls if WEBHOOK_HOST in u], [])
        self.assertTrue(any("[dry-run]" in line for line in self.logs))
        self.clock.t -= 900
        real = self.cycle()
        self.assertEqual(dry["targets"], real["targets"])
        self.assertEqual(dry["notify"], real["notify"])
        self.assertEqual(self.sent(), 1, "dry run must not use up the notification")
        self.say("scheduling", "dry-run vs real run", "same plan, dry run wrote 0 files and sent 0 messages")


class StateTest(QABase):
    def test_missing_file_means_first_run(self):
        w = self.watcher()
        state, note = w._load()
        self.assertEqual((state, note), (patch_watch.new_state(), None))
        self.assertFalse(state["checked"])
        self.assertFalse(os.path.exists(w.path))
        self.say("state", "missing file", "first run, empty state, no corrupt note")

    def test_round_trip_through_a_temp_file(self):
        self.src.publish(fixed=FIXED)
        self.cycle()
        on_disk = self.state()
        w = self.watcher()
        loaded, note = w._load()
        self.assertIsNone(note)
        self.assertEqual(loaded, on_disk)
        w._save(loaded)
        self.assertEqual(self.state(), on_disk)
        self.assertEqual(sorted(os.listdir(self.dir)), ["patch_watch.json", "patch_watch.lock"])
        self.say("state", "save/load round trip", f"{len(on_disk['targets'])} target(s) equal after load+save")

    def test_state_survives_restart_and_does_not_notify_again(self):
        self.src.publish(fixed=FIXED)
        self.cycle()
        self.assertEqual(self.sent(), 1)
        before = self.state()
        for _ in range(2):  # brand new objects, same state dir
            self.cycle()
        self.assertEqual(self.sent(), 1)
        self.assertEqual(self.state()["notified"], before["notified"])
        self.say("state", "restart", "2 new watcher objects, same file, still 1 message in total")

    def test_corrupt_file_is_kept_aside_and_reported(self):
        self.src.publish(fixed=FIXED)
        self.cycle()
        path = os.path.join(self.dir, "patch_watch.json")
        garbage = "{ this is not json"
        with open(path, "w") as f:
            f.write(garbage)
        self.cycle()
        kept = [n for n in os.listdir(self.dir) if ".corrupt" in n]
        self.assertEqual(len(kept), 1)
        with open(os.path.join(self.dir, kept[0])) as f:
            self.assertEqual(f.read(), garbage)
        self.assertTrue(any("corrupt" in p for p in self.src.posts), self.src.posts)
        self.assertIsInstance(self.state(), dict)  # a fresh state was written
        self.say("state", "corrupt file", f"kept as {kept[0]}, reported in a message, fresh state written")

    def test_interrupted_write_keeps_previous_state(self):
        self.cycle()
        before = self.state()
        self.src.publish(fixed=FIXED)
        with mock.patch("patch_watch.os.replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.cycle()
        self.assertEqual(self.state(), before)
        self.assertEqual(self.src.posts, [], "nothing may be announced that was not saved")
        self.cycle()  # next cycle after the disk recovered
        self.assertEqual(self.sent(), 1)
        self.say("state", "interrupted write", "previous state intact, nothing sent, next cycle recovers")


class NotificationTest(QABase):
    def test_new_fix_sends_exactly_one_message_with_expected_text(self):
        self.src.publish(fixed=None)
        self.cycle()
        self.assertEqual(self.sent(), 0)
        self.src.publish(fixed=FIXED, modified="2")
        self.cycle()
        self.assertEqual(self.sent(), 1)
        message = self.src.posts[0]
        self.assertIn(EXPECTED_TEXT, message)
        for secret in (TOKEN, WEBHOOK_HOST, "Bearer", "Authorization"):
            self.assertNotIn(secret, message)
        self.say("notifications", "new fix", f"1 message: {message.splitlines()[-1]!r}")

    def test_same_finding_in_following_cycles_is_not_sent_again(self):
        self.src.publish(fixed=FIXED)
        for _ in range(4):
            self.cycle()
        self.src.publish(fixed=FIXED, modified="2")  # advisory touched upstream, same finding
        self.cycle()
        self.assertEqual(self.sent(), 1)
        self.say("notifications", "no duplicates", "5 cycles, 1 message")

    def test_resolved_then_reintroduced_notifies_again(self):
        self.src.publish(fixed=FIXED)
        self.cycle()
        self.src.files["composer.lock"] = composer(("acme/lib", FIXED))  # upgraded: finding is gone
        self.cycle()
        self.assertEqual(self.sent(), 1)
        self.src.files["composer.lock"] = composer(("acme/lib", "1.0.0"))  # downgraded: finding is back
        self.cycle()
        self.assertEqual(self.sent(), 2)
        self.assertIn(EXPECTED_TEXT, self.src.posts[1])  # the first message also carries the first-check summary
        self.say("notifications", "resolved then reintroduced", "2 messages in total, second after the return")

    def test_first_run_backlog_is_one_summary(self):
        names = [f"acme/p{i}" for i in range(25)]
        self.src.files["composer.lock"] = composer(*[(n, "1.0.0") for n in names])
        self.src.publish(fixed="2.0.0")
        record = self.src.vulns[GHSA]
        record["affected"] = [{**record["affected"][0], "package": {"ecosystem": "Packagist", "name": n}}
                              for n in names]
        self.src.osv = {(n, "1.0.0"): [GHSA] for n in names}
        self.cycle()
        self.assertEqual(self.sent(), 1)
        self.assertIn("25 fix available", self.src.posts[0])
        self.assertIn("more", self.src.posts[0])  # list is truncated, the rest only counted
        self.say("notifications", "first-run backlog", "25 findings -> 1 summary message")

    def test_failing_notifier_is_retried_and_never_crashes_the_cycle(self):
        self.src.publish(fixed=FIXED)
        self.src.fail_posts = True
        for _ in range(2):
            self.assertIsNotNone(self.cycle())  # a report, no exception
        self.assertEqual(self.sent(), 0)
        self.assertTrue(any("slack notification failed" in line for line in self.logs))
        self.assertFalse(any(WEBHOOK_HOST in line or TOKEN + "'" in line for line in self.logs),
                         "log must not leak the webhook")
        self.src.fail_posts = False
        self.cycle()
        self.assertEqual(self.sent(), 1)  # retried and delivered
        self.assertIn(EXPECTED_TEXT, self.src.posts[0])
        self.cycle()
        self.assertEqual(self.sent(), 1)  # and not again
        self.say("notifications", "notifier down", "2 failed cycles survived, delivered once after recovery")

    def test_http_error_from_the_notifier_is_also_retried(self):
        self.src.publish(fixed=FIXED)
        outage = [True]

        def fetch(method, url, headers, body, timeout):
            if WEBHOOK_HOST in url and outage[0]:
                self.src.calls.append((method, url, headers))
                return 500, {}, b""
            return self.src(method, url, headers, body, timeout)

        def cycle():
            self.clock.t += 900
            return patch_watch.PatchWatch(lambda: self.repos, self.notifier(), TOKEN, self.logs.append, self.dir,
                                          fetch=fetch, clock=self.clock).run_cycle()

        self.assertIsNotNone(cycle())
        self.assertEqual(self.sent(), 0)
        outage[0] = False
        cycle()
        cycle()
        self.assertEqual(self.sent(), 1)
        self.say("notifications", "notifier answers HTTP 500", "kept, delivered once on the next cycle")


if __name__ == "__main__":
    unittest.main()
