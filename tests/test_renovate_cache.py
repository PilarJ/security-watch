"""Run the `renovate` service loop from docker-compose.yml against stubs."""
import json
import os
import re
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

COMPOSE = Path(__file__).resolve().parent.parent / "docker-compose.yml"
# Renovate's default base dir in the image; neither config.js nor compose overrides it.
BASE_DIR = "/tmp/renovate"
CACACHE = "cache/others/npm/_cacache"
ITERATIONS = 3


def loop_script():
    """The script passed to `bash -c` by the renovate service, as Compose would run it."""
    service = re.search(r"^  renovate:\n(.*?)(?=^  \S)", COMPOSE.read_text(), re.M | re.S).group(1)
    command = json.loads(re.search(r"^    command: (\[.*\])$", service, re.M).group(1))
    return command[2].replace("$$", "$")


class RenovateLoopTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base = self.root / "renovate"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "calls.log"
        # `sleep` ends the otherwise endless loop after ITERATIONS rounds.
        self.stub("sleep", f"""
            echo "sleep $*" >> "{self.log}"
            [ "$(grep -c '^sleep' "{self.log}")" -lt {ITERATIONS} ] || kill "$PPID"
        """)

    def stub(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/sh\n" + textwrap.dedent(body))
        path.chmod(0o755)

    def stub_renovate(self, status=0, fill_cache=True):
        fill = f"""
            mkdir -p "{self.base}/{CACACHE}/index-v5"
            echo x > "{self.base}/{CACACHE}/index-v5/entry"
        """ if fill_cache else ""
        self.stub("renovate", f"""
            [ -e "{self.base}/{CACACHE}" ] && left=present || left=absent
            echo "renovate cacache=$left" >> "{self.log}"
            {textwrap.dedent(fill)}
            exit {status}
        """)

    def run_loop(self):
        env = {"PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}"}
        # Never let the test touch the real /tmp/renovate.
        script = loop_script().replace(BASE_DIR + "/", f"{self.base}/")
        subprocess.run(["bash", "-c", script], env=env, timeout=30, capture_output=True)
        return self.log.read_text().splitlines()

    def assert_clean_rounds(self, calls):
        self.assertEqual(calls, ["renovate cacache=absent", "sleep 3600"] * ITERATIONS)
        self.assertFalse((self.base / CACACHE).exists())

    def test_cache_is_deleted_after_every_run(self):
        self.stub_renovate()
        self.assert_clean_rounds(self.run_loop())

    def test_cache_is_deleted_after_a_failed_run(self):
        self.stub_renovate(status=1)
        self.assert_clean_rounds(self.run_loop())

    def test_missing_cache_directory_does_not_stop_the_loop(self):
        self.stub_renovate(fill_cache=False)
        self.assert_clean_rounds(self.run_loop())

    def test_nothing_else_under_the_base_dir_is_deleted(self):
        keep = [
            "cache/others/npm/_logs/debug.log",
            "cache/others/npm/_npx/pkg",
            "cache/others/yarn/entry",
            "cache/containerbase/tool",
            "cache/renovate/repository.json",
            "repos/github/owner/name/_cacache/file",
        ]
        for name in keep:
            path = self.base / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x")
        self.stub_renovate()
        self.run_loop()
        left = sorted(str(p.relative_to(self.base)) for p in self.base.rglob("*") if p.is_file())
        self.assertEqual(left, sorted(keep))

    def test_failed_deletion_does_not_stop_the_loop(self):
        self.stub_renovate()
        self.stub("rm", f"""
            echo "rm $*" >> "{self.log}"
            exit 1
        """)
        calls = self.run_loop()
        self.assertEqual(
            [c.split()[0] for c in calls], ["renovate", "rm", "sleep"] * ITERATIONS
        )
        self.assertEqual(calls[1], f"rm -rf {self.base}/{CACACHE}")


if __name__ == "__main__":
    unittest.main()
