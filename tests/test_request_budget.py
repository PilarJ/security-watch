"""Request budget per patch-check cycle: the code default and the docker-compose default are both 600.

The compose check renders the file read-only (`docker compose config`, never `up`) in a temp directory
with a dummy .env; it is skipped only when docker or compose is not installed (a rejected configuration fails), the static text check still runs.

Run: python3 -m unittest -v tests.test_request_budget
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(HERE, "..", "watcher"))
sys.path.insert(0, HERE)

import patch_watch  # noqa: E402
from test_patch_watch import Base  # noqa: E402

COMPOSE = os.path.join(ROOT, "docker-compose.yml")
VAR = "PATCH_WATCH_REQUEST_BUDGET"


class CodeDefaultTest(Base):
    def budget(self, env):
        with mock.patch.dict(os.environ, env, clear=True):
            return patch_watch.from_env(lambda: self.repos, self.notifier(), "tok", self.logs.append, self.dir).budget

    def test_default_is_600_and_variable_is_read(self):
        self.assertEqual(patch_watch.DEFAULT_BUDGET, 600)
        self.assertEqual(self.budget({}), 600)
        self.assertEqual(self.budget({VAR: ""}), 600)
        self.assertEqual(self.budget({VAR: "not a number"}), 600)
        self.assertEqual(self.budget({VAR: "450"}), 450)


class ComposeDefaultTest(unittest.TestCase):
    def test_compose_text_uses_the_overridable_default(self):
        with open(COMPOSE) as f:
            self.assertIn(f"{VAR}: ${{{VAR}:-600}}", f.read())

    def render(self, shell_env=None, dotenv=""):
        """Value of the variable in the watcher service after `docker compose config`."""
        docker = shutil.which("docker")
        if not docker:
            self.skipTest("docker not available")
        if subprocess.run([docker, "compose", "version"], capture_output=True, timeout=60).returncode:
            self.skipTest("docker compose not installed")  # only a missing tool skips; a bad config must fail
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(COMPOSE, tmp)
            with open(os.path.join(tmp, ".env"), "w") as f:
                f.write("GITHUB_TOKEN=dummy\n" + dotenv)  # the file has `env_file: .env`, so it must exist
            env = {"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", ""), **(shell_env or {})}
            done = subprocess.run([docker, "compose", "-f", os.path.join(tmp, "docker-compose.yml"), "config",
                                   "--format", "json"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, "docker compose rejected the configuration: " + done.stderr.strip()[:200])
        import json
        return json.loads(done.stdout)["services"]["watcher"]["environment"][VAR]

    def test_rendered_default_and_explicit_values(self):
        self.assertEqual(self.render(), "600")                                  # unset
        self.assertEqual(self.render({VAR: "450"}), "450")                      # shell wins
        self.assertEqual(self.render(dotenv=f"{VAR}=300\n"), "300")             # .env wins
        self.assertEqual(self.render({VAR: ""}), "600")                         # empty -> default

    def render_with_fake_docker(self, returncode, stdout="", stderr=""):
        """Run render() against a stubbed docker; returns (value, environment of the `config` call)."""
        envs = []

        def run(cmd, **kwargs):
            if cmd[1:] == ["compose", "version"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            envs.append(kwargs["env"])
            return subprocess.CompletedProcess(cmd, returncode, stdout, stderr)

        with mock.patch.object(shutil, "which", return_value="docker"), mock.patch.object(subprocess, "run", run):
            value = self.render()
        return value, envs[0]

    def test_render_does_not_force_a_docker_context(self):
        out = '{"services": {"watcher": {"environment": {"%s": "600"}}}}' % VAR
        value, env = self.render_with_fake_docker(0, stdout=out)
        self.assertEqual(value, "600")
        self.assertNotIn("DOCKER_CONTEXT", env)  # a machine without that context must still render

    def test_rejected_configuration_fails(self):
        with self.assertRaisesRegex(AssertionError, "rejected the configuration: bad file"):
            self.render_with_fake_docker(1, stderr="bad file")


if __name__ == "__main__":
    unittest.main()
