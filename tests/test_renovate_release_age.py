"""Check which update types the 3-day release age in renovate/config.js claims to cover."""
import json
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Renovate does not apply minimumReleaseAge to these, so the config must not promise it.
UNCHECKED = ("pin", "pinDigest")
CHECKED = ("minor", "patch", "digest")

LOAD = """
const fs = require('fs');
const read = fs.readFileSync;
fs.readFileSync = (path, ...rest) =>
  path === '/config/repos.json' ? JSON.stringify({ repos: [] }) : read(path, ...rest);
process.stdout.write(JSON.stringify(require(process.argv[1])));
"""


def load_config():
    out = subprocess.run(["node", "-e", LOAD, str(ROOT / "renovate" / "config.js")],
                         check=True, capture_output=True, text=True, timeout=30)
    return json.loads(out.stdout)


def effective(config, update_type):
    """Merge the matching packageRules in order, as Renovate does."""
    merged = {}
    for rule in config["packageRules"]:
        if update_type in rule["matchUpdateTypes"]:
            merged.update(rule)
    return merged


class ReleaseAgeTest(unittest.TestCase):
    def setUp(self):
        self.config = load_config()

    def test_age_is_not_claimed_for_update_types_renovate_does_not_check(self):
        for update_type in UNCHECKED:
            with self.subTest(update_type):
                rule = effective(self.config, update_type)
                self.assertNotIn("minimumReleaseAge", {**self.config, **rule})
                self.assertNotIn("internalChecksFilter", {**self.config, **rule})

    def test_age_applies_to_checked_update_types(self):
        for update_type in CHECKED:
            with self.subTest(update_type):
                rule = effective(self.config, update_type)
                self.assertEqual(rule.get("minimumReleaseAge"), "3 days")
                self.assertEqual(rule.get("internalChecksFilter"), "strict")

    def test_non_major_updates_stay_grouped_and_are_never_automerged(self):
        for update_type in (*CHECKED, "pin"):
            with self.subTest(update_type):
                rule = effective(self.config, update_type)
                self.assertEqual(rule.get("groupSlug"), "non-major")
                self.assertIs(rule.get("automerge"), False)

    def test_readme_says_pins_are_not_covered(self):
        self.assertIn("pin PRs are not covered by this wait", (ROOT / "README.md").read_text())


if __name__ == "__main__":
    unittest.main()
