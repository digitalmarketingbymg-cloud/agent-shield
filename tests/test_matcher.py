import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agent_shield import matcher
from agent_shield.advisories import load_advisories
from agent_shield.inventory import load_inventory


def _write(tmp, name, data):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    return path


INVENTORY = {
    "components": [
        {
            "name": "app-one",
            "ecosystem": "npm",
            "packages": [
                {"name": "lodash", "version": "4.17.20"},
                {"name": "express", "version": "4.18.2"},
                {"name": "left-pad", "version": "1.3.0"},
                {"name": "weird", "version": "not-a-version"},
            ],
            "runtimes": [{"name": "node", "version": "20.11.0"}],
        }
    ]
}

FEED = {
    "advisories": [
        {"id": "ADV-1", "package": "lodash", "ecosystem": "npm",
         "affected": "<4.17.21", "fixed": "4.17.21", "severity": "high",
         "title": "lodash issue"},
        {"id": "ADV-2", "package": "express", "ecosystem": "npm",
         "affected": "<4.17.3", "fixed": "4.17.3", "severity": "medium",
         "title": "express issue"},
        {"id": "ADV-3", "package": "node", "ecosystem": "runtime",
         "affected": "<20.11.1", "fixed": "20.11.1", "severity": "high",
         "title": "node issue"},
        {"id": "ADV-4", "package": "weird", "ecosystem": "npm",
         "affected": "<2.0.0", "severity": "low", "title": "weird issue"},
    ]
}


class TestMatcher(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        inv = load_inventory(_write(self.tmp, "inv.json", INVENTORY))
        feed = load_advisories(_write(self.tmp, "feed.json", FEED))
        self.report = matcher.match(inv, feed)

    def test_exposed_found(self):
        names = {(f["package"], f["advisory"]) for f in self.report["findings"]}
        self.assertIn(("lodash", "ADV-1"), names)
        self.assertIn(("node", "ADV-3"), names)

    def test_not_exposed(self):
        verdicts = {v["package"]: v["verdict"] for v in self.report["verdicts"]}
        self.assertEqual(verdicts["express"], matcher.NOT_EXPOSED)

    def test_unlisted_not_claimed_safe(self):
        verdicts = {v["package"]: v["verdict"] for v in self.report["verdicts"]}
        self.assertNotIn("left-pad", verdicts)
        self.assertEqual(self.report["summary"]["unlisted_in_feed"], 1)

    def test_unparsed_never_safe(self):
        verdicts = {v["package"]: v["verdict"] for v in self.report["verdicts"]}
        self.assertEqual(verdicts["weird"], matcher.UNPARSED)
        self.assertEqual(self.report["summary"]["unparsed"], 1)

    def test_summary_counts(self):
        s = self.report["summary"]
        self.assertEqual(s["packages_total"], 5)
        self.assertEqual(s["exposed"], 2)
        self.assertEqual(s["not_exposed"], 1)

    def test_render_mentions_fixed(self):
        text = matcher.render_text(self.report)
        self.assertIn("EXPOSED", text)
        self.assertIn("4.17.21", text)


class TestExampleFiles(unittest.TestCase):
    def test_bundled_examples_match(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        inv = load_inventory(os.path.join(root, "examples", "inventory.example.json"))
        feed = load_advisories(os.path.join(root, "examples", "advisories.example.json"))
        report = matcher.match(inv, feed)
        exposed = {f["package"] for f in report["findings"]}
        self.assertEqual(exposed, {"lodash", "node"})
        # express is named in the feed and outside the affected range.
        self.assertEqual(report["summary"]["not_exposed"], 1)
        # requests is not named in the feed at all: counted, never
        # claimed as NOT EXPOSED.
        self.assertEqual(report["summary"]["unlisted_in_feed"], 1)


if __name__ == "__main__":
    unittest.main()
