import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agent_shield import versioning


class TestParseVersion(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(versioning.parse_version("1.2.3"), (1, 2, 3))

    def test_v_prefix(self):
        self.assertEqual(versioning.parse_version("v2.0"), (2, 0))

    def test_suffix_stripped(self):
        self.assertEqual(versioning.parse_version("1.2.3-beta.1"), (1, 2, 3))
        self.assertEqual(versioning.parse_version("1.2.3+build5"), (1, 2, 3))

    def test_unparsable(self):
        self.assertIsNone(versioning.parse_version("not-a-version"))
        self.assertIsNone(versioning.parse_version(""))
        self.assertIsNone(versioning.parse_version(None))


class TestSatisfies(unittest.TestCase):
    def test_exact(self):
        self.assertTrue(versioning.satisfies("1.2.3", "1.2.3"))
        self.assertFalse(versioning.satisfies("1.2.4", "1.2.3"))

    def test_less_than(self):
        self.assertTrue(versioning.satisfies("4.17.20", "<4.17.21"))
        self.assertFalse(versioning.satisfies("4.17.21", "<4.17.21"))

    def test_compound_range(self):
        self.assertTrue(versioning.satisfies("1.5.0", ">=1.0.0,<2.0.0"))
        self.assertFalse(versioning.satisfies("2.0.0", ">=1.0.0,<2.0.0"))
        self.assertTrue(versioning.satisfies("1.5.0", ">= 1.0.0, < 2.0.0"))

    def test_alternatives(self):
        spec = "<1.0.0 || >=2.0.0,<2.1.0"
        self.assertTrue(versioning.satisfies("0.9.0", spec))
        self.assertTrue(versioning.satisfies("2.0.5", spec))
        self.assertFalse(versioning.satisfies("1.5.0", spec))
        self.assertFalse(versioning.satisfies("2.2.0", spec))

    def test_wildcard(self):
        self.assertTrue(versioning.satisfies("1.2.9", "1.2.x"))
        self.assertFalse(versioning.satisfies("1.3.0", "1.2.x"))
        self.assertTrue(versioning.satisfies("9.9.9", "*"))

    def test_padding(self):
        self.assertTrue(versioning.satisfies("1.2", "=1.2.0"))
        self.assertTrue(versioning.satisfies("1.10.0", ">1.9.9"))

    def test_unparsable_version_never_satisfies(self):
        self.assertFalse(versioning.satisfies("garbage", "<1.0.0"))

    def test_empty_range_never_satisfies(self):
        self.assertFalse(versioning.satisfies("1.0.0", ""))


if __name__ == "__main__":
    unittest.main()
