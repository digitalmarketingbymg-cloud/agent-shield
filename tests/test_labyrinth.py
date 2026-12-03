import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agent_shield import labyrinth


class TestLabyrinth(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.base = os.path.join(self.tmp, "labyrinth")
        os.makedirs(self.base)

    def test_plant_and_check_clean(self):
        labyrinth.create_compartment(self.base, "vault")
        token = labyrinth.plant_decoy(self.base, "notes/project-notes.txt",
                                      kind="notes")
        self.assertTrue(token.startswith("CANARY-"))
        labyrinth.seal_compartment(self.base, "vault")
        self.assertEqual(labyrinth.check_tripwires(self.base), [])

    def test_modified_decoy_trips(self):
        labyrinth.plant_decoy(self.base, "config/service.conf", kind="config")
        target = os.path.join(self.base, "config", "service.conf")
        with open(target, "a", encoding="utf-8") as fh:
            fh.write("tampered = true\n")
        findings = labyrinth.check_tripwires(self.base)
        self.assertTrue(any(f["kind"] == "DECOY-TRIPPED" for f in findings))

    def test_missing_decoy_reported(self):
        labyrinth.plant_decoy(self.base, "draft.txt", kind="document")
        os.remove(os.path.join(self.base, "draft.txt"))
        findings = labyrinth.check_tripwires(self.base)
        self.assertTrue(any(f["kind"] == "DECOY-MISSING" for f in findings))

    def test_compartment_content_change_detected(self):
        comp = labyrinth.create_compartment(self.base, "vault")
        kept = os.path.join(comp, "kept.txt")
        with open(kept, "w", encoding="utf-8") as fh:
            fh.write("original")
        labyrinth.seal_compartment(self.base, "vault")
        self.assertEqual(labyrinth.check_tripwires(self.base), [])
        with open(kept, "w", encoding="utf-8") as fh:
            fh.write("changed")
        findings = labyrinth.check_tripwires(self.base)
        self.assertTrue(any(f["kind"] == "COMPARTMENT-CHANGED"
                            for f in findings))

    def test_compartment_permissions(self):
        comp = labyrinth.create_compartment(self.base, "vault")
        mode = os.stat(comp).st_mode & 0o777
        self.assertEqual(mode, 0o700)
        os.chmod(comp, 0o755)
        findings = labyrinth.check_tripwires(self.base)
        self.assertTrue(any(f["kind"] == "COMPARTMENT-PERMS"
                            for f in findings))

    def test_tokens_are_unique(self):
        t1 = labyrinth.plant_decoy(self.base, "a.txt")
        t2 = labyrinth.plant_decoy(self.base, "b.txt")
        self.assertNotEqual(t1, t2)


if __name__ == "__main__":
    unittest.main()
