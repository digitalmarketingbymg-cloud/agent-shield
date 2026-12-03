import os
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agent_shield import intake


class TestStructural(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def _file(self, name, data):
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_plain_text_warns_without_av(self):
        # No ClamAV in the test environment contract: scan_file is
        # called without a clamscan path, so the AV layer is
        # unavailable and the ceiling is WARN, never a silent PASS.
        path = self._file("note.txt", b"hello world\n")
        result = intake.scan_file(path)
        self.assertEqual(result["verdict"], intake.WARN)
        self.assertTrue(any("antivirus layer unavailable" in r
                            for r in result["reasons"]))

    def test_disguised_executable_blocks(self):
        path = self._file("photo.jpg", b"MZ" + b"\x00" * 100)
        result = intake.scan_file(path)
        self.assertEqual(result["verdict"], intake.BLOCK)

    def test_disguised_executable_quarantined(self):
        qdir = os.path.join(self.tmp, "quarantine")
        path = self._file("invoice.pdf", b"MZ" + b"\x00" * 100)
        result = intake.scan_file(path, quarantine_dir=qdir)
        self.assertEqual(result["verdict"], intake.BLOCK)
        self.assertIsNotNone(result["quarantined_as"])
        self.assertTrue(os.path.isfile(result["quarantined_as"]))
        # The original is never moved or deleted.
        self.assertTrue(os.path.isfile(path))

    def test_pdf_with_pdf_extension_not_flagged_for_kind(self):
        path = self._file("doc.pdf", b"%PDF-1.7\nbody\n")
        findings, _size = intake.structural_scan(path)
        kind_reasons = [r for _v, r in findings if "content looks like" in r]
        self.assertEqual(kind_reasons, [])

    def test_empty_file_warns(self):
        path = self._file("empty.txt", b"")
        findings, _size = intake.structural_scan(path)
        self.assertTrue(any(v == intake.WARN for v, _r in findings))

    def test_zip_with_traversal_member_blocks(self):
        path = os.path.join(self.tmp, "evil.zip")
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("../escape.txt", "x")
        findings, _size = intake.structural_scan(path)
        self.assertTrue(any(v == intake.BLOCK for v, _r in findings))

    def test_zip_with_executable_member_warns(self):
        path = os.path.join(self.tmp, "bundle.zip")
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("setup.exe", "MZ")
            zf.writestr("readme.txt", "hi")
        findings, _size = intake.structural_scan(path)
        self.assertTrue(any("executable member" in r for _v, r in findings))

    def test_clean_zip_no_structural_findings(self):
        path = os.path.join(self.tmp, "ok.zip")
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("readme.txt", "hi")
        findings, _size = intake.structural_scan(path)
        self.assertEqual(findings, [])


class TestScanOnceState(unittest.TestCase):
    def test_second_sweep_skips_unchanged(self):
        # A PASS file is fully skipped on the second sweep. (A file
        # whose verdict was WARN or BLOCK is reported again while it
        # remains in place — that is the round-2 D2-5 honesty rule,
        # covered in test_adversarial_regressions.py. This test uses
        # a stub clamscan so the fixture can earn a real PASS.)
        tmp = tempfile.mkdtemp()
        folder = os.path.join(tmp, "incoming")
        os.makedirs(folder)
        with open(os.path.join(folder, "a.txt"), "w") as fh:
            fh.write("hello")
        stub = os.path.join(tmp, "stub-clamscan.sh")
        with open(stub, "w") as fh:
            fh.write("#!/bin/sh\necho \"$1: OK\"\nexit 0\n")
        os.chmod(stub, 0o755)
        state = os.path.join(tmp, "state.json")
        results1, skipped1 = intake.scan_path(
            folder, state_path=state, clamscan_path=stub)
        self.assertEqual(len(results1), 1)
        self.assertEqual(results1[0]["verdict"], intake.PASS)
        self.assertEqual(skipped1, 0)
        results2, skipped2 = intake.scan_path(
            folder, state_path=state, clamscan_path=stub)
        self.assertEqual(len(results2), 0)
        self.assertEqual(skipped2, 1)
        # A changed file is a new arrival.
        with open(os.path.join(folder, "a.txt"), "w") as fh:
            fh.write("hello again")
        results3, skipped3 = intake.scan_path(
            folder, state_path=state, clamscan_path=stub)
        self.assertEqual(len(results3), 1)
        self.assertEqual(skipped3, 0)


class TestClamavDegradation(unittest.TestCase):
    def test_missing_binary_is_unavailable(self):
        status, _detail = intake.clamav_scan(
            __file__, "/nonexistent/path/clamscan")
        self.assertEqual(status, "UNAVAILABLE")

    def test_find_clamscan_bad_path(self):
        self.assertIsNone(intake.find_clamscan("/nonexistent/clamscan"))


if __name__ == "__main__":
    unittest.main()
