import os
import socket
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agent_shield import connwatch


def fake_probe_factory(mapping):
    def probe(target):
        return mapping[target["name"]]
    return probe


class TestBaselineAndChange(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.state = os.path.join(self.tmp, "watch-state.json")
        self.targets = [{"name": "api"}, {"name": "db"}]

    def test_first_run_is_baseline(self):
        probe = fake_probe_factory({
            "api": {"state": "UP", "detail": "HTTP 200"},
            "db": {"state": "UP", "detail": "tcp connect ok"},
        })
        report = connwatch.check(self.targets, state_path=self.state, probe=probe)
        self.assertEqual(report["summary"]["baseline"], 2)
        self.assertEqual(report["summary"]["changed"], 0)

    def test_second_run_same_is_quiet(self):
        probe = fake_probe_factory({
            "api": {"state": "UP", "detail": "HTTP 200"},
            "db": {"state": "UP", "detail": "tcp connect ok"},
        })
        connwatch.check(self.targets, state_path=self.state, probe=probe)
        report = connwatch.check(self.targets, state_path=self.state, probe=probe)
        self.assertEqual(report["summary"]["changed"], 0)
        self.assertTrue(all(r["status"] == "SAME" for r in report["results"]))

    def test_change_is_reported(self):
        up = fake_probe_factory({
            "api": {"state": "UP", "detail": "HTTP 200"},
            "db": {"state": "UP", "detail": "tcp connect ok"},
        })
        down = fake_probe_factory({
            "api": {"state": "DOWN", "detail": "timed out"},
            "db": {"state": "UP", "detail": "tcp connect ok"},
        })
        connwatch.check(self.targets, state_path=self.state, probe=up)
        report = connwatch.check(self.targets, state_path=self.state, probe=down)
        self.assertEqual(report["summary"]["changed"], 1)
        self.assertEqual(report["summary"]["down"], 1)


class TestRealProbes(unittest.TestCase):
    def test_tcp_probe_up_and_down(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        try:
            outcome = connwatch.probe_tcp("127.0.0.1", port, timeout=2)
            self.assertEqual(outcome["state"], connwatch.UP)
        finally:
            listener.close()
        outcome = connwatch.probe_tcp("127.0.0.1", port, timeout=2)
        self.assertEqual(outcome["state"], connwatch.DOWN)

    def test_bad_target_shape_is_down_with_reason(self):
        outcome = connwatch.probe_target({"name": "broken"})
        self.assertEqual(outcome["state"], connwatch.DOWN)
        self.assertIn("url", outcome["detail"])


if __name__ == "__main__":
    unittest.main()
