from time import time
import unittest

from rolling_update import process


class RollingTests(unittest.TestCase):
    def setUp(self):
        self.nodes = {None: dict(role="master", id="m", peers=["r"], version="v0.7.0"),
                      "dns2": dict(role="replica", id="r", peers=[], version="v0.7.0")}
        self.job = dict(id="a", target="v0.8.0", created=time())
        self.stages = []
        self.calls = []
        self.fail = False

    def execute(self, host, action, data=None):
        if action == "--maintenance":
            if data and "stage" in data:
                self.stages.append(data["stage"])
            return {**self.nodes[host], "job": self.job, "stage": self.stages[-1] if self.stages else "queued"}
        self.calls.append((host, action))
        if action != "--check":
            if self.fail:
                raise RuntimeError("unavailable")
            self.nodes[host]["version"] = action

    def test_replica_first_and_no_replay(self):
        process("dns2", "v0.8.0", self.execute)
        self.assertEqual(self.stages, ["checking", "replica", "master", "verifying", "done"])
        self.assertEqual(self.calls, [(None, "--check"), ("dns2", "--check"), ("dns2", "v0.8.0"),
                                      ("dns2", "--check"), (None, "v0.8.0"), (None, "--check"), ("dns2", "--check")])
        process("dns2", "v0.8.0", self.execute)
        self.assertEqual(len(self.calls), 7)

    def test_fail_closed_on_replica_error(self):
        self.fail = True
        with self.assertRaises(RuntimeError):
            process("dns2", "v0.8.0", self.execute)
        self.assertEqual(self.stages[-1], "failed")
        self.assertNotIn((None, "v0.8.0"), self.calls)

    def test_wrong_peer_stale_or_unapproved_job(self):
        self.nodes["dns2"]["id"] = "other"
        with self.assertRaises(ValueError):
            process("dns2", "v0.8.0", self.execute)
        self.stages.clear()
        process("dns2", "v0.9.0", self.execute)
        self.assertEqual(self.stages, ["failed"])
        self.stages.clear()
        self.job["created"] -= 610
        process("dns2", "v0.8.0", self.execute)
        self.assertEqual(self.stages, ["failed"])
        self.assertFalse(self.calls)
