"""Managed health transitions stay bounded and fail open on all-down RRsets."""
import unittest
from unittest.mock import patch
from time import sleep

import managed_health


class ManagedHealthTests(unittest.TestCase):
    def test_two_failed_and_two_successful_samples_change_state(self):
        zone = {"name":"corp.example", "records":[
            {"owner":"app","kind":"A","content":"192.0.2.10","ttl":30,"health_check_port":443},
            {"owner":"app","kind":"A","content":"192.0.2.11","ttl":30,"health_check_port":443}]}
        health = managed_health.ManagedHealth({"authoritative_zones":[zone]})
        self.addCleanup(health.close)
        with patch.object(managed_health, "check", return_value=False):
            for index in range(2):
                health.next_check = 0
                health.poll()
                for _ in range(100):
                    if health.futures and all(future.done() for future in health.futures.values()):
                        break
                    sleep(.001)
                changed = health.poll()
                self.assertEqual(changed, index == 1)
        self.assertFalse(any(health.healthy.values()))
        self.assertEqual(len(managed_health.active_records(zone, health.healthy)), 2)
        with patch.object(managed_health, "check", return_value=True):
            for index in range(2):
                health.next_check = 0
                health.poll()
                for _ in range(100):
                    if health.futures and all(future.done() for future in health.futures.values()):
                        break
                    sleep(.001)
                changed = health.poll()
                self.assertEqual(changed, index == 1)
        self.assertTrue(all(health.healthy.values()))

    def test_single_failed_record_is_removed_from_rrset(self):
        zone = {"name":"corp.example", "records":[
            {"owner":"app","kind":"A","content":"192.0.2.10","health_check_port":443},
            {"owner":"app","kind":"A","content":"192.0.2.11","health_check_port":443}]}
        health = {managed_health.key(zone["name"], zone["records"][0]):False,
                  managed_health.key(zone["name"], zone["records"][1]):True}
        self.assertEqual([row["content"] for row in managed_health.active_records(zone, health)], ["192.0.2.11"])


if __name__ == "__main__":
    unittest.main()
