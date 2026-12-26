"""The reporter runs on login and management nodes next to real work: the unit keeps it small and low priority.
Absolute sizes (not percent) because RHEL 8 has systemd 239, which ignores percentages."""
import os
import re
import unittest

UNIT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "service", "sentinel-overwatch.service")


class UnitLimits(unittest.TestCase):
    def setUp(self):
        self.unit = open(UNIT).read()

    def value(self, key):
        m = re.search(r"^%s=(.*)$" % key, self.unit, re.M)
        self.assertIsNotNone(m, key + " is missing")
        return m.group(1).strip()

    def test_low_priority(self):
        self.assertEqual(self.value("Nice"), "5")
        self.assertEqual(self.value("CPUWeight"), "50")
        self.assertEqual(self.value("IOWeight"), "50")

    def test_memory_and_tasks_are_absolute_and_bounded(self):
        high, mx = self.value("MemoryHigh"), self.value("MemoryMax")
        for v in (high, mx):
            self.assertRegex(v, r"^\d+M$", "must be absolute: %r" % v)
        self.assertLess(int(high[:-1]), int(mx[:-1]))
        self.assertLessEqual(int(self.value("TasksMax")), 64)

    def test_cpu_quota_is_set(self):
        self.assertRegex(self.value("CPUQuota"), r"^\d+%$")

    def test_the_read_only_sandbox_is_still_there(self):
        for must in ("ProtectSystem=strict", "NoNewPrivileges=true", "MemoryDenyWriteExecute=true"):
            self.assertIn(must, self.unit)


if __name__ == "__main__":
    unittest.main()
