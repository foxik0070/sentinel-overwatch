"""Tests of the host checks and the write protection."""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from overwatch.checks import base, system  # noqa: E402


class TestAllowedCommands(unittest.TestCase):
    """Overwatch must have no path through which anyone could change anything."""

    def test_disallowed_command_is_rejected(self):
        for bad in ("rm", "scontrol update", "bash", "sh", "tee", "dd"):
            with self.assertRaises(ValueError):
                base.find_command(bad)

    def test_run_command_rejects_disallowed(self):
        with self.assertRaises(ValueError):
            base.run_command(["rm", "-rf", "/"])

    def test_all_allowed_are_read_only(self):
        """Safeguard against an inconspicuous extension of the list."""
        forbidden = {"rm", "mv", "cp", "dd", "tee", "sh", "bash", "systemd-run",
                    "chmod", "chown", "scancel", "sbatch", "srun"}
        self.assertEqual(set(base.ALLOWED) & forbidden, set())

    def test_run_command_does_not_use_shell(self):
        with mock.patch("overwatch.checks.base.subprocess.run") as run:
            run.return_value = mock.Mock(stdout=b"", stderr=b"", returncode=0)
            with mock.patch.object(base, "find_command", return_value="/usr/bin/who"):
                base.run_command(["who"])
        self.assertIs(run.call_args.kwargs["shell"], False)


class TestInfiniband(unittest.TestCase):
    def _sys(self, states):
        paths = ["/sys/class/infiniband/%s/ports/%s/state" % (d, p) for d, p in states]
        def read_file(path, limit=64):
            for (d, p), value in zip(states, [s for _, _, s in []] or []):
                pass
            return self._values[path]
        return paths, read_file

    def test_active_port_reports_nothing(self):
        with mock.patch.object(system.glob, "glob",
                               return_value=["/sys/class/infiniband/mlx5_0/ports/1/state"]), \
             mock.patch.object(base, "read_file", return_value="4: ACTIVE"):
            self.assertEqual(system.infiniband(), [])

    def test_port_down_is_reported(self):
        with mock.patch.object(system.glob, "glob",
                               return_value=["/sys/class/infiniband/mlx5_1/ports/1/state"]), \
             mock.patch.object(base, "read_file", return_value="1: DOWN"):
            n = system.infiniband()
        self.assertEqual(len(n), 1)
        self.assertIn("mlx5_1/1", n[0].message)

    def test_ignored_port_is_not_reported(self):
        """An unused port is permanently DOWN — without an exception it would report forever."""
        with mock.patch.object(system.glob, "glob",
                               return_value=["/sys/class/infiniband/mlx5_1/ports/1/state"]), \
             mock.patch.object(base, "read_file", return_value="1: DOWN"):
            self.assertEqual(system.infiniband(ignored=("mlx5_1/1",)), [])

    def test_all_ports_down_is_one_critical(self):
        paths = ["/sys/class/infiniband/mlx5_%d/ports/1/state" % i for i in (0, 1)]
        with mock.patch.object(system.glob, "glob", return_value=paths), \
             mock.patch.object(base, "read_file", return_value="1: DOWN"):
            n = system.infiniband()
        self.assertEqual(len(n), 1)
        self.assertEqual(n[0].severity, "critical")
        self.assertEqual(n[0].key, "ib:vse-mimo")

    def test_no_infiniband_nothing(self):
        with mock.patch.object(system.glob, "glob", return_value=[]):
            self.assertEqual(system.infiniband(), [])


class TestSssd(unittest.TestCase):
    def test_active_nothing(self):
        with mock.patch.object(base, "run_command", return_value="active\n"):
            self.assertEqual(system.sssd(), [])

    def test_inactive_is_critical(self):
        with mock.patch.object(base, "run_command", return_value="failed\n"):
            n = system.sssd()
        self.assertEqual(n[0].severity, "critical")


FAILED_OUTPUT = """argos-webui-server.service loaded failed failed argos
NetworkManager-wait-online.service loaded failed failed NM
sep5.service loaded failed failed sep5
"""


class TestFailedUnits(unittest.TestCase):
    def test_one_finding_per_unit(self):
        """Deliberately not one summary — adding a unit would change the text."""
        with mock.patch.object(base, "run_command", return_value=FAILED_OUTPUT):
            n = system.failed_units()
        self.assertEqual(len(n), 3)
        self.assertEqual(n[0].key, "system:jednotka:argos-webui-server.service")

    def test_ignored_unit(self):
        with mock.patch.object(base, "run_command", return_value=FAILED_OUTPUT):
            n = system.failed_units(ignored=("sep5.service",))
        self.assertEqual(len(n), 2)

    def test_key_does_not_depend_on_others(self):
        with mock.patch.object(base, "run_command", return_value=FAILED_OUTPUT):
            all_keys = {x.key for x in system.failed_units()}
        with mock.patch.object(base, "run_command", return_value="sep5.service loaded failed failed x\n"):
            one = {x.key for x in system.failed_units()}
        self.assertTrue(one.issubset(all_keys))


if __name__ == "__main__":
    unittest.main()
