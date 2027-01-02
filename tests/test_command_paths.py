"""Command paths from the config."""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from overwatch.checks import base  # noqa: E402


class TestPaths(unittest.TestCase):
    def test_command_from_config_path(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "sinfo")
        with open(p, "w") as f:
            f.write("#!/bin/sh\n")
        os.chmod(p, 0o755)
        with mock.patch("shutil.which", return_value=None):
            base.set_paths([d])
            try:
                self.assertEqual(base.find_command("sinfo"), p)
            finally:
                base.set_paths([])

    def test_relative_path_is_ignored(self):
        base.set_paths(["relative/path"])
        self.assertEqual(base._CONFIG_PATHS, ())


if __name__ == "__main__":
    unittest.main()
