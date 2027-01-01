"""The config holds a token: the world must not read it, and a missing or non-regular path is not a permission problem."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from overwatch import config  # noqa: E402


def _write(perms):
    fd, path = tempfile.mkstemp(suffix=".yaml")
    os.close(fd)
    os.chmod(path, perms)
    return path


class TestPermissionWarnings(unittest.TestCase):
    def test_world_readable_is_reported(self):
        c = _write(0o644)
        try:
            self.assertTrue(any("world-readable" in x for x in config.config_permission_warnings(c)))
        finally:
            os.unlink(c)

    def test_world_writable_is_reported(self):
        c = _write(0o662)
        try:
            self.assertTrue(any("world-writable" in x for x in config.config_permission_warnings(c)))
        finally:
            os.unlink(c)

    def test_correct_permissions_not_reported(self):
        for mode in (0o600, 0o640):
            c = _write(mode)
            try:
                found = config.config_permission_warnings(c)
                # the file of the test is root's only when the tests run as root
                self.assertEqual([x for x in found if "owned by" not in x or os.getuid() == 0], [])
            finally:
                os.unlink(c)

    def test_missing_path_and_directory_are_not_reported(self):
        self.assertEqual(config.config_permission_warnings("/surely/missing/overwatch.yaml"), [])
        d = tempfile.mkdtemp()
        try:
            os.chmod(d, 0o755)
            self.assertEqual(config.config_permission_warnings(d), [])
        finally:
            os.rmdir(d)


if __name__ == "__main__":
    unittest.main()
