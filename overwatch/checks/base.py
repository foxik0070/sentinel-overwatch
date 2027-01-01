"""Shared by all checks.

Overwatch must not change anything. Commands are therefore run WITHOUT a shell
and only those that are explicitly allowed — the list is in ALLOWED. It is the
same reasoning as for evidence collection in the agent: when something runs
as root on a production host, the code must not contain a path through which
a write could be slipped in.
"""

import ctypes
import logging
import os
import shutil
import subprocess
import time
from typing import Dict, List, Optional, Sequence

log = logging.getLogger("overwatch")

# Read only. Adding another command is a deliberate decision, not an accident.
ALLOWED = (
    "sinfo",
    "scontrol",
    "squeue",
    "systemctl",
    "who",
    "ibstat",
    "ibstatus",
    "mountpoint",
)

# Slurm is often not in the default PATH. Additional paths from the
# config (prikazy.cesty) are set by set_paths() when the config is loaded.
EXTRA_PATH = ("/opt/slurm/bin", "/usr/sbin", "/usr/bin", "/bin")
_CONFIG_PATHS = ()


def as_list(value):
    # type: (object) -> List
    """A list from the config. A single text is one item: iterated, it would be taken letter by letter."""
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple, set)) else [value]


def set_paths(paths):
    # type: (Sequence[str]) -> None
    global _CONFIG_PATHS
    _CONFIG_PATHS = tuple(str(c) for c in as_list(paths) if str(c).startswith("/"))

TIMEOUT = 20

# Commands that answer through their output and use the exit code for the state itself.
ANY_EXIT = (("scontrol", "ping"), ("systemctl", "is-active"))


class SourceUnreadable(Exception):
    """A file or device the check reads is missing or cannot be read: the state is unknown, not healthy."""

    def __init__(self, message, missing=False):
        super().__init__(message)
        self.missing = missing


class Finding:
    """One fault reported by overwatch.

    `key` must be stable across runs — Sentinel uses it to recognise the same
    problem, and the delta filter would not suppress it if a number in it
    changed (lesson learned: filter by the identity of the fault, not by text).
    """

    __slots__ = ("key", "severity", "message", "details")

    def __init__(self, key, severity, message, details=None):
        # type: (str, str, str, Optional[Dict]) -> None
        if severity not in ("info", "warning", "critical"):
            raise ValueError("unknown severity: %r" % (severity,))
        self.key = key
        self.severity = severity
        self.message = message
        self.details = details or {}

    def as_dict(self):
        # type: () -> Dict
        return {
            "klic": self.key,
            "zavaznost": self.severity,
            "zprava": self.message,
            "podrobnosti": self.details,
        }

    def __repr__(self):
        return "Finding(%r, %r, %r)" % (self.key, self.severity, self.message)


class CommandMissing(Exception):
    """The command is not on the host. Not a fault of the monitored system, just a check that cannot run."""


class CommandFailed(Exception):
    """The command is there but did not answer (timeout, error): the state is unknown, not healthy."""


def find_command(name):
    # type: (str) -> Optional[str]
    """Finds a command, including paths that are not in the default PATH."""
    if name not in ALLOWED:
        raise ValueError("command is not among the allowed ones: %r" % (name,))
    found = shutil.which(name)
    if found:
        return found
    for p in _CONFIG_PATHS + EXTRA_PATH:
        c = os.path.join(p, name)
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


_LIBC = ctypes.CDLL(None)


def _drop_capabilities():
    """In the child, before exec: the ambient capability of the service (read any file) is for the checks in this
    process, not for a program that may come from a shared file system."""
    _LIBC.prctl(47, 4, 0, 0, 0)        # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL


def run_command(argv, timeout=None):
    # type: (Sequence[str], Optional[int]) -> str
    """Runs an allowed command without a shell and returns its output.

    No shell on purpose: no interpolation, no redirection, so no write can be
    built from the arguments.
    """
    if not argv:
        raise ValueError("empty command")
    path = find_command(argv[0])
    if not path:
        raise CommandMissing(argv[0])
    timeout = timeout or TIMEOUT
    started = time.monotonic()
    try:
        v = subprocess.run(
            [path] + list(argv[1:]),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            shell=False,
            check=False,
            preexec_fn=_drop_capabilities,
        )
    except subprocess.TimeoutExpired:
        raise CommandFailed("%s: timeout after %ss" % (argv[0], timeout))
    log.debug("%s: exit code %s in %.1f s", " ".join([path] + list(argv[1:])), v.returncode,
              time.monotonic() - started)
    if v.returncode != 0 and tuple(argv[:2]) not in ANY_EXIT:
        lines = (v.stderr or b"").decode("utf-8", "replace").strip().splitlines()
        raise CommandFailed("%s: exit code %s%s" % (argv[0], v.returncode,
                                                    ", " + lines[0][:200] if lines else ""))
    return (v.stdout or b"").decode("utf-8", "replace")


def read_file(path, limit=65536, tail=False):
    # type: (str, int, bool) -> Optional[str]
    """Reads the beginning (with tail=True the end) of a file, or returns None. Never raises."""
    try:
        with open(path, "rb") as f:
            if tail:
                f.seek(max(0, f.seek(0, 2) - limit))
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return None
