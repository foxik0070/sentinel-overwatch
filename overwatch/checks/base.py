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
import stat
import subprocess
import threading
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

    def __init__(self, message, timeout=False):
        super().__init__(message)
        self.timeout = timeout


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
_STUCK = {}     # what did not end after its time limit (uninterruptible wait on a hung file system)


def _drop_capabilities():
    """In the thread that starts a program: the ambient capability of the service (read any file) is for the checks in
    this process, not for a program that may come from a shared file system. Capabilities belong to a thread, so the
    rest of the process keeps them; no code runs between fork and exec."""
    _LIBC.prctl(47, 4, 0, 0, 0)        # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL


def command_env():
    # type: () -> Dict[str, str]
    """The environment of a command: nothing of the service's own, and output that does not depend on the locale."""
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}
    env.update({k: os.environ[k] for k in ("SLURM_CONF", "TZ") if k in os.environ})
    return env


def _in_thread(fn, timeout=None):
    """(finished, result) of fn() run in a thread of its own; its exception is raised here."""
    box = []

    def run():
        try:
            box.append((True, fn()))
        except BaseException as e:          # noqa: B036 - handed over to the caller
            box.append((False, e))
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout)
    if not box:
        return False, thread
    if not box[0][0]:
        raise box[0][1]
    return True, box[0][1]


def bounded(key, fn, timeout=None):
    """fn() with a time limit, for a file system call that may hang. A call that hangs is not repeated until it ends."""
    stuck = _STUCK.get(key)
    if stuck is not None and stuck.is_alive():
        raise CommandFailed("%s: does not answer" % key, timeout=True)
    finished, result = _in_thread(fn, timeout or TIMEOUT)
    if not finished:
        _STUCK[key] = result
        raise CommandFailed("%s: does not answer" % key, timeout=True)
    _STUCK.pop(key, None)
    return result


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
    argv = list(argv)
    key = " ".join(argv)
    stuck = _STUCK.get(key)
    if stuck is not None and stuck.poll() is None:
        raise CommandFailed("%s: timeout, the previous one still hangs" % argv[0], timeout=True)
    _STUCK.pop(key, None)
    started = time.monotonic()

    def start():
        _drop_capabilities()
        return subprocess.Popen([path] + argv[1:], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, shell=False, env=command_env())
    process = _in_thread(start)[1]
    try:
        out, err = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        try:
            process.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            _STUCK[key] = process
        raise CommandFailed("%s: timeout after %ss" % (argv[0], timeout), timeout=True)
    log.debug("%s: exit code %s in %.1f s", " ".join([path] + argv[1:]), process.returncode,
              time.monotonic() - started)
    if process.returncode != 0 and tuple(argv[:2]) not in ANY_EXIT:
        lines = (err or b"").decode("utf-8", "replace").strip().splitlines()
        raise CommandFailed("%s: exit code %s%s" % (argv[0], process.returncode,
                                                    ", " + lines[0][:200] if lines else ""))
    return (out or b"").decode("utf-8", "replace")


def unsafe_dirs(paths):
    # type: (Sequence[str]) -> List[str]
    """Directories on the way to the configured command paths that someone else than root can write to: whoever can,
    decides what runs as `sinfo`. A sticky directory (like /tmp) does not let others replace an entry."""
    found = []
    for path in as_list(paths):
        current = os.path.realpath(str(path))
        if not os.path.isdir(current):
            continue
        while True:
            try:
                st = os.stat(current)
            except OSError:
                break
            if (st.st_uid != 0 or st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX) and current not in found:
                found.append(current)
            if current == os.path.dirname(current):
                break
            current = os.path.dirname(current)
    return found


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
