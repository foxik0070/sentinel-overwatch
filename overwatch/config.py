"""Where the config lives and whether its permissions are safe (the config itself is read by the agent code)."""

import dataclasses
import os
import pwd
import stat
import subprocess
import sys
from typing import List, Optional, Tuple

from .checks import base

CONFIG_PATH = os.environ.get("OVERWATCH_CONFIG", "/etc/sentinel-overwatch/config.yaml")
SERVICE_USER = "sentinel-overwatch"
SCHEDULER_UNITS = ("slurmctld", "slurmdbd", "munge")


# What the `overwatch` section knows; anything else is a typo that would be silently ignored.
KNOWN_KEYS = {
    "": ("ai_root", "root_vpn", "command_paths", "scheduler", "hardware", "mounts"),
    "scheduler": ("enabled", "interval", "log", "ignore_reasons", "ignore_nodes", "cluster", "units",
                  "critical_percent", "critical_after_hours", "log_stale_days", "pending_minutes",
                  "completing_minutes", "resolve_checks"),
    "hardware": ("infiniband", "ignore_ib_ports"),
    "root_vpn": ("ptr_patterns", "networks"),
}
PLACEHOLDER_TOKEN = "CHANGE_ME"


def section(ow, name=""):
    # type: (object, str) -> dict
    """The `overwatch` section (or one under it) as a mapping, whatever was written there. `scheduler: false` is the
    switch of the scheduler checks; any other value that is not a mapping counts as empty (section_problems says so)."""
    value = ow if isinstance(ow, dict) else {}
    if name:
        value = value.get(name)
        if name == "scheduler" and isinstance(value, bool):
            return {"enabled": value}
    return value if isinstance(value, dict) else {}


def unknown_keys(ow):
    # type: (dict) -> List[str]
    """Keys of the `overwatch` section that nothing reads."""
    found = []
    for name, known in KNOWN_KEYS.items():
        found.extend("overwatch.%s%s" % (name + "." if name else "", key)
                     for key in section(ow, name) if key not in known)
    return sorted(found)


def token_missing(cfg):
    # type: (dict) -> Optional[bool]
    """True when there is no usable token: the template's placeholder (or nothing) and no own token issued at
    registration. None when that cannot be told (the state directory is closed to this user)."""
    api = cfg.get("sentinel_api") or {}
    if str(api.get("token") or "").strip() not in ("", PLACEHOLDER_TOKEN):
        return False
    state = (cfg.get("agent_core") or {}).get("state_file") or "/var/lib/sentinel/state.json"
    try:
        return not os.stat(os.path.join(os.path.dirname(state) or "/var/lib/sentinel", "agent_token")).st_size
    except FileNotFoundError:
        return True
    except OSError:
        return None


def deployment_problems(cfg, find_command=None):
    # type: (dict, object) -> Tuple[List[str], List[str]]
    """(what keeps the reporter from working, what is worth a look) outside the `overwatch` section."""
    problems, warnings = [], []
    api = cfg.get("sentinel_api") or {}
    urls = [str(api.get("url") or "")] if api.get("routes") is None else \
        [str(r.get("url") or "") for r in api["routes"] if isinstance(r, dict)]
    if not any(urls):
        problems.append("sentinel_api.url is missing")
    for url in urls:
        if url and not url.lower().startswith(("http://", "https://")):
            problems.append("sentinel_api.url must start with https://, not %r" % url)
        elif url.lower().startswith("http://"):
            warnings.append("%s is plain http: the token travels unencrypted" % url)
    missing = token_missing(cfg)
    if missing:
        problems.append("sentinel_api.token is not set (still the placeholder of the template)")
    elif missing is None:
        warnings.append("sentinel_api.token is the placeholder; whether an own token exists cannot be seen as this user")
    ow = section(cfg.get("overwatch"))
    scheduler = section(ow, "scheduler")
    if scheduler.get("enabled", True) is not False:
        log = scheduler.get("log")
        if isinstance(log, str) and log and not os.path.exists(log):
            warnings.append("overwatch.scheduler.log: %s does not exist" % log)
        if find_command is not None and not find_command("sinfo"):
            warnings.append("sinfo not found: the scheduler is not checked (see overwatch.command_paths)")
    warnings.extend(command_path_warnings(ow))
    warnings.extend("%s is not known and is ignored" % key for key in unknown_keys(ow))
    return problems, warnings


@dataclasses.dataclass(frozen=True)
class Settings:
    """The `overwatch` section with every value of the right type. A value that cannot be used is replaced by its
    default and named in `problems`, so a type error never reaches the checks."""
    ai_root: bool = True
    command_paths: tuple = ("/opt/slurm/bin",)
    mounts: tuple = ()
    scheduler: bool = True
    interval: float = 300.0
    log: object = None                  # None = the default path, False = not read
    units: tuple = SCHEDULER_UNITS
    cluster: str = ""
    ignore_reasons: tuple = ()
    ignore_nodes: tuple = ()
    critical_percent: float = 0
    critical_after_hours: float = 0
    log_stale_days: float = 0
    pending_minutes: float = 60
    completing_minutes: float = 15
    resolve_checks: int = 2
    infiniband: bool = True
    ignore_ib_ports: tuple = ()
    ptr_patterns: tuple = ()
    networks: tuple = ()
    problems: tuple = ()


def settings(ow):
    # type: (object) -> Settings
    """The one place where the section is read and checked."""
    if ow is not None and not isinstance(ow, dict):
        return Settings(problems=("overwatch must be a section",))
    ow = ow or {}
    problems, values = [], {}

    def named(name):
        value = ow.get(name)
        if not (value is None or isinstance(value, dict) or name == "scheduler" and isinstance(value, bool)):
            problems.append("overwatch.%s must be a section" % name)
        return section(ow, name)

    def wrong(where, name, value, what):
        problems.append("overwatch.%s%s must be %s, not %r" % (where, name, what, value))

    def read(source, where, name, field=None, kind="list"):
        value = source.get(name)
        if value is None:
            return
        field = field or name
        if kind == "list":
            if not (isinstance(value, str) or isinstance(value, list)
                    and all(isinstance(i, (str, int, float)) for i in value)):
                wrong(where, name, value, "a list")
            values[field] = tuple(base.as_list(value))
        elif kind == "bool":
            if not isinstance(value, bool):
                wrong(where, name, value, "true or false")
            values[field] = bool(value)
        else:
            ok = isinstance(value, (int, float)) and not isinstance(value, bool)
            if not ok or not (value >= 0 if kind == "seconds" else value > 0):
                wrong(where, name, value, "a number of seconds" if kind == "seconds" else "a number above 0")
            try:
                number = float(value)           # a quoted number still counts
            except (TypeError, ValueError):
                return
            if not isinstance(value, bool) and (number > 0 or kind == "seconds" and number >= 0):
                values[field] = number

    scheduler, hardware, vpn = named("scheduler"), named("hardware"), named("root_vpn")
    read(ow, "", "command_paths")
    read(ow, "", "mounts")
    read(ow, "", "ai_root", kind="bool")
    for name in ("ignore_reasons", "ignore_nodes", "units"):
        read(scheduler, "scheduler.", name)
    for name in ("critical_percent", "critical_after_hours", "log_stale_days", "pending_minutes",
                 "completing_minutes", "resolve_checks"):
        read(scheduler, "scheduler.", name, kind="number")
    read(scheduler, "scheduler.", "enabled", field="scheduler", kind="bool")
    read(scheduler, "scheduler.", "interval", kind="seconds")
    log = scheduler.get("log")
    if log is not None and not (log is False or isinstance(log, str)):
        wrong("scheduler.", "log", log, "a path or false")
    elif log is not None:
        values["log"] = False if log is False else log or None
    if scheduler.get("cluster"):
        values["cluster"] = str(scheduler["cluster"])
    read(hardware, "hardware.", "ignore_ib_ports")
    read(hardware, "hardware.", "infiniband", kind="bool")
    read(vpn, "root_vpn.", "ptr_patterns")
    read(vpn, "root_vpn.", "networks")
    if not values.get("command_paths"):
        values.pop("command_paths", None)
    if "resolve_checks" in values:
        values["resolve_checks"] = max(1, int(values["resolve_checks"]))
    return Settings(problems=tuple(problems), **values)


def section_problems(ow):
    # type: (dict) -> List[str]
    """Values of the `overwatch` section that cannot work. A single text where a list belongs is one item."""
    return list(settings(ow).problems)


def command_path_warnings(ow):
    # type: (object) -> List[str]
    return ["%s (on the way to overwatch.command_paths) can be written by others than root: whoever can, chooses "
            "what runs as the scheduler commands" % path for path in base.unsafe_dirs(settings(ow).command_paths)]


def unreadable_for_service(paths, user=SERVICE_USER, run=subprocess.run):
    # type: (List[str], str, object) -> List[str]
    """Of these files, those the service user cannot read without any capability. Only root can tell (others get [])."""
    if os.geteuid() != 0:
        return []
    try:
        account = pwd.getpwnam(user)
    except KeyError:
        return []
    code = "import sys\nfor p in sys.argv[1:]:\n try:\n  open(p, 'rb').close()\n except OSError:\n  print(p)"
    try:
        done = run([sys.executable, "-I", "-c", code] + list(paths), user=account.pw_uid, group=account.pw_gid,
                   extra_groups=os.getgrouplist(user, account.pw_gid), stdout=subprocess.PIPE,
                   universal_newlines=True, timeout=30, cwd="/")
    except (OSError, subprocess.SubprocessError):
        return []
    return done.stdout.splitlines()


def config_permission_warnings(path=CONFIG_PATH):
    # type: (str) -> List[str]
    """Permission warnings. The config holds a token, so the world must not read it.

    On one instance `agent_config.yaml` was found with mode 644, as was the
    server database with the api_keys table — every local user could read
    them. That is why it is checked in code and not only in the manual.
    """
    try:
        st = os.stat(path)
    except OSError:
        return []
    if not stat.S_ISREG(st.st_mode):
        # A directory or anything else is not a config. Without this condition
        # a missing config reported the permissions of a directory that
        # happened to be at that path.
        return []
    warnings = []
    if st.st_uid != 0:
        warnings.append("%s is owned by uid %d — only root should be able to change it" % (path, st.st_uid))
    if st.st_mode & stat.S_IWGRP:
        warnings.append("%s is group-writable (%o)" % (path, stat.S_IMODE(st.st_mode)))
    if st.st_mode & stat.S_IROTH:
        warnings.append("%s is world-readable (%o) — should be 0640 or 0600"
                        % (path, stat.S_IMODE(st.st_mode)))
    if st.st_mode & stat.S_IWOTH:
        warnings.append("%s is world-writable (%o)"
                        % (path, stat.S_IMODE(st.st_mode)))
    return warnings
