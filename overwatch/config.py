"""Where the config lives and whether its permissions are safe (the config itself is read by the agent code)."""

import os
import stat
from typing import List, Optional, Tuple

CONFIG_PATH = os.environ.get("OVERWATCH_CONFIG", "/etc/sentinel-overwatch/config.yaml")


# What the `overwatch` section knows; anything else is a typo that would be silently ignored.
KNOWN_KEYS = {
    "": ("ai_root", "root_vpn", "command_paths", "scheduler", "hardware"),
    "scheduler": ("enabled", "interval", "log", "ignore_reasons", "ignore_nodes", "cluster", "units",
                  "critical_percent", "critical_after_hours", "log_stale_days"),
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
    warnings.extend("%s is not known and is ignored" % key for key in unknown_keys(ow))
    return problems, warnings


def section_problems(ow):
    # type: (dict) -> List[str]
    """Values of the `overwatch` section that cannot work. A single text where a list belongs is one item."""
    problems = []
    if not isinstance(ow, dict):
        return ["overwatch must be a section"]

    def named(name):
        value = ow.get(name)
        if not (value is None or isinstance(value, dict) or name == "scheduler" and isinstance(value, bool)):
            problems.append("overwatch.%s must be a section" % name)
        return section(ow, name)

    def check(where, values, names, ok, what):
        for name in names:
            if values.get(name) is not None and not ok(values[name]):
                problems.append("overwatch.%s%s must be %s, not %r" % (where, name, what, values[name]))

    def is_list(v):
        return isinstance(v, str) or isinstance(v, list) and all(isinstance(i, (str, int, float)) for i in v)

    def is_bool(v):
        return isinstance(v, bool)

    scheduler, hardware, vpn = named("scheduler"), named("hardware"), named("root_vpn")
    check("", ow, ("command_paths",), is_list, "a list")
    check("", ow, ("ai_root",), is_bool, "true or false")
    check("scheduler.", scheduler, ("ignore_reasons", "ignore_nodes", "units"), is_list, "a list")
    check("scheduler.", scheduler, ("critical_percent", "critical_after_hours", "log_stale_days"),
          lambda v: isinstance(v, (int, float)) and not is_bool(v) and v > 0, "a number above 0")
    check("scheduler.", scheduler, ("enabled",), is_bool, "true or false")
    check("scheduler.", scheduler, ("interval",),
          lambda v: isinstance(v, (int, float)) and not is_bool(v) and v >= 0, "a number of seconds")
    check("scheduler.", scheduler, ("log",), lambda v: v is False or isinstance(v, str), "a path or false")
    check("hardware.", hardware, ("ignore_ib_ports",), is_list, "a list")
    check("hardware.", hardware, ("infiniband",), is_bool, "true or false")
    check("root_vpn.", vpn, ("ptr_patterns", "networks"), is_list, "a list")
    return problems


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
