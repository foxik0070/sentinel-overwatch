"""Where the config lives and whether its permissions are safe (the config itself is read by the agent code)."""

import os
import stat
from typing import List

CONFIG_PATH = os.environ.get("OVERWATCH_CONFIG", "/etc/sentinel-overwatch/config.yaml")


def section_problems(ow):
    # type: (dict) -> List[str]
    """Values of the `overwatch` section that cannot work. A single text where a list belongs is one item."""
    problems = []

    def section(name):
        value = ow.get(name)
        if value is None or isinstance(value, dict):
            return value or {}
        problems.append("overwatch.%s must be a section" % name)
        return {}

    def check(where, values, names, ok, what):
        for name in names:
            if values.get(name) is not None and not ok(values[name]):
                problems.append("overwatch.%s%s must be %s, not %r" % (where, name, what, values[name]))

    def is_list(v):
        return isinstance(v, str) or isinstance(v, list) and all(isinstance(i, (str, int, float)) for i in v)

    def is_bool(v):
        return isinstance(v, bool)

    scheduler, hardware, vpn = section("scheduler"), section("hardware"), section("root_vpn")
    check("", ow, ("command_paths",), is_list, "a list")
    check("", ow, ("ai_root",), is_bool, "true or false")
    check("scheduler.", scheduler, ("ignore_reasons", "ignore_nodes"), is_list, "a list")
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
    if st.st_mode & stat.S_IROTH:
        warnings.append("%s is world-readable (%o) — should be 0640 or 0600"
                        % (path, stat.S_IMODE(st.st_mode)))
    if st.st_mode & stat.S_IWOTH:
        warnings.append("%s is world-writable (%o)"
                        % (path, stat.S_IMODE(st.st_mode)))
    return warnings
