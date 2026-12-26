"""Where the config lives and whether its permissions are safe (the config itself is read by the agent code)."""

import os
import stat
from typing import List

CONFIG_PATH = os.environ.get("OVERWATCH_CONFIG", "/etc/sentinel-overwatch/config.yaml")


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
