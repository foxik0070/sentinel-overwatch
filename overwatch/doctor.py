"""`sentinel-overwatch --doctor`: what is wrong with an installation, in plain words. Built on the agent's doctor
(config, state directory, the way to the server, the clock); the server is only asked for its front page, the token is
never sent. Reads only."""

import grp
import os
import pwd
import sys
from typing import List, Tuple

from . import config, reporter
from .checks import base, slurm

OK, WARN, FAIL = "OK", "WARN", "FAIL"
USER = "sentinel-overwatch"
# group -> what is missing without it
GROUPS = (("systemd-journal", "the journal is not readable"),
          ("sentinel-agent", "the agent code may not be readable"),
          ("sentinel-helper-clients", "the agent's root helper cannot be asked"))


def groups(user=USER):
    # type: (str) -> List[Tuple[str, str, str]]
    try:
        account = pwd.getpwnam(user)
    except KeyError:
        return [(WARN, "account", "user %s does not exist" % user)]
    mine = set(os.getgrouplist(user, account.pw_gid))
    results = []
    for name, consequence in GROUPS:
        try:
            gid = grp.getgrnam(name).gr_gid
        except KeyError:
            results.append((WARN, "group %s" % name, "does not exist: %s" % consequence))
            continue
        # the unit adds systemd-journal by itself (SupplementaryGroups)
        if gid in mine or name == "systemd-journal":
            results.append((OK, "group %s" % name, "%s belongs to it" % user))
        else:
            results.append((WARN, "group %s" % name, "%s is not in it: %s" % (user, consequence)))
    return results


def own_checks(cfg):
    # type: (dict) -> List[Tuple[str, str, str]]
    ow = cfg.get("overwatch") or {}
    base.set_paths(ow.get("command_paths") or ["/opt/slurm/bin"])
    problems, warnings = config.deployment_problems(cfg)
    results = [(FAIL, "settings", p) for p in config.section_problems(ow) + problems]
    results += [(WARN, "settings", w) for w in warnings]
    results += groups()
    scheduler = ow.get("scheduler") if isinstance(ow.get("scheduler"), dict) else {}
    if scheduler.get("enabled", True) is False:
        return results
    sinfo = base.find_command("sinfo")
    results.append((OK, "sinfo", sinfo) if sinfo else (WARN, "sinfo", "not found: no scheduler checks"))
    log = scheduler.get("log")
    if log is not False and sinfo:
        log = log or slurm.LOG_SLURMCTLD
        if base.read_file(log, limit=1) is not None:
            results.append((OK, "controller log", "%s is readable by this user" % log))
        else:
            results.append((WARN, "controller log", "%s cannot be read by this user (false = do not read it)" % log))
    return results


def root_helper():
    # type: () -> List[Tuple[str, str, str]]
    try:
        import root_helper as helper
    except ImportError:
        return []
    path = getattr(helper, "SOCKET", "")
    if not path:
        return []
    if os.path.exists(path):
        return [(OK, "root helper", path)]
    return [(WARN, "root helper", "%s is missing: processes of other users are not seen on hidepid hosts" % path)]


def run(path, agent_dir="", out=print):
    # type: (str, str, object) -> int
    sys.path.insert(0, agent_dir or reporter.DEFAULT_AGENT_DIR)
    try:
        import doctor as agent_doctor
        import requests
    except ImportError as e:
        print("the sentinel-agent package is missing or too old for --doctor: %s" % e, file=sys.stderr)
        return 2
    # its note about not running as root does not apply: overwatch never runs as root
    results = [r for r in agent_doctor.diagnose(path, session=requests.Session()) if r[1] != "user"]
    cfg = agent_doctor._load(path)[0]
    if cfg is not None:
        results += own_checks(cfg) + root_helper()
    width = max(len(name) for _, name, _ in results)
    for level, name, detail in results:
        out("[%-4s] %-*s  %s" % (level, width, name, detail))
    code = 1 if any(level == FAIL for level, _, _ in results) else 0
    out("")
    out("Problems found." if code else "No problem found.")
    return code
