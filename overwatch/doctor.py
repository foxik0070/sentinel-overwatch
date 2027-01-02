"""`sentinel-overwatch --doctor`: what is wrong with an installation, in plain words. Built on the agent's doctor
(config, state directory, the way to the server, the clock); the server is only asked for its front page, the token is
never sent. Reads only."""

import grp
import json
import os
import pwd
import sys
import time
from typing import List, Tuple

from . import config, reporter
from .checks import base, slurm

OK, WARN, FAIL = "OK", "WARN", "FAIL"
USER = config.SERVICE_USER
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
    ow = config.section(cfg.get("overwatch"))
    base.set_paths(ow.get("command_paths") or ["/opt/slurm/bin"])
    problems, warnings = config.deployment_problems(cfg)
    results = [(FAIL, "settings", p) for p in config.section_problems(cfg.get("overwatch") or {}) + problems]
    results += [(WARN, "settings", w) for w in warnings]
    results += groups()
    scheduler = config.section(ow, "scheduler")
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


def last_report(cfg):
    # type: (dict) -> List[Tuple[str, str, str]]
    """When the server last accepted a report, from the service's state file (closed to other users than it and root)."""
    state = (cfg.get("agent_core") or {}).get("state_file") or "/var/lib/sentinel/state.json"
    try:
        with open(state, encoding="utf-8") as f:
            sent = json.loads(json.load(f)["reported_states"]["overwatch:state"])["last_sent"]
        age = time.time() - sent
    except (OSError, ValueError, KeyError, TypeError):
        return [(WARN, "last report", "none is recorded in %s (or this user cannot read it)" % state)]
    if not sent:
        return [(WARN, "last report", "no report has been accepted yet")]
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(sent))
    return [(OK if age < 3600 else WARN, "last report", "accepted %s" % when)]


def fix(name, detail, path):
    # type: (str, str, str) -> str
    """The command (or the one step) that repairs what a line with FAIL or WARN says."""
    check = "cd /opt/sentinel-overwatch && python3 -m overwatch --check-config"
    journal = "journalctl -u sentinel-overwatch -n 50"
    if "command_paths" in detail and "written by others" in detail:
        return "chown root:root %s && chmod go-w %s" % ((detail.split(" (", 1)[0],) * 2)
    if name == "config permissions":
        return "chown root:%s %s && chmod 640 %s" % (USER, path, path)
    if name.startswith("group "):
        group = name[len("group "):]
        if "does not exist" in detail:
            return "install or update sentinel-agent: it creates %s" % group
        return "usermod -aG %s %s && systemctl restart %s" % (group, USER, USER)
    if name.startswith("route "):
        name = name.split(" ", 2)[2]
    return {"config": "sudoedit %s; %s" % (path, check),
            "settings": "sudoedit %s; %s" % (path, check),
            "server address": "set sentinel_api.url to https:// in %s" % path,
            "signing": "set sentinel_api.sign_requests: only in %s" % path,
            "routes": "correct sentinel_api.routes in %s" % path,
            "certificate pin": "correct sentinel_api.server_cert_sha256 in %s" % path,
            "connection": "curl -sSI <sentinel_api.url> (DNS, firewall, ca_bundle)",
            "clock": "timedatectl set-ntp true",
            "account": "reinstall the sentinel-overwatch package: it creates the user",
            "state directory": "install -d -o %s -g %s -m 700 /var/lib/%s" % (USER, USER, USER),
            "last report": "%s; python3 -m overwatch --test-send" % journal,
            "sinfo": "set overwatch.command_paths in %s (or scheduler: false)" % path,
            "controller log": "set overwatch.scheduler.log in %s to the log, or to false" % path,
            "root helper": "systemctl enable --now sentinel-agent-root.socket"}.get(name, journal)


_COLORS = {OK: "32", WARN: "33", FAIL: "31"}


def report(results, path, out=print, color=False, as_json=False):
    # type: (list, str, object, bool, bool) -> int
    code = 1 if any(level == FAIL for level, _, _ in results) else 0
    if as_json:
        out(json.dumps({"ok": not code, "results": [
            dict({"level": level, "name": name, "detail": detail},
                 **({} if level == OK else {"fix": fix(name, detail, path)}))
            for level, name, detail in results]}))
        return code
    width = max(len(name) for _, name, _ in results)
    for level, name, detail in results:
        tag = "[%-4s]" % level
        if color:
            tag = "\033[%sm%s\033[0m" % (_COLORS[level], tag)
        out("%s %-*s  %s" % (tag, width, name, detail))
        if level != OK:
            out("%s fix: %s" % (" " * 6, fix(name, detail, path)))
    out("")
    if color:
        out(", ".join("%d %s" % (sum(1 for r in results if r[0] == level), level) for level in (OK, WARN, FAIL)))
    out("Problems found." if code else "No problem found.")
    return code


def run(path, agent_dir="", out=print, as_json=False, color=None):
    # type: (str, str, object, bool, bool) -> int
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
        results += own_checks(cfg) + root_helper() + last_report(cfg)
    if color is None:
        color = out is print and sys.stdout.isatty()
    return report(results, path, out, color, as_json)
