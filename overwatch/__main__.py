"""Running overwatch: the local reporter on top of the sentinel-agent code.

OVERWATCH ONLY REPORTS. There is no path here through which anything could
touch the host: the agent's response executors are replaced by no-ops and all
commands are in `checks/base.ALLOWED` and are read only.
"""

import argparse
import json
import logging
import os
import pwd
import sys

from . import __version__, config

log = logging.getLogger("overwatch")

# "mgmt" is the old name of the local mode.
LOCAL_MODES = ("local", "lokalni", "mgmt")


class _JournalFormatter(logging.Formatter):
    """For the journal: the syslog priority in front, so that `journalctl -p` can filter; the journal adds the time."""

    PRIORITY = {logging.CRITICAL: 2, logging.ERROR: 3, logging.WARNING: 4, logging.INFO: 6, logging.DEBUG: 7}

    def format(self, record):
        return "<%d>overwatch: %s" % (self.PRIORITY.get(record.levelno, 6), super().format(record))


def _setup_logging(verbose):
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    if os.environ.get("JOURNAL_STREAM"):
        for handler in logging.getLogger().handlers:
            handler.setFormatter(_JournalFormatter("%(message)s"))


def _unreadable(path):
    # type: (str) -> str
    """One sentence when the config is there but this user cannot read it, else ''."""
    try:
        with open(path, "rb"):
            return ""
    except (FileNotFoundError, IsADirectoryError):
        return ""
    except OSError as e:
        try:
            user = pwd.getpwuid(os.geteuid()).pw_name
        except KeyError:
            user = str(os.geteuid())
        return ("config %s cannot be read by user %s (%s): it must be root:sentinel-overwatch, mode 0640; check with: "
                "runuser -u sentinel-overwatch -- test -r %s" % (path, user, e.strerror or e, path))


def _local(a):
    """Local mode: reporter on top of the sentinel-agent code."""
    from . import reporter
    path = config.CONFIG_PATH
    unreadable = _unreadable(path)
    if unreadable and not a.doctor:
        print(unreadable, file=sys.stderr)
        return 78           # EX_CONFIG: the unit does not restart on it
    if not unreadable and not os.path.isfile(path):
        print("config file %s is missing" % path, file=sys.stderr)
        return 2
    if a.test_send and not _become_service_user():
        print("--test-send must run as root or as %s, so that the token and the state are used as by the service"
              % config.SERVICE_USER, file=sys.stderr)
        return 2
    for warning in config.config_permission_warnings(path):
        log.warning("config: %s", warning)
    if a.doctor:
        return _doctor(path, a.json)
    try:
        cls = reporter.load_reporter_class(
            path, os.environ.get("OVERWATCH_AGENT_DIR", reporter.DEFAULT_AGENT_DIR))
    except ImportError as e:
        print("sentinel-agent code not found (%s) - is the sentinel-agent package installed?" % e,
              file=sys.stderr)
        return 2
    import yaml
    try:
        r = cls(fast_mode=a.fast)
    except SystemExit as e:     # the agent's own checks have already said what is wrong
        return e.code
    except (yaml.YAMLError, UnicodeDecodeError) as e:     # its own message quotes the line, maybe the token
        mark = getattr(e, "problem_mark", None)
        where = " (line %d, column %d)" % (mark.line + 1, mark.column + 1) if mark else ""
        print("config %s is not valid YAML%s" % (path, where), file=sys.stderr)
        return 78           # EX_CONFIG: the unit does not restart on it
    if a.check_config:
        if not a.json:
            print("mode: local | host: %s | server: %s" % (r.hostname, r.api_url))
        from .checks import base
        problems, warnings = config.deployment_problems(r.config, base.find_command)
        problems = config.section_problems(r.config.get("overwatch") or {}) + problems
        # root reads everything: what counts is whether the service user does
        files = [path] + [str(way["ca_bundle"]) for way in r._server_ways() if way.get("ca_bundle")]
        problems += ["%s cannot be read by user %s, the user of the service" % (f, config.SERVICE_USER)
                     for f in config.unreadable_for_service(files)]
        if a.json:
            # the last line of stdout: what the agent's code says at start comes before it
            print(json.dumps({"ok": not problems, "problems": problems, "warnings": warnings}))
            return 1 if problems else 0
        for warning in warnings:
            print("config: note: %s" % warning, file=sys.stderr)
        for problem in problems:
            print("config: %s" % problem, file=sys.stderr)
        return 1 if problems else 0
    if a.dry_run or a.once:
        r.run_dry()
        return 0
    if config.token_missing(r.config):
        print("sentinel_api.token is not set in %s: fill in the token, check with --check-config, then start the "
              "service again" % path, file=sys.stderr)
        return 78
    if a.test_send:
        return _test_send(r)
    r.run_loop()
    return 0


def _test_send(r):
    ok = r.test_send()
    print("the server at %s %s the report" % (r.api_url, "accepted" if ok else "did NOT accept"))
    return 0 if ok else 1


def _become_service_user():
    """Root gives up its rights for the service user; anybody else must be that user already. Without the user (a
    package that could not create it, the unit runs as root then) root stays root."""
    try:
        account = pwd.getpwnam(config.SERVICE_USER)
    except KeyError:
        return True
    if os.geteuid() == 0:
        os.initgroups(config.SERVICE_USER, account.pw_gid)
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)
        return True
    return os.geteuid() == account.pw_uid


def _doctor(path, as_json=False):
    """The agent's doctor on this config, plus what only overwatch needs. The token is never sent or printed."""
    from . import doctor
    return doctor.run(path, os.environ.get("OVERWATCH_AGENT_DIR", ""), as_json=as_json)


def main(argv=None):
    # type: (List[str]) -> int
    p = argparse.ArgumentParser(
        prog="sentinel-overwatch",
        description="Local status reporter for Sentinel. Read only; the one change on the host is the decoy file, placed by the agent's root helper.",
    )
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--check-config", action="store_true",
                   help="print problems in the config and return a non-zero code")
    p.add_argument("--json", action="store_true",
                   help="with --check-config or --doctor: the result as JSON on the last line")
    p.add_argument("--test-send", action="store_true",
                   help="send one report now and say whether the server accepted it (checks the token)")
    p.add_argument("--explain", metavar="KEY", help="what a finding with this key means and what to do")
    p.add_argument("--doctor", action="store_true",
                   help="check the installation: config, server, clock, groups, root helper, log, commands")
    p.add_argument("--once", action="store_true", help="the same as --dry-run: one run, nothing is sent")
    p.add_argument("--dry-run", action="store_true",
                   help="send nothing, print the report to stdout")
    p.add_argument("--fast", action="store_true", help="local mode: short intervals for debugging")
    p.add_argument("--rezim", dest="mode", choices=LOCAL_MODES,
                   help="overrides the mode from the config")
    p.add_argument("-v", "--verbose", action="store_true")
    a = p.parse_args(argv)

    _setup_logging(a.verbose)
    if a.explain:
        from .explain import explain
        text = explain(a.explain)
        print(text or "no explanation for %r (a key looks like slurm:uzly:reason)" % a.explain)
        return 0 if text else 1

    # Local mode is the only one ("mgmt" is its old name).
    config_mode = ""
    try:
        import yaml as _y
        with open(config.CONFIG_PATH, encoding="utf-8") as _f:
            config_mode = str((_y.safe_load(_f) or {}).get("rezim") or "")
    except Exception:
        pass
    mode = (a.mode or config_mode or "local").strip().lower()
    if mode in LOCAL_MODES:
        return _local(a)
    if mode == "server":
        print("server mode is not part of sentinel-overwatch any more", file=sys.stderr)
    else:
        print("unknown mode %r (use local)" % mode, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
