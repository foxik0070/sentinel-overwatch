"""Local reporter: sentinel-agent checks + job scheduler + AI agent under root.

Overwatch does not implement its own host checks. It reuses the code of the
installed sentinel-agent package (the agent service itself does not run on the
host). Differences from the agent:

* READ ONLY. Automatic responses (bans, killing processes, playbooks) are
  replaced in code by functions that do nothing, regardless of the config.
* Adds the job scheduler state (nodes out of service and why, controller
  service, job errors) and a critical finding when an AI agent runs as root
  (local model runtimes such as ollama are fine).
* No inventory of user AI sessions.
* Reports with kind "overwatch", so Sentinel lists it outside agents.

The config uses the agent format (sentinel_api, agent_core, checks, ...) plus
an `overwatch:` section.
"""
import dataclasses
import fnmatch
import hashlib
import ipaddress
import json
import logging
import os
import pwd
import random
import re
import shutil
import sys
import tempfile
import time

from . import __version__

log = logging.getLogger("overwatch")

DEFAULT_AGENT_DIR = "/opt/sentinel-agent"
# Remembered in the agent's state file (reported_states): what this host had, so that its loss is noticed
SEEN_NODES, SEEN_IB = "overwatch:seen_nodes", "overwatch:seen_ib_ports"
# checks whose own failure is reported (plugin prefix of their findings -> name)
CHECK_NAMES = {"overwatch_slurm_ulohy_": "job log", "overwatch_ib_": "infiniband", "overwatch_system_sssd": "sssd",
               "overwatch_slurm_partition_": "partitions", "overwatch_slurm_queue_": "job queue",
               "overwatch_slurm_state_": "controller state and clock"}
NODE_FINDINGS = "overwatch_slurm_uzly_"     # these wait for `resolve_checks` before they are closed
STATE_KEY = "overwatch:state"
INVENTORY_FAILURES = 3          # sends in a row that failed before it becomes a finding
INVENTORY_REFRESH_S = 3600      # an unchanged node inventory is sent again this often
START_JITTER_S = 60             # after a restart the first cycle waits up to this long extra
TEST_TIMEOUT_S = 15


@dataclasses.dataclass
class SchedulerState:
    """What the scheduler checks remember between runs. It lives in the agent's state file, so a restart changes
    nothing in how open findings are confirmed and closed."""
    scheduler_failures: int = 0         # runs in a row in which the scheduler did not answer
    inventory_failures: int = 0         # sends of the inventory in a row that failed
    check_failures: dict = dataclasses.field(default_factory=dict)
    absent: dict = dataclasses.field(default_factory=dict)          # node finding -> runs without it
    redundancy: dict = dataclasses.field(default_factory=dict)      # controller finding -> runs with it
    certificates: dict = dataclasses.field(default_factory=dict)    # server url -> [asked at, ends]
    last_sent: float = 0                # when a report was last accepted

    @classmethod
    def load(cls, text):
        # type: (object) -> SchedulerState
        state = cls()
        try:
            data = json.loads(text or "{}")
            for field in dataclasses.fields(cls):
                value = data.get(field.name)
                if isinstance(value, type(getattr(state, field.name))) or \
                        field.name == "last_sent" and isinstance(value, (int, float)):
                    setattr(state, field.name, value)
        except (ValueError, TypeError, AttributeError):
            pass
        return state

    def dump(self):
        # type: () -> str
        return json.dumps(dataclasses.asdict(self), sort_keys=True)


def _response_disabled(*_a, **_k):
    """Replacement for the agent's response executors: overwatch changes nothing."""
    return {"executed": False, "mode": "overwatch-read-only", "steps": [],
            "reason": "overwatch only reads and reports"}


def _slug(text):
    return re.sub(r"[^a-z0-9]+", "_", str(text).lower()).strip("_")[:60] or "x"


def findings_table(events):
    # type: (list) -> str
    """The findings of a dry run at a glance, before the raw events."""
    rows = [(str(e.get("severity") or e.get("status", "")).lower(),
             "%s:%s" % (e.get("plugin"), e.get("target")), str(e.get("message", "")))
            for e in events if e.get("status") != "OK"]
    if not rows:
        return "no findings\n"
    rows.sort(key=lambda r: ({"critical": 0, "high": 1, "medium": 2, "warning": 2}.get(r[0], 3), r[1]))
    widths = [max([len(head)] + [len(r[i]) for r in rows]) for i, head in enumerate(("severity", "key"))]
    return "".join("%-*s  %-*s  %s\n" % (widths[0], r[0], widths[1], r[1], r[2])
                   for r in [("severity", "key", "text")] + rows)


def processes_hidden():
    """True when other users' processes cannot be seen (hidepid= and no answer from the root helper): that nothing
    is found then does not mean that nothing runs."""
    if os.geteuid() == 0:
        return False
    try:
        from checks import procfs
    except ImportError:         # an agent without the root helper's process table
        return not os.access("/proc/1/stat", os.R_OK)
    if not procfs.restricted():
        return False
    procfs.table()
    return not procfs.answered()


def load_reporter_class(config_path, agent_dir=DEFAULT_AGENT_DIR):
    """Builds the reporter class on top of the agent code and returns it."""
    if agent_dir not in sys.path:
        sys.path.insert(0, agent_dir)
    import sentinel_agent as sa  # noqa: E402  (code from the agent package)
    from checks import response as resp  # noqa: E402
    from checks import selfprotect  # noqa: E402

    # its restart count is that of its own unit, not of an agent service
    selfprotect.UNIT = "sentinel-overwatch.service"

    # Without root, same as the agent: reads it cannot do itself (another process's /proc, some commands) are
    # asked of the agent's root helper instead, over the shared trust group (see root_helper.TRUSTED_GROUP).
    if os.geteuid() != 0:
        try:
            import privileged_shim
            privileged_shim.install()
        except Exception as e:                                # noqa: BLE001 - must never block Overwatch's start
            log.warning("privileged_shim not installed: %s", e)

    # Responses are disabled in code, whatever the config says.
    resp.apply_plan = _response_disabled
    resp.apply_ai_plan = _response_disabled
    sa.CONFIG_FILE = config_path

    from .checks import base, server, slurm, system
    from . import config as ow_config

    class Reporter(sa.SentinelAgent):
        kind = "overwatch"

        def __init__(self, fast_mode=False):
            super().__init__(fast_mode=fast_mode)
            self._fast = fast_mode
            self._enforce_profile()
            self.agent_version = __version__
            self.dry = False
            self._inventory = None              # node inventory that waits for the next report
            self._inventory_refused_said = False
            self._inventory_sent = (None, 0.0)  # digest of the last accepted inventory, monotonic time
            self._scheduler_last = None         # monotonic: a clock set back must not stop the check
            self._offline = False
            self.memory = SchedulerState.load(self.last_reported_states.get(STATE_KEY))

        def _enforce_profile(self):
            # No user AI session inventory; AI under root has its own check below.
            self.config.setdefault("checks", {}).setdefault("ai", {})["monitor_sessions"] = False
            settings = self._settings()
            base.set_paths(settings.command_paths)
            self._scheduler_interval = settings.interval
            if self._fast:                      # --fast: short intervals for debugging
                self._scheduler_interval = min(self._scheduler_interval, 30.0)
            for problem in settings.problems:
                log.warning("config: %s, the default is used", problem)
            for key in ow_config.unknown_keys(self._ow_cfg()):
                log.warning("config: %s is not known and is ignored", key)
            for warning in ow_config.command_path_warnings(self._ow_cfg()):
                log.warning("config: %s", warning)
            self._warn_transport()

        def _warn_transport(self):
            """The token travels in every report: say it in the log when the transport is weak."""
            api = self.config.get("sentinel_api") or {}
            if str(api.get("url") or "").lower().startswith("http://"):
                log.warning("sentinel_api.url is plain http: the token travels unencrypted, use https://")
            if api.get("verify_tls", True) is False and not api.get("ca_bundle"):
                log.warning("sentinel_api.verify_tls is off: the server certificate is not checked "
                            "(set ca_bundle for a private CA instead)")

        def _reload_config(self, signum, frame):
            super()._reload_config(signum, frame)
            self._enforce_profile()

        def _ow_cfg(self):
            return ow_config.section(self.config.get("overwatch"))

        def _settings(self):
            return ow_config.settings(self.config.get("overwatch"))

        def _remember(self):
            self.last_reported_states[STATE_KEY] = self.memory.dump()

        def _server_ways(self):
            api = self.config.get("sentinel_api") or {}
            routes = getattr(self, "_server_routes", None)
            return [way for way, _session in routes] if routes else [api]

        # -- job scheduler + host hardware ---------------------------------
        def _scheduler(self):
            """Scheduler findings as agent events (one plugin per finding, Sentinel
            keys issues by host+plugin). Returns (events, node inventory)."""
            cfg, memory = self._settings(), self.memory
            findings, inventory, unreachable = [], None, ""
            # Open findings, read from the persisted active issues, so those open before a restart count too.
            previous = {k.split(":", 1)[0] for k in getattr(self, "active_issues", {})
                        if k.endswith(":scheduler") and k.startswith("overwatch_")}
            # Plugin prefixes whose check did not answer: their state is unknown, nothing of theirs is closed.
            unknown, checks = [], []
            seen = self.last_reported_states
            if cfg.scheduler:
                had_nodes = SEEN_NODES in seen or any(p.startswith("overwatch_slurm_") for p in previous)
                try:
                    limits = {k: getattr(cfg, k) for k in ("critical_percent", "critical_after_hours")
                              if getattr(cfg, k)}
                    inventory, found = slurm.nodes(list(cfg.ignore_reasons), list(cfg.ignore_nodes), **limits)
                    if inventory:
                        seen[SEEN_NODES] = "yes"
                    elif had_nodes:
                        inventory, unreachable = None, "sinfo lists no nodes"
                    findings.extend(found)
                except base.CommandMissing:
                    # no scheduler on this host - unless it had one (for example a lost network mount with sinfo)
                    if had_nodes and not slurm.removed():
                        unreachable = "sinfo is not available"
                    else:
                        seen.pop(SEEN_NODES, None)
                except Exception as e:
                    log.error("scheduler: node state failed: %s", e)
                    unreachable = str(e)
            else:
                # nothing of the scheduler is checked any more: what it left open is closed below
                seen.pop(SEEN_NODES, None)
            memory.scheduler_failures = memory.scheduler_failures + 1 if unreachable else 0
            if unreachable:
                unknown.append("overwatch_slurm_")
                # one failed cycle is a restart of the controller or a single timeout; a dry run has only one
                if memory.scheduler_failures >= 2 or self.dry:
                    findings.append(base.Finding("slurm:unreachable", "critical",
                                                 "job scheduler unreachable: %s" % unreachable))
            elif inventory is not None:
                checks.append(("overwatch_slurm_slurmctld", slurm.slurmctld))
                checks.append(("overwatch_slurm_partition_", lambda: slurm.partitions(inventory)))
                checks.append(("overwatch_slurm_queue_",
                               lambda: slurm.queue(cfg.pending_minutes, cfg.completing_minutes)))
                checks.append(("overwatch_slurm_state_", slurm.controller_state))
            keep = set()            # single findings whose source vanished
            if (unreachable or inventory is not None) and cfg.log is not False:
                checks.append(("overwatch_slurm_ulohy_", lambda: self._job_errors(cfg, previous, keep)))
            if cfg.infiniband:
                checks.append(("overwatch_ib_", lambda: self._infiniband(cfg, previous, keep)))
            else:
                seen.pop(SEEN_IB, None)
            checks.append(("overwatch_system_sssd", system.sssd))
            checks.append(("overwatch_mount_", lambda: system.mounts(cfg.mounts)))
            checks.append(("overwatch_server_", lambda: self._certificate(unknown)))
            units = {}
            if cfg.scheduler:
                for unit in cfg.units:
                    prefix = "overwatch_system_unit_" + _slug(unit)
                    units[prefix] = str(unit)
                    checks.append((prefix, lambda u=str(unit): system.daemon(u)))
                if memory.inventory_failures >= INVENTORY_FAILURES:
                    findings.append(base.Finding("check:node inventory", "warning",
                                                 "node inventory could not be sent, the server shows old data"))
            else:
                memory.inventory_failures = 0
            for prefix, fn in checks:
                name = CHECK_NAMES.get(prefix) or units.get(prefix)
                try:
                    findings.extend(fn())
                except Exception as e:
                    unknown.append(prefix)
                    log.error("check %s: %s", name or prefix, e)
                    if not name:
                        continue
                    failures = memory.check_failures[name] = memory.check_failures.get(name, 0) + 1
                    plugin = "overwatch_check_" + _slug(name)
                    keep.add(plugin)
                    # one failed cycle may be a log rotation or a single timeout
                    if failures >= 2 or self.dry or plugin in previous:
                        findings.append(base.Finding("check:%s" % name, "warning",
                                                     "%s check failed, its findings stay open: %s" % (name, e)))
                else:
                    memory.check_failures.pop(name, None)
            events = self._events(findings, previous, unknown, keep, cfg)
            self._remember()
            return events, inventory

        def _events(self, findings, previous, unknown, keep, cfg):
            memory = self.memory
            events, now, redundancy = [], set(), {}
            for f in findings:
                plugin = "overwatch_" + _slug(f.key)
                # a controller that does not answer once is a restart: two runs in a row make a finding
                if f.key.startswith("slurm:slurmctld:"):
                    redundancy[plugin] = memory.redundancy.get(plugin, 0) + 1
                    if redundancy[plugin] < 2 and plugin not in previous and not self.dry:
                        continue
                now.add(plugin)
                memory.absent.pop(plugin, None)
                crit = f.severity == "critical"
                events.append({"plugin": plugin, "target": "scheduler",
                               "status": "CRITICAL" if crit else "WARNING",
                               "severity": "high" if crit else "medium",
                               "message": f.message})
            memory.redundancy = redundancy
            # Close what is no longer reported - only where the check answered.
            for plugin in sorted(previous - now - keep):
                if plugin.startswith(tuple(unknown)):
                    continue
                # a node that flaps between drain and idle stays one finding instead of a series of them
                if plugin.startswith(NODE_FINDINGS) and cfg.scheduler and not self.dry:
                    memory.absent[plugin] = memory.absent.get(plugin, 0) + 1
                    if memory.absent[plugin] < cfg.resolve_checks:
                        continue
                memory.absent.pop(plugin, None)
                events.append({"plugin": plugin, "target": "scheduler", "status": "OK",
                               "message": "Resolved."})
            memory.absent = {k: v for k, v in memory.absent.items() if k in previous}
            return events

        def _certificate(self, unknown):
            try:
                return server.certificate(self._server_ways(), self.memory.certificates)
            except base.SourceUnreadable:       # nothing known yet: nothing of it is closed, and it is no fault
                unknown.append("overwatch_server_")
                return []

        def _job_errors(self, cfg, previous, keep):
            try:
                found = slurm.job_errors(cfg.log or slurm.LOG_SLURMCTLD,
                                         **({"stale_days": cfg.log_stale_days} if cfg.log_stale_days else {}))
            except base.SourceUnreadable as e:
                # a host that never had the default log and has nothing open from it is not a failure
                if e.missing and not cfg.log and not any(
                        p.startswith(("overwatch_slurm_ulohy_", "overwatch_check_job_log")) for p in previous):
                    return []
                raise
            if getattr(found, "partial", False):    # not all of the window was read: nothing of it is over
                keep.update(p for p in previous if p.startswith("overwatch_slurm_ulohy_"))
            return found

        def _infiniband(self, cfg, previous, keep):
            """Port findings; a port (or all of them) that vanished keeps its open finding and fails the check."""
            ignored = list(cfg.ignore_ib_ports)
            present = system.ib_ports()
            seen = set(self.last_reported_states.get(SEEN_IB, "").split(",")) | set(present)
            seen -= set(ignored) | {""}
            self.last_reported_states[SEEN_IB] = ",".join(sorted(seen))
            open_ib = {p for p in previous if p.startswith("overwatch_ib_")}
            if not present:
                gone = open_ib - {"overwatch_" + _slug("ib:port:" + i.replace("/", ":")) for i in ignored}
                if gone or seen:
                    raise base.SourceUnreadable("no InfiniBand port is visible", missing=True)
                return []
            known = {"overwatch_" + _slug("ib:port:" + p.replace("/", ":")) for p in present + ignored}
            gone = {p for p in open_ib if p.startswith("overwatch_ib_port_") and p not in known}
            findings = system.infiniband(ignored)
            missing = seen - set(present)
            if gone or missing:
                keep.update(gone)
                keep.add("overwatch_check_infiniband")
                findings.append(base.Finding("check:infiniband", "warning",
                                             "InfiniBand port is no longer visible: %s"
                                             % ", ".join(sorted(missing or
                                                                {p[len("overwatch_ib_port_"):] for p in gone}))))
            return findings

        def _send_inventory(self, inventory):
            """Node inventory into Sentinel's own table. It goes inside the next report, so it is signed and takes the
            same routes. No areas are sent, so nothing gets closed there; findings travel the agent path."""
            if self.dry:
                if inventory:
                    out = sum(1 for n in inventory if not n.get("zdravy", not n.get("nedosazitelny")
                                                                  and n.get("stav") in slurm.OK_STATES))
                    print("node inventory: %d nodes, %d out of service (not sent)" % (len(inventory), out), flush=True)
                return
            if not inventory:
                return
            body = {"cluster": self._settings().cluster or self.hostname, "uzly": inventory}
            digest, sent = self._inventory_sent
            unchanged = digest == self._digest(body) and time.monotonic() - sent < INVENTORY_REFRESH_S
            self._inventory = None if unchanged else body

        @staticmethod
        def _digest(inventory):
            return hashlib.sha256(json.dumps(inventory, sort_keys=True).encode()).hexdigest()

        def _inventory_taken(self, inventory):
            self.memory.inventory_failures = 0
            self._inventory_sent = (self._digest(inventory), time.monotonic())

        def _post_ingest(self, payload, timeout, gzip_body=False):
            inventory = self._inventory
            if inventory is not None:
                payload = dict(payload, overwatch_inventory=inventory)
            r = super()._post_ingest(payload, timeout, gzip_body)
            if inventory is not None:
                try:
                    answer = r.json() if r.status_code < 300 else None
                except ValueError:
                    answer = None
                # anything else than an accepted report (waiting for approval, an error): again with the next one
                if isinstance(answer, dict) and answer.get("status") == "success":
                    self._inventory = None
                    taken = answer.get("inventory")
                    if taken is None:
                        self._send_inventory_separately(inventory)
                    elif isinstance(taken, dict) and taken.get("error"):
                        self.memory.inventory_failures += 1
                        log.error("node inventory refused: %s", taken["error"])
                    else:
                        self._inventory_taken(inventory)
            return r

        def _send_inventory_separately(self, inventory):
            """For a server that does not take the inventory inside the report. It needs the token in a header."""
            api = self.config.get("sentinel_api") or {}
            if str(api.get("sign_requests", "auto")).lower() == "only":
                self.memory.inventory_failures += 1
                if not self._inventory_refused_said:
                    self._inventory_refused_said = True
                    log.error("node inventory not sent: this server does not take it inside the report and "
                              "sign_requests: only forbids sending the token. Update Sentinel.")
                return
            url, session = self.api_url, self.session
            routes = getattr(self, "_server_routes", None)
            if routes:                              # the route the report has just taken
                api, session = routes[self._route]
                url = api["url"].rstrip("/")
            body = {"host": self.hostname, "cluster": inventory["cluster"], "pas": "inventory", "oblasti": [],
                    "uzly": inventory["uzly"], "nalezy": [], "verze_overwatch": __version__}
            try:
                # the agent's session (pinned certificate, source address); the token never follows a redirect
                r = session.post(url + "/api/overwatch/ingest", json=body,
                                 headers={"X-Overwatch-Token": self.token}, timeout=15, allow_redirects=False,
                                 verify=api.get("ca_bundle") or api.get("verify_tls", True))
                if r.status_code < 300:
                    self._inventory_taken(inventory)
                    return
                log.error("node inventory not sent: HTTP %s", r.status_code)
            except Exception as e:
                log.error("node inventory not sent: %s", e)
            self.memory.inventory_failures += 1
            self._inventory = inventory             # again with the next report

        # -- sending ---------------------------------------------------------
        def push_to_sentinel(self, events):
            sent = super().push_to_sentinel(events)
            if sent:
                self.memory.last_sent = time.time()
                self._remember()                    # saved with the next cycle
                if self._offline:                   # the server is back: do not wait for the scheduler interval
                    self._scheduler_last = None
            self._offline = not sent
            return sent

        def run_loop(self):
            # instances restarted together (a package upgrade) must not all work and report at the same moment
            if not self._fast:
                intervals = self.config.setdefault("intervals", {})
                try:
                    delay = float(intervals.get("boot_delay_sec", 90))
                except (TypeError, ValueError):
                    delay = 90
                intervals["boot_delay_sec"] = delay + random.uniform(0, START_JITTER_S)
            super().run_loop()

        def test_send(self):
            """One report with what is open now (a report without it would tell the server it is over) and nothing
            saved: the running service's state stays as it is."""
            self._save_state = lambda: False
            open_now = [{k: v for k, v in info.items() if k not in ("updated", "since")}
                        for info in self.active_issues.values()]
            return bool(super().push_to_sentinel(open_now))

        # -- dry run ---------------------------------------------------------
        def run_dry(self):
            """The checks remember what they have read (journal cursors, state): a dry run works on a copy, so that
            the running service still sees everything."""
            from checks import audit_log
            self.dry = True
            real = self.state_file
            directory = os.path.dirname(real) or "."
            with tempfile.TemporaryDirectory(prefix="overwatch-dry-") as tmp:
                try:
                    for entry in os.scandir(directory):
                        if entry.is_file(follow_symlinks=False):
                            shutil.copy2(entry.path, tmp)
                except OSError as e:
                    log.warning("dry run starts without the saved state: %s", e)
                self.state_file = os.path.join(tmp, os.path.basename(real))
                audit_log.set_dir(tmp)
                try:
                    super().run_dry()
                finally:
                    self.state_file = real
                    audit_log.set_dir(directory)

        # -- root logins: severity by origin ---------------------------------
        def check_security_metrics(self):
            """Root login on an infrastructure server: from the VPN it is a
            warning (an admin working remotely), from anywhere else (inside
            the network, public address) it is critical."""
            events = super().check_security_metrics()
            for evt in events:
                self._root_severity(evt)
            return events

        def _root_severity(self, evt):
            if evt.get("plugin") == "agent_security_root_monitor" and evt.get("sessions"):
                vpn = all(self._from_vpn(s.get("ip", "")) for s in evt["sessions"])
                evt["severity"] = "medium" if vpn else "critical"

        def _apply_and_push(self, events):
            # Re-affirmations resend the stored event: re-evaluate it too, so a
            # config change (VPN networks) applies without a new login.
            for info in self.active_issues.values():
                self._root_severity(info)
            super()._apply_and_push(events)

        def _from_vpn(self, ip):
            cfg = ow_config.section(self._ow_cfg(), "root_vpn")
            for net in base.as_list(cfg.get("networks")):
                try:
                    if ipaddress.ip_address(ip) in ipaddress.ip_network(str(net), strict=False):
                        return True
                except ValueError:
                    continue
            # The agent's address description returns "IP (ptr)" with a
            # forward-confirmed PTR; a PTR that does not match its forward
            # record does not count.
            desc = self._describe_address(ip) or ""
            m = re.search(r"\(([^,)]+)\)$", desc)
            if not m or "PTR" in m.group(1):
                return False
            ptr = m.group(1).lower()
            return any(fnmatch.fnmatchcase(ptr, str(p).lower())
                       for p in base.as_list(cfg.get("ptr_patterns")))

        # -- AI agent under root -------------------------------------------
        @staticmethod
        def _who_and_from(pid):
            """Login user (loginuid survives su/sudo) and SSH source of a process.

            Without root, a foreign process's /proc entries are unreadable: privileged_shim (installed in
            load_reporter_class when not root) asks the agent's root helper instead, over the shared trust group."""
            try:
                import privileged_shim
                who, src = privileged_shim.who_and_from(pid)
                return who or "", src or ""
            except ImportError:
                pass
            who = src = ""
            try:
                with open("/proc/%s/loginuid" % pid) as f:
                    uid = int(f.read().strip())
                if 0 <= uid < 4294967295:
                    who = pwd.getpwuid(uid).pw_name
            except Exception:
                pass
            try:
                with open("/proc/%s/environ" % pid, "rb") as f:
                    for c in f.read().split(b"\0"):
                        if c.startswith(b"SSH_CONNECTION="):
                            src = c.split(b"=", 1)[1].decode("utf-8", "replace").split(" ")[0]
                            break
            except Exception:
                pass
            return who, src

        def _ai_under_root(self):
            key = "overwatch:ai_root"
            if not self._settings().ai_root:
                # switched off: what is open would stay open for ever
                msg = "The check of AI agents running as root is switched off."
                if "overwatch_ai_root:processes" in self.active_issues and self.should_report(key, msg):
                    return [{"plugin": "overwatch_ai_root", "target": "processes", "status": "OK", "message": msg}]
                return []
            try:
                procs = [s for s in self._scan_proc()
                         if s.get("user") == "root" and s.get("category") != "runtime"]
            except Exception as e:
                log.error("AI under root: %s", e)
                return []
            if procs:
                parts = set()
                for s in procs:
                    who, src = self._who_and_from(s["pid"])
                    parts.add("%s (started by %s%s)" % (s.get("tool"), who or "unknown",
                                                       " from " + src if src else ""))
                msg = "AI agent running as root: %s." % "; ".join(sorted(parts))
                if not self.should_report(key, msg):
                    return []
                return [{"plugin": "overwatch_ai_root", "target": "processes", "status": "CRITICAL",
                         "severity": "critical", "message": msg}]
            if "running as root" in str(self.last_reported_states.get(key, "")) and not processes_hidden():
                msg = "No AI agent running as root."
                if self.should_report(key, msg):
                    return [{"plugin": "overwatch_ai_root", "target": "processes",
                             "status": "OK", "message": msg}]
            return []

        # -- cycle -----------------------------------------------------------
        def run_cycle(self):
            events = super().run_cycle()
            try:
                events.extend(self._ai_under_root())
            except Exception as e:          # one broken check must not cost the cycle and its heartbeat
                log.error("AI under root: %s", e)
            now = time.monotonic()
            if self.dry or self._scheduler_last is None or now - self._scheduler_last >= self._scheduler_interval:
                self._scheduler_last = now
                try:
                    found, inventory = self._scheduler()
                    events.extend(found)
                    self._send_inventory(inventory)
                except Exception as e:
                    log.error("scheduler: %s", e)
            if self.dry:
                print(findings_table(events), flush=True)
            return events

    return Reporter
