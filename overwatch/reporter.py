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
import fnmatch
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shutil
import sys
import tempfile
import time

from . import __version__

DEFAULT_AGENT_DIR = "/opt/sentinel-agent"
# Remembered in the agent's state file (reported_states): what this host had, so that its loss is noticed
SEEN_NODES, SEEN_IB = "overwatch:seen_nodes", "overwatch:seen_ib_ports"
# checks whose own failure is reported (plugin prefix of their findings -> name)
CHECK_NAMES = {"overwatch_slurm_ulohy_": "job log", "overwatch_ib_": "infiniband", "overwatch_system_sssd": "sssd"}
SCHEDULER_UNITS = ("slurmctld", "slurmdbd", "munge")
INVENTORY_FAILURES = 3          # sends in a row that failed before it becomes a finding
INVENTORY_REFRESH_S = 3600      # an unchanged node inventory is sent again this often


def _response_disabled(*_a, **_k):
    """Replacement for the agent's response executors: overwatch changes nothing."""
    return {"executed": False, "mode": "overwatch-read-only", "steps": [],
            "reason": "overwatch only reads and reports"}


def _slug(text):
    return re.sub(r"[^a-z0-9]+", "_", str(text).lower()).strip("_")[:60] or "x"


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
            print("[!] privileged_shim not installed: %s" % e, flush=True)

    # Responses are disabled in code, whatever the config says.
    resp.apply_plan = _response_disabled
    resp.apply_ai_plan = _response_disabled
    sa.CONFIG_FILE = config_path

    from .checks import base, slurm, system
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
            self._inventory_failures = 0
            self._scheduler_last = None         # monotonic: a clock set back must not stop the check
            self._scheduler_failures = 0        # cycles in a row in which the scheduler did not answer
            self._check_failures = {}           # the same for each other check

        def _enforce_profile(self):
            # No user AI session inventory; AI under root has its own check below.
            self.config.setdefault("checks", {}).setdefault("ai", {})["monitor_sessions"] = False
            base.set_paths(self._ow_cfg().get("command_paths") or ["/opt/slurm/bin"])
            interval = ow_config.section(self._ow_cfg(), "scheduler").get("interval")
            try:
                # true/false is not a number of seconds: float() would take false as "every cycle"
                self._scheduler_interval = 300.0 if interval is None or isinstance(interval, bool) else float(interval)
            except (TypeError, ValueError):
                self._scheduler_interval = 300.0
                print("[!] overwatch.scheduler.interval: %r is not a number of seconds, using 300" % (interval,),
                      flush=True)
            if self._fast:                      # --fast: short intervals for debugging
                self._scheduler_interval = min(self._scheduler_interval, 30.0)
            for key in ow_config.unknown_keys(self._ow_cfg()):
                print("[!] %s is not known and is ignored" % key, flush=True)
            self._warn_transport()

        def _warn_transport(self):
            """The token travels in every report: say it in the log when the transport is weak."""
            api = self.config.get("sentinel_api") or {}
            if str(api.get("url") or "").lower().startswith("http://"):
                print("[!] sentinel_api.url is plain http: the token travels unencrypted, use https://", flush=True)
            if api.get("verify_tls", True) is False and not api.get("ca_bundle"):
                print("[!] sentinel_api.verify_tls is off: the server certificate is not checked "
                      "(set ca_bundle for a private CA instead)", flush=True)

        def _reload_config(self, signum, frame):
            super()._reload_config(signum, frame)
            self._enforce_profile()

        def _ow_cfg(self):
            return ow_config.section(self.config.get("overwatch"))

        # -- job scheduler + host hardware ---------------------------------
        def _scheduler(self):
            """Scheduler findings as agent events (one plugin per finding, Sentinel
            keys issues by host+plugin). Returns (events, node inventory)."""
            cfg = ow_config.section(self._ow_cfg(), "scheduler")
            findings, inventory, unreachable = [], None, ""
            # Open findings, read from the persisted active issues, so those open before a restart count too.
            previous = {k.split(":", 1)[0] for k in getattr(self, "active_issues", {})
                        if k.endswith(":scheduler") and k.startswith("overwatch_")}
            # Plugin prefixes whose check did not answer: their state is unknown, nothing of theirs is closed.
            unknown, checks = [], []
            seen = self.last_reported_states
            enabled = cfg.get("enabled") is None or cfg.get("enabled")
            if enabled:
                had_nodes = SEEN_NODES in seen or any(p.startswith("overwatch_slurm_") for p in previous)
                try:
                    inventory, found = slurm.nodes(base.as_list(cfg.get("ignore_reasons")),
                                                   base.as_list(cfg.get("ignore_nodes")),
                                                   **{k: cfg[k] for k in ("critical_percent", "critical_after_hours")
                                                      if cfg.get(k)})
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
                    print("[-] scheduler: node state failed: %s" % e, flush=True)
                    unreachable = str(e)
            else:
                # nothing of the scheduler is checked any more: what it left open is closed below
                seen.pop(SEEN_NODES, None)
            self._scheduler_failures = self._scheduler_failures + 1 if unreachable else 0
            if unreachable:
                unknown.append("overwatch_slurm_")
                # one failed cycle is a restart of the controller or a single timeout; a dry run has only one
                if self._scheduler_failures >= 2 or self.dry:
                    findings.append(base.Finding("slurm:unreachable", "critical",
                                                 "job scheduler unreachable: %s" % unreachable))
            elif inventory is not None:
                checks.append(("overwatch_slurm_slurmctld", slurm.slurmctld))
            if (unreachable or inventory is not None) and cfg.get("log") is not False:
                checks.append(("overwatch_slurm_ulohy_", lambda: self._job_errors(cfg, previous)))
            hw = ow_config.section(self._ow_cfg(), "hardware")
            keep = set()            # single findings whose source vanished
            if hw.get("infiniband") is None or hw.get("infiniband"):
                checks.append(("overwatch_ib_", lambda: self._infiniband(hw, previous, keep)))
            else:
                seen.pop(SEEN_IB, None)
            checks.append(("overwatch_system_sssd", system.sssd))
            units = {}
            if enabled:
                wanted = cfg.get("units")
                for unit in base.as_list(SCHEDULER_UNITS if wanted is None else wanted):
                    prefix = "overwatch_system_unit_" + _slug(unit)
                    units[prefix] = str(unit)
                    checks.append((prefix, lambda u=str(unit): system.daemon(u)))
                if self._inventory_failures >= INVENTORY_FAILURES:
                    findings.append(base.Finding("check:node inventory", "warning",
                                                 "node inventory could not be sent, the server shows old data"))
            else:
                self._inventory_failures = 0
            for prefix, fn in checks:
                name = CHECK_NAMES.get(prefix) or units.get(prefix)
                try:
                    findings.extend(fn())
                except Exception as e:
                    unknown.append(prefix)
                    print("[-] check: %s" % e, flush=True)
                    if not name:
                        continue
                    failures = self._check_failures[name] = self._check_failures.get(name, 0) + 1
                    plugin = "overwatch_check_" + _slug(name)
                    keep.add(plugin)
                    # one failed cycle may be a log rotation or a single timeout
                    if failures >= 2 or self.dry or plugin in previous:
                        findings.append(base.Finding("check:%s" % name, "warning",
                                                     "%s check failed, its findings stay open: %s" % (name, e)))
                else:
                    self._check_failures.pop(name, None)
            events, now = [], set()
            for f in findings:
                plugin = "overwatch_" + _slug(f.key)
                now.add(plugin)
                crit = f.severity == "critical"
                events.append({"plugin": plugin, "target": "scheduler",
                               "status": "CRITICAL" if crit else "WARNING",
                               "severity": "high" if crit else "medium",
                               "message": f.message})
            # Close what is no longer reported - only where the check answered.
            for plugin in sorted(previous - now - keep):
                if plugin.startswith(tuple(unknown)):
                    continue
                events.append({"plugin": plugin, "target": "scheduler", "status": "OK",
                               "message": "Resolved."})
            return events, inventory

        def _job_errors(self, cfg, previous):
            try:
                return slurm.job_errors(cfg.get("log") or slurm.LOG_SLURMCTLD,
                                        **({"stale_days": cfg["log_stale_days"]} if cfg.get("log_stale_days") else {}))
            except base.SourceUnreadable as e:
                # a host that never had the default log and has nothing open from it is not a failure
                if e.missing and not cfg.get("log") and not any(
                        p.startswith(("overwatch_slurm_ulohy_", "overwatch_check_job_log")) for p in previous):
                    return []
                raise

        def _infiniband(self, hw, previous, keep):
            """Port findings; a port (or all of them) that vanished keeps its open finding and fails the check."""
            ignored = base.as_list(hw.get("ignore_ib_ports"))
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
            sched = ow_config.section(self._ow_cfg(), "scheduler")
            body = {"cluster": sched.get("cluster") or self.hostname, "uzly": inventory}
            digest, sent = self._inventory_sent
            unchanged = digest == self._digest(body) and time.monotonic() - sent < INVENTORY_REFRESH_S
            self._inventory = None if unchanged else body

        @staticmethod
        def _digest(inventory):
            return hashlib.sha256(json.dumps(inventory, sort_keys=True).encode()).hexdigest()

        def _inventory_taken(self, inventory):
            self._inventory_failures = 0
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
                        self._inventory_failures += 1
                        print("[-] node inventory refused: %s" % taken["error"], flush=True)
                    else:
                        self._inventory_taken(inventory)
            return r

        def _send_inventory_separately(self, inventory):
            """For a server that does not take the inventory inside the report. It needs the token in a header."""
            api = self.config.get("sentinel_api") or {}
            if str(api.get("sign_requests", "auto")).lower() == "only":
                self._inventory_failures += 1
                if not self._inventory_refused_said:
                    self._inventory_refused_said = True
                    print("[-] node inventory not sent: this server does not take it inside the report and "
                          "sign_requests: only forbids sending the token. Update Sentinel.", flush=True)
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
                print("[-] node inventory not sent: HTTP %s" % r.status_code, flush=True)
            except Exception as e:
                print("[-] node inventory not sent: %s" % e, flush=True)
            self._inventory_failures += 1
            self._inventory = inventory             # again with the next report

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
                    print("[!] dry run starts without the saved state: %s" % e, file=sys.stderr, flush=True)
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
            if not self._ow_cfg().get("ai_root", True):
                return []
            key = "overwatch:ai_root"
            try:
                procs = [s for s in self._scan_proc()
                         if s.get("user") == "root" and s.get("category") != "runtime"]
            except Exception as e:
                print("[-] AI under root: %s" % e, flush=True)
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
                print("[-] AI under root: %s" % e, flush=True)
            now = time.monotonic()
            if self.dry or self._scheduler_last is None or now - self._scheduler_last >= self._scheduler_interval:
                self._scheduler_last = now
                try:
                    found, inventory = self._scheduler()
                    events.extend(found)
                    self._send_inventory(inventory)
                except Exception as e:
                    print("[-] scheduler: %s" % e, flush=True)
            return events

    return Reporter
