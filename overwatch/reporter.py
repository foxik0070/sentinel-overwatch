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
import ipaddress
import os
import pwd
import re
import sys
import time

from . import __version__

DEFAULT_AGENT_DIR = "/opt/sentinel-agent"
# Remembered in the agent's state file (reported_states): what this host had, so that its loss is noticed
SEEN_NODES, SEEN_IB = "overwatch:seen_nodes", "overwatch:seen_ib_ports"
# checks whose own failure is reported (plugin prefix of their findings -> name)
CHECK_NAMES = {"overwatch_slurm_ulohy_": "job log", "overwatch_ib_": "infiniband", "overwatch_system_sssd": "sssd"}


def _response_disabled(*_a, **_k):
    """Replacement for the agent's response executors: overwatch changes nothing."""
    return {"executed": False, "mode": "overwatch-read-only", "steps": [],
            "reason": "overwatch only reads and reports"}


def _slug(text):
    return re.sub(r"[^a-z0-9]+", "_", str(text).lower()).strip("_")[:60] or "x"


def load_reporter_class(config_path, agent_dir=DEFAULT_AGENT_DIR):
    """Builds the reporter class on top of the agent code and returns it."""
    if agent_dir not in sys.path:
        sys.path.insert(0, agent_dir)
    import sentinel_agent as sa  # noqa: E402  (code from the agent package)
    from checks import response as resp  # noqa: E402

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

    class Reporter(sa.SentinelAgent):
        kind = "overwatch"

        def __init__(self, fast_mode=False):
            super().__init__(fast_mode=fast_mode)
            self._enforce_profile()
            self.agent_version = __version__
            self.dry = False
            self._scheduler_last = None         # monotonic: a clock set back must not stop the check
            self._scheduler_failures = 0        # cycles in a row in which the scheduler did not answer
            self._check_failures = {}           # the same for each other check

        def _enforce_profile(self):
            # No user AI session inventory; AI under root has its own check below.
            self.config.setdefault("checks", {}).setdefault("ai", {})["monitor_sessions"] = False
            base.set_paths(self._ow_cfg().get("command_paths") or ["/opt/slurm/bin"])
            interval = (self._ow_cfg().get("scheduler") or {}).get("interval")
            try:
                self._scheduler_interval = 300.0 if interval is None else float(interval)
            except (TypeError, ValueError):
                self._scheduler_interval = 300.0
                print("[!] overwatch.scheduler.interval: %r is not a number of seconds, using 300" % (interval,),
                      flush=True)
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
            return self.config.get("overwatch") or {}

        # -- job scheduler + host hardware ---------------------------------
        def _scheduler(self):
            """Scheduler findings as agent events (one plugin per finding, Sentinel
            keys issues by host+plugin). Returns (events, node inventory)."""
            cfg = self._ow_cfg().get("scheduler") or {}
            findings, inventory, unreachable = [], None, ""
            # Open findings, read from the persisted active issues, so those open before a restart count too.
            previous = {k.split(":", 1)[0] for k in getattr(self, "active_issues", {})
                        if k.endswith(":scheduler") and k.startswith("overwatch_")}
            # Plugin prefixes whose check did not answer: their state is unknown, nothing of theirs is closed.
            unknown, checks = [], []
            seen = self.last_reported_states
            if cfg.get("enabled") is None or cfg.get("enabled"):
                had_nodes = SEEN_NODES in seen or any(p.startswith("overwatch_slurm_") for p in previous)
                try:
                    inventory, found = slurm.nodes(base.as_list(cfg.get("ignore_reasons")),
                                                   base.as_list(cfg.get("ignore_nodes")))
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
            hw = self._ow_cfg().get("hardware") or {}
            keep = set()            # single findings whose source vanished
            if hw.get("infiniband") is None or hw.get("infiniband"):
                checks.append(("overwatch_ib_", lambda: self._infiniband(hw, previous, keep)))
            else:
                seen.pop(SEEN_IB, None)
            checks.append(("overwatch_system_sssd", system.sssd))
            for prefix, fn in checks:
                name = CHECK_NAMES.get(prefix)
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
                return slurm.job_errors(cfg.get("log") or slurm.LOG_SLURMCTLD)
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
            """Node inventory into Sentinel's own table. No areas are sent, so
            nothing gets closed there; findings travel the agent path."""
            if not inventory or self.dry:
                return
            api = self.config.get("sentinel_api") or {}
            sched = self._ow_cfg().get("scheduler") or {}
            body = {"host": self.hostname, "cluster": sched.get("cluster") or self.hostname,
                    "pas": "inventory", "oblasti": [], "uzly": inventory, "nalezy": [],
                    "verze_overwatch": __version__}
            try:
                # the agent's session (pinned certificate, source address); the token never follows a redirect
                r = self.session.post(self.api_url + "/api/overwatch/ingest", json=body,
                                      headers={"X-Overwatch-Token": self.token}, timeout=15, allow_redirects=False,
                                      verify=api.get("ca_bundle") or api.get("verify_tls", True))
                if r.status_code >= 300:
                    print("[-] node inventory not sent: HTTP %s" % r.status_code, flush=True)
            except Exception as e:
                print("[-] node inventory not sent: %s" % e, flush=True)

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
            cfg = self._ow_cfg().get("root_vpn") or {}
            for net in base.as_list(cfg.get("networks")):
                try:
                    if ipaddress.ip_address(ip) in ipaddress.ip_network(str(net), strict=False):
                        return True
                except ValueError:
                    continue
            # The agent's address description returns "IP (ptr)" with a
            # forward-confirmed PTR; a PTR that does not match its forward
            # record does not count. Agent 2026.12.045 renamed the method.
            describe = getattr(self, "_describe_address", None) or self._popis_adresy
            desc = describe(ip) or ""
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
            if "running as root" in str(self.last_reported_states.get(key, "")):
                msg = "No AI agent running as root."
                if self.should_report(key, msg):
                    return [{"plugin": "overwatch_ai_root", "target": "processes",
                             "status": "OK", "message": msg}]
            return []

        # -- cycle -----------------------------------------------------------
        def run_cycle(self):
            events = super().run_cycle()
            events.extend(self._ai_under_root())
            now = time.monotonic()
            if self.dry or self._scheduler_last is None or now - self._scheduler_last >= self._scheduler_interval:
                self._scheduler_last = now
                found, inventory = self._scheduler()
                events.extend(found)
                self._send_inventory(inventory)
            return events

    return Reporter
