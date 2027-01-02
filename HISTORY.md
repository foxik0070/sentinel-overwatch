# Change history

## 2027.01.002

### New

- Checks: partitions without an available node, jobs pending because of a fault or completing too long, the backup
  controller, space and writability of StateSaveLocation, the clock against the controller, mounts listed in
  `overwatch.mounts`, the certificate of the Sentinel server.
- `--test-send`, `--explain`, `--doctor --json`.

### Security

- Commands get a clean environment; a command directory that others than root can write to is warned about.
- The README shows how to limit where the service may connect.

### Improvements

- A node finding says since when it lasts, cites one spelling of the reason and is closed only after two checks
  without it (`scheduler.resolve_checks`).
- `--doctor` names the fixing command and the last accepted report; colours and counts on a terminal.
- `--dry-run` lists the findings as a table first; `--check-config` run by root checks what the service user can read.
- Warnings and errors carry a priority in the journal. The first cycle after a restart is shifted at random, and the
  scheduler is checked at once when the server is reachable again.

### Fixes

- A wrong value in the `overwatch` section no longer reads as an unreachable scheduler.
- `ai_root: false` closes an open finding.
- A chatty controller log no longer closes job errors before six hours have passed.
- Commands are started without `preexec_fn`, and one that hangs for good no longer stops the reporter.

## 2027.01.001

### Security

- The config is installed as root:sentinel-overwatch with mode 0640 and an upgrade corrects the rights: only the
  administrator and the service can read it.

### Improvements

- A config that the service cannot read is said in one sentence and the service stops instead of restarting over and over.
- The installation says that the service user must be able to read the config and how to check it.

### Fixes

- `overwatch.scheduler: true` no longer crashes the start; `overwatch.scheduler: false` switches the scheduler checks off.
- A value of the wrong type in the `overwatch` section no longer stops the start or `--check-config`.

## 2026.12.022

### Documentation

- README describes the remaining scheduler settings.

## 2026.12.021

### Improvements

- `--check-config --json` prints the result as JSON on the last line.
- `-v` logs every command with its exit code and duration; `--fast` also shortens the scheduler interval.
- `scheduler.log_stale_days` sets after how long without writing the controller log counts as dead (default 3).
- `--dry-run` says how many nodes the inventory has and how many are out of service.

### Changes

- Nodes in state `blocked`, `perfctrs` or `future` are not a fault; a finding opened for them closes.
- "1 node in state ..." instead of "1 nodes".

### Fixes

- A node listed in more partitions gets its worst state, not the first unhealthy one.
- Node names and drain reasons from `sinfo` lose control and invisible characters and are cut at 200 characters.

## 2026.12.020

### Improvements

- `--doctor` checks the installation: config, server, clock, groups, root helper, controller log, commands. The token is
  neither sent nor printed.
- `--check-config` also names a missing address, a token still set to `CHANGE_ME`, plain http, a configured log that does
  not exist, a missing `sinfo` and unknown keys of the `overwatch` section (the service says those at start too).
- `slurmctld`, `slurmdbd` and `munge` that are enabled but not running are critical findings.
- `scheduler.critical_percent` and `scheduler.critical_after_hours` raise a finding about nodes to critical (off by default).
- A node inventory that cannot be sent goes again with the next report; after three failures it is a finding.

### Changes

- The service does not start (code 78) while the token is `CHANGE_ME` or empty and no own token was issued.
- The node inventory travels inside the ordinary report, so it is signed and takes the configured routes. A server that
  does not take it there gets it on the old endpoint, which needs the token in a header; with `sign_requests: only` it is
  not sent at all to such a server.
- A job error counts for 6 hours; the finding no longer carries the number of occurrences.
- A finding about nodes names the first five of them.
- An unchanged node inventory is sent once an hour, not every 5 minutes.
- A config that is not valid YAML ends the service with code 78 and no restart; it is reported by line and column, never
  with its content.
- A config that is not owned by root or that its group can write is warned about.

### Fixes

- **Security:** scheduler and hardware commands no longer get the service's right to read any file.
- `--dry-run` (and `--once`) works on a copy of the state, so the running service misses no journal records.

## 2026.12.019

### Changes

- `scheduler.enabled: false` switches off only the scheduler checks; InfiniBand and sssd are checked further.
- `sinfo` is asked for all partitions, including hidden ones and those the service account may not use, so the inventory
  may grow.

### Improvements

- `--check-config` names values of the `overwatch` section that cannot work and returns an error code.
- `scheduler.log: false` switches off reading of the controller log.

### Fixes

- A scheduler or an InfiniBand port that disappears is reported even when nothing was open before. An empty node list no
  longer closes findings.
- A finding about several nodes takes its severity from the worst of them, and reasons that differ only in numbers are one
  finding with all its nodes.
- Unresponsive nodes are found in the controller log as it really writes them; a log nobody has written for three days is
  reported.
- A single text in place of a list in the configuration is one item, a wrong `interval` no longer stops the scheduler
  checks, and neither does a clock set back.

## 2026.12.018

### Fixes

- A job log or InfiniBand ports that are missing or cannot be read no longer close open findings as resolved; after two
  failed cycles a warning says which check does not work. The same warning covers a failing sssd check.
- New option `hardware.infiniband: false` switches the InfiniBand check off and closes its findings.

## 2026.12.017

- **A scheduler that does not answer no longer looks healthy.** When `sinfo` fails or runs into the timeout, the open
  scheduler findings stay open, and after two failed cycles in a row a critical finding says that the job scheduler is
  unreachable; before, they were all closed as resolved. The same when `sinfo` disappears from a host with open
  scheduler findings. A scheduler that was uninstalled (no `slurm.conf`, no `slurmctld` and `slurmd` unit) or switched
  off (`scheduler.enabled: false`) closes its findings. A failed InfiniBand or
  sssd check closes nothing either.
- A host without the sssd unit no longer reports a critical "sssd is not active".

## 2026.12.016

- **Security:** no PTR name counts as VPN unless a pattern is configured (the default was `vpn-*`, which anyone can
  name their own address). Root logins recognised only by that default are now critical: set
  `overwatch.root_vpn.ptr_patterns` with your domain or `networks`. A config that lists `["vpn-*"]` itself keeps it —
  add the domain there.
- **Security:** the node inventory is sent over the same session as the reports (pinned certificate, source address)
  and follows no redirect.

## 2026.12.015

- The decoy file works without root again: it goes through the agent's decoy channel (sentinel-agent 2026.12.092).

## 2026.12.014

- **Job errors are read from the end of `slurmctld.log`**; on a long log the check used to look at its beginning.

## 2026.12.013

- **The reporter no longer runs as root.** It runs as its own user `sentinel-overwatch` with one capability
  (`CAP_DAC_READ_SEARCH`). What it still cannot read itself (another process's `/proc`, port ownership — used by
  the AI-under-root check) it asks sentinel-agent's own root helper instead, over a shared trust group; falls back
  to root, as before, if the account or that access cannot be set up. Verified end to end on a test machine: the
  AI-under-root check resolves the same login user and SSH source as it did as root.
- **Kept the maintenance reservation flag of SLURM nodes** (a trailing `$`) instead of stripping it: a planned
  outage now reports as a lower severity, not a critical failure.

## 2026.12.012

- **Unit limits:** the service runs at low priority and is bounded (`Nice=5`, `CPUWeight=50`, `IOWeight=50`, `CPUQuota=50%`, `MemoryHigh=200M`, `MemoryMax=400M`, `TasksMax=64`), so it cannot disturb the work on a login or management node. Absolute sizes, because RHEL 8 (systemd 239) ignores percentages. A test guards the values.

## 2026.12.011

- **Reporter** logs a warning when the token goes over plain `http://` or TLS verification is off.
- Dead server-mode code removed (`report.py`, the old passes and loop, config loading, the sessions check, `--pas`); an unknown mode (`rezim`) is now an error (exit 2).

## 2026.12.010

- Server mode (log collector) removed; it moved to the private detector repository. Added a contract test against the sentinel-agent code and a generic README.

## 2026.12.009 — English

- Code, comments, tests and README in English.

## 2026.12.008

- Compatible with sentinel-agent 2026.12.045 (renamed address description method).

## 2026.12.007

- The severity of a root login is evaluated again on every re-affirmation, not only when the message changes.

## 2026.12.006

- Finding messages in English; Sentinel translates them for the UI. Planned maintenance is never reported as a fault.

## 2026.12.005

- Planned maintenance is not a fault. Root login severity by origin: from the VPN a warning, otherwise critical.

## 2026.12.004

- `ignore_nodes` patterns for nodes deliberately outside the scheduler; ignored nodes are reported as healthy with a flag.

## 2026.12.003

- License PolyForm Noncommercial 1.0.0.
- Local mode: the reporter runs on top of the sentinel-agent code — read only (no reactions), scheduler checks, an AI agent running as root is critical. Config in the agent format plus an `overwatch` section; hardened systemd unit.

## 2026.12.002

- Automatic registration (issued token), command paths from the config, unit with StateDirectory.

## 2026.12.001

- First version.
