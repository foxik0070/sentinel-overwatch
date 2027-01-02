# sentinel-overwatch

![Sentinel Overwatch](assets/banner.gif)

A local, read-only status reporter for [Sentinel](https://github.com/foxik0070/Sentinel-Commander).
It runs on a host, reads that host locally and reports to Sentinel. It is meant
for infrastructure servers where the full agent service must not run (or where
you want a strictly read-only reporter), for example a management or head node
of a batch-scheduled environment.

**Built on top of sentinel-agent code.** Overwatch does not implement its own
host checks: it loads the code of the installed `sentinel-agent` package
(default `/opt/sentinel-agent`, override with `OVERWATCH_AGENT_DIR`) and builds a
reporter class from it. The `sentinel-agent` package is therefore required; the
agent *service* itself does not have to run on the host.

**Read only.** The agent's automatic responses (bans, killing processes,
playbooks) are replaced in code by functions that do nothing, whatever the
config says. Own commands run only from the allowlist in `checks/base.ALLOWED`,
without a shell. The systemd unit uses `ProtectSystem=strict` and only
`StateDirectory` is writable. `tests/test_agent_contract.py` checks against the
agent code that the replacement really takes effect.

## What it reports

Everything the agent checks according to the `checks:` section of the config
(services, mounts, storage, memory, kernel, time sync, root logins, ports,
suspicious processes, authentication failures, ...), with these differences:

* No inventory of user AI sessions (`checks.ai.monitor_sessions` is forced off).
* Reports with kind `overwatch`, so Sentinel lists the host outside the agents.
* **Batch scheduler (Slurm) checks**, skipped automatically when no scheduler
  is installed:

  | Check | Source |
  |---|---|
  | nodes `down`/`drain` with the reason | `sinfo -N -o "%n|%T|%E"` |
  | controller availability | `scontrol ping`, cross-checked with `sinfo` |
  | job errors | `slurmctld.log` (read back over the whole 6 hours, at most 4 MiB) |
  | partitions without an available node (critical) | `sinfo` |
  | jobs pending because of a fault, jobs completing too long | `squeue` |
  | backup controller: which is primary, whether the backup answers | `scontrol ping` |
  | `StateSaveLocation` space and writability (on the controller), clock against the controller | `scontrol show config` |

  Plus a node inventory (inside the
  ordinary report; an older Sentinel gets it at `/api/overwatch/ingest`, which `sign_requests: only` forbids).
* Mounts listed in `overwatch.mounts` (`mountpoint`, with a time limit, so a hung file system is told).
* The certificate of the Sentinel server: a finding from 14 days before it expires.
* InfiniBand port state (`/sys/class/infiniband`) and the `sssd` service (only where the unit exists).
* A check that fails or times out closes nothing; an unreachable scheduler is reported as critical.
* A scheduler or an InfiniBand port that this host once had is missed when it disappears, even if nothing was wrong with
  it before. An empty node list and a controller log not written for three days count as a failed check.
* **A critical finding when an AI agent runs as root**, with who started it and
  from where (local model runtimes such as ollama are fine).
* **Root login severity by origin:** from a VPN a warning, from anywhere else
  critical. A session counts as VPN when its forward-confirmed PTR matches
  `overwatch.root_vpn.ptr_patterns` or its address is in
  `overwatch.root_vpn.networks`.

A scheduler finding is opened **per reason, not per node**: twenty nodes with
the same reason are one finding about twenty nodes. The finding key is stable:
numbers are dropped from the reason, so the delta filter does not treat every
run as new. Spellings that differ in case or punctuation are one reason, the
finding says since when it lasts, and it is closed only after two checks without
it (`scheduler.resolve_checks`), so a node that flaps stays one finding.

Nodes in planned maintenance (`maint`, or `$` in a reservation) are marked so in
the inventory and are never critical, whatever `critical_percent` and
`critical_after_hours` say; a `maint` node raises no finding at all, a drain
inside a reservation stays a warning.

Open findings, counters and the time of the last accepted report are kept in the
state file, so a restart changes nothing. After a restart the first cycle is
delayed by up to a minute at random, and once the server is reachable again the
scheduler is checked at once.

Notes from real data: `sinfo -N` lists a node once per partition (deduplicated
here); only the `*` flag means an unresponsive node; `scontrol ping` can report
DOWN while the controller is fine, so it is reported only when `sinfo` fails too.

The decoy file (`checks.decoy`) is kept through the agent's decoy channel (sentinel-agent 2026.12.092), a socket
that does nothing else. Set `checks.decoy` in `/etc/sentinel-overwatch/config.yaml`; the file must stay owned by root and
not writable by others.

## How it reports

The reporter uses the agent's reporting path (`sentinel_api` in the config).
Findings travel as agent events, so Sentinel keys issues by host and finding.
Set `sentinel_api.token` to the host's own token **or** to Sentinel's shared
registration token (`auto_register_token`): on the first report Sentinel
registers the host and returns its own token, which is stored next to the state
file and used from then on.

## Configuration

`/etc/sentinel-overwatch/config.yaml`, root:sentinel-overwatch, mode **0640** (it holds a token; the service user must be able to read it).
A config that cannot be read stops the service with exit code 78 and one sentence that says so.
The format is the agent's configuration format plus an `overwatch:` section; see
`config.example.yaml`. It is read at start and on SIGHUP (`systemctl reload`).

The `overwatch:` section:

| Key | Meaning |
|---|---|
| `ai_root` | critical finding when an AI agent runs as root (default true) |
| `root_vpn.ptr_patterns`, `root_vpn.networks` | what counts as a VPN origin |
| `command_paths` | extra directories for scheduler commands (a systemd service has a minimal `PATH`); a directory on the way that others than root can write to is warned about |
| `mounts` | mounts this host must have |
| `scheduler.enabled`, `.interval`, `.log` | scheduler checks (`false`, or `scheduler: false`, leaves the InfiniBand and sssd checks on), their interval, `slurmctld.log` path (`false` = not read) |
| `scheduler.units` | scheduler daemons checked where their unit is enabled (default `slurmctld`, `slurmdbd`, `munge`; `[]` = none) |
| `scheduler.critical_percent`, `.critical_after_hours` | a finding about nodes is critical with more than this share of nodes out, or a node out this long (off by default) |
| `scheduler.pending_minutes`, `.completing_minutes` | how long a job may be pending because of a fault (default 60), or completing (default 15) |
| `scheduler.resolve_checks` | checks without a node finding before it is closed (default 2) |
| `scheduler.cluster` | name under which the node inventory is stored (default: hostname) |
| `scheduler.log_stale_days` | the controller log counts as dead when not written this long (default 3) |
| `scheduler.ignore_reasons` | drain reasons that are intentional (case-insensitive prefix) |
| `scheduler.ignore_nodes` | node name patterns outside the scheduler on purpose; reported healthy with a flag |
| `hardware.infiniband` | `false` switches the InfiniBand check off and closes its findings, e.g. after the card was removed |
| `hardware.ignore_ib_ports` | InfiniBand ports that are unused and permanently down, e.g. `mlx5_1/1` |

## Installation

Signed packages, the last three versions, are in the package repository <https://repo.foxik-iot.cz/sentinel>.
Add it once; updates then come with the usual system upgrade.

```bash
# RHEL and derivatives
curl -fsSLO https://repo.foxik-iot.cz/sentinel-release.asc
gpg --show-keys --fingerprint sentinel-release.asc       # must match the fingerprint below
sudo install -m 644 sentinel-release.asc /etc/pki/rpm-gpg/RPM-GPG-KEY-sentinel-release
sudo curl -fsSo /etc/yum.repos.d/sentinel.repo https://repo.foxik-iot.cz/sentinel.repo
sudo dnf install sentinel-overwatch

# Debian and Ubuntu
curl -fsSLO https://repo.foxik-iot.cz/sentinel-release.asc
gpg --show-keys --fingerprint sentinel-release.asc       # must match the fingerprint below
sudo install -D -m 644 sentinel-release.asc /etc/apt/keyrings/sentinel-release.asc
echo "deb [signed-by=/etc/apt/keyrings/sentinel-release.asc] https://repo.foxik-iot.cz/sentinel/deb stable main" \
  | sudo tee /etc/apt/sources.list.d/sentinel.list
sudo apt update && sudo apt install sentinel-overwatch
```

Fingerprint of the release key:

```
A221 EB81 4566 FCCE 99B1  9EBF 240E E2E1 1D07 03AC
```

The package installs into
`/opt/sentinel-overwatch`, uses the system Python and PyYAML from the
distribution (no PyPI) and creates the config from the example on first install
(root:sentinel-overwatch, 0640). It requires the `sentinel-agent` package.

```bash
sudoedit /etc/sentinel-overwatch/config.yaml
cd /opt/sentinel-overwatch && sudo runuser -u sentinel-overwatch -- python3 -m overwatch --check-config
systemctl enable --now sentinel-overwatch
```

## Limiting where it can connect

The service needs only the Sentinel server. A drop-in
(`systemctl edit sentinel-overwatch`) keeps a taken-over process from sending
data anywhere else; use your server's address, and keep localhost if names are
resolved by a local resolver:

```ini
[Service]
IPAddressDeny=any
IPAddressAllow=localhost
IPAddressAllow=192.0.2.10/32
# the DNS servers of the host, unless the address of Sentinel is in /etc/hosts
IPAddressAllow=192.0.2.53/32
```

The unit does not use `ProtectProc=` or `ProcSubset=`: other users' processes
and `/proc/meminfo` are what it checks.

## Troubleshooting

`python3 -m overwatch --doctor` (in `/opt/sentinel-overwatch`) names the problem
and the command that fixes it; `--doctor --json` for automation.

| Symptom | Cause and fix |
|---|---|
| the service stops with code 78 | the config cannot be read or is not valid YAML: `chown root:sentinel-overwatch` and `chmod 640`, then `--check-config` |
| findings about processes or ports are missing | groups: `usermod -aG sentinel-agent,sentinel-helper-clients sentinel-overwatch`, then restart |
| "job log check failed" | the controller log is elsewhere or not written: set `scheduler.log`, or `false` |
| the server refuses the token | `sudo python3 -m overwatch --test-send`; for a new registration remove `agent_token` next to the state file and set the registration token |
| nothing arrives | `journalctl -u sentinel-overwatch -p warning`; clock (`timedatectl`), DNS, firewall, `ca_bundle` |
| what does a finding mean | `python3 -m overwatch --explain slurm:uzly:...` (the key or the name Sentinel shows) |

## Running and debugging

```bash
python3 -m overwatch --check-config   # prints server, host and wrong values (exit code 1), no sending
                                      # (run by root, it also checks that the service user can read the files)
python3 -m overwatch --check-config --json   # the same as JSON on the last line, for automation
python3 -m overwatch --doctor         # config, server, clock, groups, root helper, log, commands; the token is not sent
python3 -m overwatch --dry-run        # one run, a table of findings and the events, sends nothing, state untouched
sudo python3 -m overwatch --test-send  # one report now, as the service user: is the token accepted?
python3 -m overwatch --explain KEY     # what a finding means and what to do
python3 -m overwatch --fast           # short intervals for debugging
python3 -m overwatch -v --dry-run     # also every command with its exit code and duration
```

## Python

3.9 (the system Python of RHEL 9): no `match`, no `X | Y` in signatures.

## Tests

```bash
python3 -m pytest -q tests
```

Tests that need the agent code look for it in `OVERWATCH_AGENT_DIR` /
`SENTINEL_AGENT_DIR`, then in the sibling checkout `../sentinel-agent`, and are
skipped when it is not found.

## License

[PolyForm Noncommercial 1.0.0](LICENSE). You may use, study and modify the software for any noncommercial purpose (personal use, research, education, public institutions). Commercial use, including selling it or offering it as a paid service, requires written permission from the author.

Contributions are welcome as pull requests; the author decides what is merged.

Copyright © 2026 foxik0070.
