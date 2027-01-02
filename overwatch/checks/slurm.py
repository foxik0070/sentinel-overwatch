"""Batch scheduler (Slurm) state, read locally.

`sinfo` tells which node is out and why, without connecting to it — that is
why the managed nodes do not need their own agent.
"""

import collections
import fnmatch
import os
import re
import time
from typing import Dict, List, Optional, Sequence, Tuple

from . import base

# States that are not a fault. An asterisk means "unreachable by slurmctld"
# and is handled separately; an underscore is a prefix in some versions.
OK_STATES = ("idle", "mixed", "allocated", "completing", "reserved", "planned",
            "maint",  # planned maintenance reservation, not a fault
            "blocked",  # held back by another job's exclusive allocation
            "perfctrs",  # network performance counters in use
            "future")  # defined for later, not installed yet

# Flags SLURM appends to the state. Only `*` means a fault (the node does not
# respond to slurmctld); the others are operational states:
#   ~ powered down, # powering up, ! pending power down, % powering down,
#   $ in a reservation, @ pending reboot, ^ reboot issued,
#   - planned by the backfill scheduler
#
# `-` had to be added only after seeing live data: without it `mixed-` did
# not equal `mixed`, so 14 perfectly healthy nodes reported a fault.
FLAGS = "*~#!%$@^-+"


def _clean_state(s):
    # type: (str) -> Tuple[str, bool]
    """Returns (state without flags, whether the node does not respond to slurmctld)."""
    s = (s or "").strip().lower()
    star = "*" in s
    return s.rstrip(FLAGS).strip(), star


def _slug(text):
    # type: (str) -> str
    """Stable key from a reason. Numbers are dropped so the key does not change."""
    t = (text or "bez-duvodu").strip().lower()
    t = re.sub(r"[0-9]+", "", t)
    t = re.sub(r"[^a-z]+", "-", t).strip("-")
    return t[:48] or "bez-duvodu"


def _printable(text, limit=200):
    # type: (str, int) -> str
    """A reason or a node name goes into a message as it is: whoever may drain a node writes it. No control or
    invisible characters, no endless text."""
    return "".join(c if c.isprintable() else " " for c in text).strip()[:limit]


def _is_ignored(name, reason, ignored_reasons, ignored_nodes):
    """Node that is out of the scheduler on purpose (for example login or head nodes).

    Reason match is a case-insensitive prefix (Slurm appends to the reason:
    "Management node : Not responding"); node names match shell patterns.
    """
    if reason and any(reason.lower().startswith(str(i).lower()) for i in ignored_reasons if i):
        return True
    return any(fnmatch.fnmatchcase(name, str(v)) for v in ignored_nodes if v)


_SINCE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d")
NAMED_NODES = 5     # node names in the text of a finding; the details do not reach the server
CONF_SLURM = "/etc/slurm/slurm.conf"


def removed():
    # type: () -> bool
    """No configuration and no service of the scheduler: it was uninstalled. A lost network mount leaves a unit, a
    configuration or a link to it behind; when that cannot be told, the scheduler counts as installed."""
    if os.path.lexists(CONF_SLURM) or os.path.islink(os.path.dirname(CONF_SLURM)):
        return False
    try:
        return all(base.run_command(["systemctl", "show", "-p", "LoadState", unit]).strip() == "LoadState=not-found"
                   for unit in ("slurmctld.service", "slurmd.service"))
    except (base.CommandMissing, base.CommandFailed):
        return False


def _older_than(stamp, hours):
    # type: (str, float) -> bool
    """Whether sinfo's time of the reason ("2026-12-30T10:00:00") is that old. "Unknown" is not."""
    try:
        return time.time() - time.mktime(time.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S")) >= hours * 3600
    except (ValueError, OverflowError):
        return False


def nodes(ignored_reasons=(), ignored_nodes=(), critical_percent=None, critical_after_hours=None):
    # type: (Sequence[str], Sequence[str], Optional[float], Optional[float]) -> Tuple[List[Dict], List[base.Finding]]
    """Node inventory and findings.

    A finding is opened per REASON, not per node. Twenty nodes with the same
    reason are one fault about twenty nodes, not twenty faults — otherwise a
    single network problem would flood the reports and drown everything else.

    DEDUPLICATION: `sinfo -N` lists a node ONCE FOR EVERY PARTITION it belongs
    to. On a live installation that was on the order of a thousand lines for
    hundreds of nodes, so without deduplication the inventory would carry
    three times the items and the counts in findings would be inflated
    (several times over). Found only against live data.

    `ignored_reasons` are reasons that are not a fault — for example
    `management node`, by which such nodes are intentionally drained for good.
    `ignored_nodes` are name patterns (login*, head*) — nodes without slurmd
    that Slurm lists as unknown/not responding. An ignored node is sent in the
    inventory as healthy with the `ignorovany` flag, so it is not counted as
    faulty.

    Both limits are off unless set: with more than `critical_percent` of the
    nodes out, or with a node out for `critical_after_hours`, the finding is
    critical. Planned outages ("$") are not raised.
    """
    # -a: hidden partitions and those the service account may not use are listed too
    # the time of the reason is the last column: the reason may hold anything, even the separator
    output = base.run_command(["sinfo", "-a", "-N", "-h", "-o", "%n|%T|%E|%H"])
    seen = {}  # type: Dict[str, Dict]
    by_reason = {}  # type: Dict[str, Dict]

    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith("HOSTNAMES"):
            continue
        parts = line.split("|", 2)
        if len(parts) < 2:
            continue
        name = _printable(parts[0])
        state, star = _clean_state(parts[1])
        reason = parts[2] if len(parts) > 2 else ""
        head, separator, since = reason.rpartition("|")
        if separator and (since.strip() == "Unknown" or _SINCE.match(since.strip())):
            reason, since = head, since.strip()
        else:
            since = ""
        reason = _printable(reason)
        if reason.lower() in ("none", "(null)", "n/a"):
            reason = ""
        if not name:
            continue

        # Planned maintenance is never a fault, even when the node does not answer.
        healthy = (state in OK_STATES and not star) or state == "maint"
        rank = -1 if healthy else 0 if "$" in parts[1] else 2 if state in ("down", "fail", "failing") else 1
        previous = seen.get(name)
        if previous is not None and rank <= previous["_rank"]:
            # Node already known from another partition. Overwritten only when
            # the new record is worse — the state is the worst of the partitions.
            continue
        seen[name] = {
            "uzel": name,
            "stav": state,
            "nedosazitelny": star,
            "duvod": reason,
            "_healthy": healthy,
            "_rank": rank,
            "_since": since,
            "_planned": "$" in parts[1],     # in a maintenance reservation
        }

    for record in seen.values():
        if record["_healthy"]:
            continue
        reason = record["duvod"]
        if _is_ignored(record["uzel"], reason, ignored_reasons, ignored_nodes):
            record["ignorovany"] = True
            record["zdravy"] = True
            continue
        # An asterisk on an otherwise healthy state is a separate class of problem.
        reason_key = reason or (
            "not responding to slurmctld" if record["nedosazitelny"] else record["stav"]
        )
        # Grouped by the finding key: reasons that differ only in numbers are one finding, and
        # the worst node decides about it, not the first one.
        rank = record["_rank"]
        entry = by_reason.setdefault(_slug(reason_key), {"variants": collections.Counter(), "rank": -1, "nodes": [],
                                                         "old": False, "since": []})
        entry["variants"][reason_key] += 1
        entry["nodes"].append(record["uzel"])
        if reason and _SINCE.match(record["_since"]):
            entry["since"].append(record["_since"])
        if rank and critical_after_hours and _older_than(record["_since"], critical_after_hours):
            entry["old"] = True
        if rank > entry["rank"]:
            entry.update(rank=rank, state=record["stav"])

    # the "$" stays on the state that is reported: a planned outage must not read like a failure
    for record in seen.values():
        if record["_planned"] and record["stav"] != "maint":
            record["stav"] += "$"

    for record in seen.values():
        if record["_planned"] or record["stav"].startswith("maint"):
            record["planovana_udrzba"] = True       # information for the inventory, never a critical finding

    inventory = [
        {k: v for k, v in z.items() if not k.startswith("_")}
        for z in sorted(seen.values(), key=lambda x: x["uzel"])
    ]

    out = sum(1 for r in seen.values() if not r.get("ignorovany") and not r["_healthy"] and not r["_planned"])
    many = bool(critical_percent and seen and 100.0 * out / len(seen) > critical_percent)
    findings = []
    for slug, z in sorted(by_reason.items()):
        count = len(z["nodes"])
        # the same reason written in different ways is one finding: the most frequent spelling is cited
        variants = sorted(z["variants"].items(), key=lambda v: (-v[1], v[0]))
        reason, planned = variants[0][0], z["rank"] == 0
        since = min(z["since"])[:16].replace("T", " ") if z["since"] else ""
        sev = "critical" if z["rank"] == 2 or z["old"] or (many and not planned) else "warning"
        names = sorted(z["nodes"])
        listed = ", ".join(names[:NAMED_NODES])
        if count > NAMED_NODES:
            listed += " and %d more" % (count - NAMED_NODES)
        findings.append(
            base.Finding(
                key="slurm:uzly:%s" % slug,
                severity=sev,
                message="%d %s in state %s: %s (%s)%s"
                        % (count, "node" if count == 1 else "nodes", (z["state"] or "?") + ("$" if planned else ""),
                           reason, listed, " since %s" % since if since else ""),
                details={
                    "duvod": reason,
                    "stav": z["state"],
                    "pocet": count,
                    "od": since,
                    # Full list, but capped so the message is not endless.
                    "uzly": names[:200],
                },
            )
        )
    return inventory, findings


def slurmctld():
    # type: () -> List[base.Finding]
    """slurmctld availability, cross-checked with sinfo.

    NOTE, THAT IS WHY IT IS NOT JUST `scontrol ping`:
    on some hosts ping reports `Slurmctld(primary) ... is DOWN` for long
    periods while `sinfo` answers normally — a known RPC communication problem
    from the controller host. Ping
    alone would therefore open a permanent false report that would never close.

    A fault is reported only when ping reports DOWN AND AT THE SAME TIME sinfo
    does not answer.
    """
    try:
        ping = base.run_command(["scontrol", "ping"])
    except base.CommandMissing:
        return []
    # CommandFailed is not caught: no answer says nothing about a controller, so nothing of it is closed

    is_down = bool(re.search(r"\bis\s+DOWN\b", ping, re.I))
    if not is_down:
        return []

    sinfo_responds = False
    try:
        summary = base.run_command(["sinfo", "-a", "-h", "--summarize"])
        sinfo_responds = bool(summary.strip())
    except (base.CommandMissing, base.CommandFailed):
        sinfo_responds = False

    if sinfo_responds:
        # A single controller: a false alarm, deliberately NOT reported, not even as info — it would hang on the
        # server forever, because the state is permanent. With a backup it says which of them is gone.
        return _redundancy(ping)

    return [
        base.Finding(
            key="slurm:slurmctld",
            severity="critical",
            message="slurmctld is not responding and sinfo fails too",
            details={"ping": _printable(ping, 400)},
        )
    ]


_CONTROLLER = re.compile(r"Slurmctld\((primary|backup\d*)\) at (\S+) is (UP|DOWN)", re.I)


def _redundancy(ping):
    # type: (str) -> List[base.Finding]
    """A pair (or more) of controllers of which one does not answer while the cluster still works."""
    found = [(role.lower(), _printable(name, 100), state.upper()) for role, name, state in _CONTROLLER.findall(ping)]
    primary = [c for c in found if c[0] == "primary"]
    backups = [c for c in found if c[0] != "primary"]
    if not primary or not backups:
        return []
    up = [name for _, name, state in backups if state == "UP"]
    if primary[0][2] == "DOWN" and up:
        return [base.Finding("slurm:slurmctld:primary", "warning",
                             "primary slurmctld %s does not answer, the backup %s has taken over"
                             % (primary[0][1], up[0]), {"ping": _printable(ping, 400)})]
    down = [name for _, name, state in backups if state == "DOWN"]
    if primary[0][2] == "UP" and down:
        return [base.Finding("slurm:slurmctld:backup", "warning",
                             "backup slurmctld %s does not answer, there is no redundancy" % ", ".join(down),
                             {"ping": _printable(ping, 400)})]
    return []


def partitions(inventory):
    # type: (List[Dict]) -> List[base.Finding]
    """A partition without a single node that can take a job. Membership from sinfo, node health from the inventory,
    so that ignored nodes count the same way everywhere. Planned maintenance is not a fault."""
    try:
        output = base.run_command(["sinfo", "-a", "-N", "-h", "-o", "%R|%n"])
    except base.CommandMissing:
        return []
    nodes_by_name = {n.get("uzel"): n for n in inventory}
    members = {}  # type: Dict[str, list]
    for line in output.splitlines():
        partition, separator, name = line.strip().partition("|")
        node = nodes_by_name.get(_printable(name))
        if separator and node and not node.get("ignorovany") and "stav" in node:
            members.setdefault(_printable(partition, 60), []).append(node)
    findings = []
    for partition, found in sorted(members.items()):
        if any(not n.get("nedosazitelny") and n["stav"] in OK_STATES and n["stav"] not in ("maint", "future")
               for n in found):
            continue
        if all(n.get("planovana_udrzba") or n["stav"] == "future" for n in found):
            continue
        findings.append(base.Finding("slurm:partition:%s" % partition, "critical",
                                     "partition %s has no available node" % partition, {"pocet": len(found)}))
    return findings


# pending reasons that mean something is broken, not that the job waits for its turn
PENDING_FAULTS = (("reqnodenotavail", re.compile(r"ReqNodeNotAvail", re.I), "ReqNodeNotAvail"),
                  ("launch-failed", re.compile(r"launch ?fail", re.I), "job launch failed"))


def _age(stamp):
    # type: (str) -> float
    """Seconds since a time squeue printed, 0 when it is not a time."""
    try:
        return time.time() - time.mktime(time.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S"))
    except (ValueError, OverflowError):
        return 0.0


def queue(pending_minutes=60, completing_minutes=15):
    # type: (float, float) -> List[base.Finding]
    """Jobs stuck in the queue: waiting because of a fault, or completing for too long (a typical sign of a bad node
    before it gets drained). No counts or job numbers in the text: they change all the time."""
    try:
        output = base.run_command(["squeue", "-a", "-h", "-t", "PD,CG", "-o", "%i|%T|%V|%e|%N|%r"])
    except base.CommandMissing:
        return []
    pending = {}  # type: Dict[str, list]
    completing, nodes_completing = [], set()
    for line in output.splitlines():
        parts = line.strip().split("|", 5)
        if len(parts) < 6:
            continue
        job, state, submitted, ended, nodelist, reason = parts
        if state == "COMPLETING" and _age(ended) >= completing_minutes * 60:
            completing.append(job)
            nodes_completing.add(_printable(nodelist, 60))
        elif state == "PENDING" and _age(submitted) >= pending_minutes * 60:
            # a reservation for maintenance is a plan, not a fault
            if re.search(r"maintenance|reserved for", reason, re.I):
                continue
            for key, pattern, _label in PENDING_FAULTS:
                if pattern.search(reason):
                    pending.setdefault(key, []).append(job)
    findings = [base.Finding("slurm:queue:pending-%s" % key, "warning",
                             "jobs pending for more than %d minutes: %s" % (pending_minutes, label),
                             {"pocet": len(pending[key]), "ulohy": pending[key][:50]})
                for key, _pattern, label in PENDING_FAULTS if key in pending]
    if completing:
        findings.append(base.Finding("slurm:queue:completing", "warning",
                                     "jobs completing for more than %d minutes on %s"
                                     % (completing_minutes, ", ".join(sorted(nodes_completing)[:NAMED_NODES])),
                                     {"pocet": len(completing), "ulohy": completing[:50]}))
    return findings


STATE_FILES = ("job_state", "node_state")      # what the controller keeps in StateSaveLocation
MOUNTINFO = "/proc/self/mountinfo"


def _read_only_filesystem(path):
    # type: (str) -> bool
    """Whether the file system itself is read-only (as after an error). The options of the mount point say nothing here:
    the unit makes everything read-only for this service."""
    best, options = "", ""
    for line in (base.read_file(MOUNTINFO, limit=1 << 20) or "").splitlines():
        fields = line.split()
        if "-" not in fields or len(fields) < 5:
            continue
        point = fields[4].replace("\\040", " ")
        if (path == point or path.startswith(point.rstrip("/") + "/")) and len(point) >= len(best):
            best, options = point, fields[-1]
    return "ro" in options.split(",")


def _state_directory(path):
    # type: (str) -> List[base.Finding]
    """Free space, inodes and writability of StateSaveLocation, on the host that holds the controller's state."""
    def look():
        if not any(os.path.exists(os.path.join(path, name)) for name in STATE_FILES):
            return None
        return os.statvfs(path), os.stat(path)
    seen = base.bounded(path, look)
    if seen is None:
        return []
    fs, st = seen
    findings = []
    free = fs.f_bavail * fs.f_frsize
    percent = 100.0 * fs.f_bavail / fs.f_blocks if fs.f_blocks else 100.0
    inodes = 100.0 * fs.f_favail / fs.f_files if fs.f_files else 100.0
    full = free < 256 * 1024 ** 2 or percent < 1 or inodes < 1
    if full or (percent < 10 and free < 5 * 1024 ** 3) or inodes < 10:
        findings.append(base.Finding("slurm:state:space", "critical" if full else "warning",
                                     "StateSaveLocation %s is running out of space" % path,
                                     {"volno_mb": free // 1024 ** 2, "volno_procent": round(percent, 1),
                                      "inody_procent": round(inodes, 1)}))
    if not st.st_mode & 0o200 or _read_only_filesystem(path):
        findings.append(base.Finding("slurm:state:readonly", "critical",
                                     "StateSaveLocation %s cannot be written" % path))
    return findings


CLOCK_WARN_S, CLOCK_CRIT_S = 60, 300       # munge refuses credentials older than 5 minutes


def controller_state():
    # type: () -> List[base.Finding]
    """What `scontrol show config` tells: where the controller keeps its state, and what time it has there (the reply
    is stamped by the controller at the moment of the request)."""
    try:
        output = base.run_command(["scontrol", "show", "config"])
    except base.CommandMissing:
        return []
    findings = []
    stamped = re.search(r"Configuration data as of (\S+)", output)
    offset = abs(_age(stamped.group(1))) if stamped else 0
    if offset > CLOCK_WARN_S:
        findings.append(base.Finding("slurm:state:clock", "critical" if offset > CLOCK_CRIT_S else "warning",
                                     "the clock of this host and of the controller differ (more than %d s)"
                                     % (CLOCK_CRIT_S if offset > CLOCK_CRIT_S else CLOCK_WARN_S),
                                     {"rozdil_s": int(offset)}))
    location = re.search(r"^StateSaveLocation\s*=\s*(/\S+)", output, re.M)
    if location:
        findings.extend(_state_directory(_printable(location.group(1))))
    return findings


# Job faults worth reporting. The key is always the same so repetition is
# suppressed — the node name and job number change in the text.
JOB_PATTERNS = (
    ("slurm:ulohy:kill-task-failed", r"Kill task failed", "critical", "Kill task failed"),
    ("slurm:ulohy:batch-complete-failure", r"batch job complete failure", "warning", "batch job complete failure"),
    # slurmctld writes "Nodes cn[1-3] not responding"
    ("slurm:ulohy:node-not-responding", r"node_not_responding|\bNodes? \S+ not responding", "warning",
     "node_not_responding"),
)

LOG_SLURMCTLD = "/var/log/slurm/slurmctld.log"
LOG_STALE_S = 3 * 86400     # a running controller writes all the time
JOB_WINDOW_S = 6 * 3600     # an older job error is over
# "[2026-12-30T10:00:00.123]" or with a zone, the default LogTimeFormat; the log is local, so is the time
_STAMP = re.compile(r"\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)")


def _recent(content, since):
    # type: (str, float) -> str
    """Lines written after `since`. A line whose time cannot be read counts, as every line did before."""
    first = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(since))
    kept = []
    for line in content.splitlines():
        m = _STAMP.match(line)
        if not m or m.group(1) >= first:
            kept.append(line)
    return "\n".join(kept)


MAX_CHUNKS = 16     # how far back a chatty log is read (16 x 256 KiB)


class Found(list):
    """Findings of the job log; `partial` when the log is too chatty for the whole window to have been read."""
    partial = False


def _window(path, chunk, since):
    # type: (str, int, float) -> Tuple[List[str], bool]
    """Blocks of the log from its end back to the first line older than `since`, and whether that was not reached."""
    content = base.read_file(path, limit=chunk, tail=True)
    if content is None:
        raise base.SourceUnreadable("cannot read %s" % path, missing=not os.path.exists(path))
    first = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(since))
    stamp = _STAMP.search(content)
    try:
        size = os.path.getsize(path)
    except OSError:
        size = 0
    # a log without times is read as its last block, as ever
    if size <= chunk or not stamp or stamp.group(1) < first:
        return [_recent(content, since)], False
    blocks = []
    try:
        with open(path, "rb") as f:
            end = f.seek(0, 2)
            rest = b""
            for _ in range(MAX_CHUNKS):
                start = max(0, end - chunk)
                f.seek(start)
                data = f.read(end - start) + rest
                rest = b""
                if start:
                    head, newline, tail = data.partition(b"\n")
                    if newline:
                        rest, data = head + newline, tail
                text = data.decode("utf-8", "replace")
                blocks.append(_recent(text, since))
                end = start
                stamp = _STAMP.search(text)
                if not end or (stamp and stamp.group(1) < first):
                    return blocks, False
    except OSError:
        raise base.SourceUnreadable("cannot read %s" % path)
    return blocks, True


def job_errors(path=LOG_SLURMCTLD, limit_bytes=262144, stale_days=None):
    # type: (str, int, Optional[float]) -> List[base.Finding]
    """Job errors from the end of slurmctld.log. A log that cannot be read, or that nobody writes any more (the
    controller runs elsewhere), is not a log without errors."""
    if base.read_file(path, limit=1) is None:
        raise base.SourceUnreadable("cannot read %s" % path, missing=not os.path.exists(path))
    try:
        written = os.path.getmtime(path)
    except OSError:
        written = time.time()
    if time.time() - written > (stale_days * 86400 if stale_days else LOG_STALE_S):
        raise base.SourceUnreadable("%s has not been written since %s"
                                    % (path, time.strftime("%Y-%m-%d", time.localtime(written))))
    blocks, partial = _window(path, limit_bytes, time.time() - JOB_WINDOW_S)
    findings = Found()
    findings.partial = partial
    for key, pattern, sev, label in JOB_PATTERNS:
        occurrences = [m for block in blocks for m in re.findall(pattern, block, re.I)]
        if not occurrences:
            continue
        findings.append(
            base.Finding(
                key=key,
                severity=sev,
                # no count in the text: it changes all the time
                message="%s in the controller log in the last %d hours" % (label, JOB_WINDOW_S // 3600),
                details={"pocet": len(occurrences), "log": path},
            )
        )
    return findings
