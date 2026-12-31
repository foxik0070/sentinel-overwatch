"""Batch scheduler (Slurm) state, read locally.

`sinfo` tells which node is out and why, without connecting to it — that is
why the managed nodes do not need their own agent.
"""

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
    # the time of the reason is asked for only when it is used; the reason stays last, it may hold anything
    columns = 4 if critical_after_hours else 3
    output = base.run_command(["sinfo", "-a", "-N", "-h", "-o", "%n|%T|%H|%E" if critical_after_hours else "%n|%T|%E"])
    seen = {}  # type: Dict[str, Dict]
    by_reason = {}  # type: Dict[str, Dict]

    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith("HOSTNAMES"):
            continue
        parts = line.split("|", columns - 1)
        if len(parts) < 2:
            continue
        name = _printable(parts[0])
        state, star = _clean_state(parts[1])
        reason = (_printable(parts[columns - 1]) if len(parts) >= columns else "")
        since = parts[2].strip() if critical_after_hours and len(parts) >= columns else ""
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
        entry = by_reason.setdefault(_slug(reason_key), {"reason": reason_key, "rank": -1, "nodes": [], "old": False})
        entry["nodes"].append(record["uzel"])
        if rank and critical_after_hours and _older_than(record["_since"], critical_after_hours):
            entry["old"] = True
        if rank > entry["rank"]:
            entry.update(rank=rank, state=record["stav"])

    # the "$" stays on the state that is reported: a planned outage must not read like a failure
    for record in seen.values():
        if record["_planned"] and record["stav"] != "maint":
            record["stav"] += "$"

    inventory = [
        {k: v for k, v in z.items() if not k.startswith("_")}
        for z in sorted(seen.values(), key=lambda x: x["uzel"])
    ]

    out = sum(1 for r in seen.values() if not r.get("ignorovany") and not r["_healthy"] and not r["_planned"])
    many = bool(critical_percent and seen and 100.0 * out / len(seen) > critical_percent)
    findings = []
    for slug, z in sorted(by_reason.items()):
        count = len(z["nodes"])
        reason, planned = z["reason"], z["rank"] == 0
        sev = "critical" if z["rank"] == 2 or z["old"] or (many and not planned) else "warning"
        names = sorted(z["nodes"])
        listed = ", ".join(names[:NAMED_NODES])
        if count > NAMED_NODES:
            listed += " and %d more" % (count - NAMED_NODES)
        findings.append(
            base.Finding(
                key="slurm:uzly:%s" % slug,
                severity=sev,
                message="%d %s in state %s: %s (%s)"
                        % (count, "node" if count == 1 else "nodes", (z["state"] or "?") + ("$" if planned else ""),
                           reason, listed),
                details={
                    "duvod": reason,
                    "stav": z["state"],
                    "pocet": count,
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
    except (base.CommandMissing, base.CommandFailed):
        return []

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
        # False alarm. Deliberately NOT reported, not even as info — it would
        # hang on the server forever, because the state is permanent.
        return []

    return [
        base.Finding(
            key="slurm:slurmctld",
            severity="critical",
            message="slurmctld is not responding and sinfo fails too",
            details={"ping": ping.strip()[:400]},
        )
    ]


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


def job_errors(path=LOG_SLURMCTLD, limit_bytes=262144, stale_days=None):
    # type: (str, int, Optional[float]) -> List[base.Finding]
    """Job errors from the end of slurmctld.log. A log that cannot be read, or that nobody writes any more (the
    controller runs elsewhere), is not a log without errors."""
    content = base.read_file(path, limit=limit_bytes, tail=True)
    if content is None:
        raise base.SourceUnreadable("cannot read %s" % path, missing=not os.path.exists(path))
    try:
        written = os.path.getmtime(path)
    except OSError:
        written = time.time()
    if time.time() - written > (stale_days * 86400 if stale_days else LOG_STALE_S):
        raise base.SourceUnreadable("%s has not been written since %s"
                                    % (path, time.strftime("%Y-%m-%d", time.localtime(written))))
    content = _recent(content, time.time() - JOB_WINDOW_S)
    findings = []
    for key, pattern, sev, label in JOB_PATTERNS:
        occurrences = re.findall(pattern, content, re.I)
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
