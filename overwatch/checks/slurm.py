"""Batch scheduler (Slurm) state, read locally.

`sinfo` tells which node is out and why, without connecting to it — that is
why the managed nodes do not need their own agent.
"""

import fnmatch
import os
import re
from typing import Dict, List, Optional, Sequence, Tuple

from . import base

# States that are not a fault. An asterisk means "unreachable by slurmctld"
# and is handled separately; an underscore is a prefix in some versions.
OK_STATES = ("idle", "mixed", "allocated", "completing", "reserved", "planned",
            "maint")  # maint = planned maintenance reservation, not a fault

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


def _is_ignored(name, reason, ignored_reasons, ignored_nodes):
    """Node that is out of the scheduler on purpose (for example login or head nodes).

    Reason match is a case-insensitive prefix (Slurm appends to the reason:
    "Management node : Not responding"); node names match shell patterns.
    """
    if reason and any(reason.lower().startswith(str(i).lower()) for i in ignored_reasons if i):
        return True
    return any(fnmatch.fnmatchcase(name, str(v)) for v in ignored_nodes if v)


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


def nodes(ignored_reasons=(), ignored_nodes=()):
    # type: (Sequence[str], Sequence[str]) -> Tuple[List[Dict], List[base.Finding]]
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
    """
    output = base.run_command(["sinfo", "-N", "-h", "-o", "%n|%T|%E"])
    seen = {}  # type: Dict[str, Dict]
    by_reason = {}  # type: Dict[str, Dict]

    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith("HOSTNAMES"):
            continue
        parts = line.split("|")
        if len(parts) < 2:
            continue
        name = parts[0].strip()
        state, star = _clean_state(parts[1])
        reason = (parts[2].strip() if len(parts) > 2 else "")
        if reason.lower() in ("none", "(null)", "n/a"):
            reason = ""
        if not name:
            continue

        # Planned maintenance is never a fault, even when the node does not answer.
        healthy = (state in OK_STATES and not star) or state == "maint"
        previous = seen.get(name)
        if previous is not None and (healthy or not previous["_healthy"]):
            # Node already known from another partition. Overwritten only when
            # the new record is worse — the state is the worst of the partitions.
            continue
        seen[name] = {
            "uzel": name,
            "stav": state,
            "nedosazitelny": star,
            "duvod": reason,
            "_healthy": healthy,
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
        entry = by_reason.setdefault(
            reason_key,
            {"state": record["stav"], "nodes": [], "star": record["nedosazitelny"]},
        )
        entry["nodes"].append(record["uzel"])
        entry["planned"] = entry.get("planned", True) and record["_planned"]

    # the "$" stays on the state that is reported: a planned outage must not read like a failure
    for record in seen.values():
        if record["_planned"] and record["stav"] != "maint":
            record["stav"] += "$"

    inventory = [
        {k: v for k, v in z.items() if not k.startswith("_")}
        for z in sorted(seen.values(), key=lambda x: x["uzel"])
    ]

    findings = []
    for reason, z in sorted(by_reason.items()):
        count = len(z["nodes"])
        planned = z.get("planned")
        sev = "critical" if z["state"] in ("down", "fail", "failing") and not planned else "warning"
        findings.append(
            base.Finding(
                key="slurm:uzly:%s" % _slug(reason),
                severity=sev,
                message="%d nodes in state %s: %s" % (count, (z["state"] or "?") + ("$" if planned else ""), reason),
                details={
                    "duvod": reason,
                    "stav": z["state"],
                    "pocet": count,
                    # Full list, but capped so the message is not endless.
                    "uzly": sorted(z["nodes"])[:200],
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
        summary = base.run_command(["sinfo", "-h", "--summarize"])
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
    ("slurm:ulohy:kill-task-failed", r"Kill task failed", "critical"),
    ("slurm:ulohy:batch-complete-failure", r"batch job complete failure", "warning"),
    ("slurm:ulohy:node-not-responding", r"node_not_responding", "warning"),
)

LOG_SLURMCTLD = "/var/log/slurm/slurmctld.log"


def job_errors(path=LOG_SLURMCTLD, limit_bytes=262144):
    # type: (str, int) -> List[base.Finding]
    """Job errors from the end of slurmctld.log. A log that cannot be read is not a log without errors."""
    content = base.read_file(path, limit=limit_bytes, tail=True)
    if content is None:
        raise base.SourceUnreadable("cannot read %s" % path, missing=not os.path.exists(path))
    if not content:
        return []
    findings = []
    for key, pattern, sev in JOB_PATTERNS:
        occurrences = re.findall(pattern, content, re.I)
        if not occurrences:
            continue
        findings.append(
            base.Finding(
                key=key,
                severity=sev,
                message="%s: %d occurrences at the end of the log" % (pattern, len(occurrences)),
                details={"pocet": len(occurrences), "log": path},
            )
        )
    return findings
