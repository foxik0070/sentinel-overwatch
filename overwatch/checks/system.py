"""State of the host itself: InfiniBand, sssd, scheduler daemons."""

import glob
import os
from typing import Dict, List, Optional, Sequence

from . import base


IB_GLOB = "/sys/class/infiniband/*/ports/*/state"


def _ib_label(path):
    # type: (str) -> str
    parts = path.split("/")
    return "%s/%s" % (parts[-4], parts[-2])


def ib_ports():
    # type: () -> List[str]
    """Labels ("device/port") of the ports the system shows now."""
    return [_ib_label(p) for p in sorted(glob.glob(IB_GLOB))]


def infiniband(ignored=()):
    # type: (Sequence[str]) -> List[base.Finding]
    """Port state from /sys/class/infiniband.

    Read from sysfs, not via `ibstat` — that is more reliable and needs no
    command execution.

    `ignored` is needed because an unused port is permanently DOWN and without
    an exception it would report a fault forever. On some hosts such a port
    is `mlx5_1`. Which port is unused cannot be told from the system.

    An ignored port is NOT counted in the total-loss reasoning either —
    otherwise the "all ports down" branch would override the exception and
    the port would be reported anyway.
    """
    ports = sorted(glob.glob(IB_GLOB))
    if not ports:
        return []

    monitored = []  # type: List[Dict]
    for path in ports:
        label = _ib_label(path)
        if label in ignored:
            continue
        value = (base.read_file(path, limit=64) or "").strip()
        # sysfs returns e.g. "4: ACTIVE"
        state = value.split(":")[-1].strip().upper() if value else ""
        monitored.append({"label": label, "state": state})

    if not monitored:
        return []

    inactive = [p for p in monitored if p["state"] != "ACTIVE"]
    if not inactive:
        return []

    # Total loss only makes sense where there are several ports. With a single
    # port it is more useful to name it than to report "all".
    if len(inactive) == len(monitored) and len(monitored) >= 2:
        return [
            base.Finding(
                key="ib:vse-mimo",
                severity="critical",
                message="no monitored InfiniBand port is ACTIVE (%d ports)"
                       % len(monitored),
                details={"portu": len(monitored),
                         "porty": [p["label"] for p in monitored]},
            )
        ]

    return [
        base.Finding(
            key="ib:port:%s" % p["label"].replace("/", ":"),
            severity="warning",
            message="InfiniBand port %s is not ACTIVE (%s)" % (p["label"], p["state"] or "?"),
            details={"port": p["label"], "stav": p["state"]},
        )
        for p in inactive
    ]


def sssd():
    # type: () -> List[base.Finding]
    """Directory service. Without it users cannot log in to the nodes.

    A host without the sssd unit does not use it and reports nothing.
    """
    try:
        if "LoadState=not-found" in base.run_command(["systemctl", "show", "-p", "LoadState", "sssd"]):
            return []
        state = base.run_command(["systemctl", "is-active", "sssd"]).strip()
    except base.CommandMissing:
        return []
    if state == "active":
        return []
    if not state:
        raise base.CommandFailed("systemctl: no state for sssd")
    return [
        base.Finding(
            key="system:sssd",
            severity="critical",
            message="sssd is not active (%s)" % (state or "?"),
            details={"stav": state},
        )
    ]


def mounts(paths):
    # type: (Sequence[str]) -> List[base.Finding]
    """Mounts this host must have. `mountpoint` has a time limit: a hung shared file system is otherwise told by
    nobody."""
    findings = []
    for path in paths:
        path = str(path)
        if not path.startswith("/"):
            continue
        try:
            base.run_command(["mountpoint", "-q", path])
        except base.CommandMissing:
            return []
        except base.CommandFailed as e:
            findings.append(base.Finding("mount:%s" % path, "critical",
                                         "%s %s" % (path, "does not answer (hung file system?)" if e.timeout
                                                    else "is not mounted")))
    return findings


def daemon(name):
    # type: (str) -> List[base.Finding]
    """A daemon of the scheduler that should run here: its unit is enabled. A host without the unit, or where it is
    installed but not enabled, reports nothing."""
    try:
        output = base.run_command(["systemctl", "show", "-p", "LoadState", "-p", "UnitFileState", "-p",
                                   "ActiveState", name])
    except base.CommandMissing:
        return []
    state = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    if state.get("LoadState") != "loaded":
        return []
    active = state.get("ActiveState")
    if active in ("active", "reloading", "activating"):
        return []
    if active != "failed" and not state.get("UnitFileState", "").startswith("enabled"):
        return []
    return [base.Finding(key="system:unit:%s" % name, severity="critical",
                         message="%s is not active (%s)" % (name, active), details={"stav": active})]
