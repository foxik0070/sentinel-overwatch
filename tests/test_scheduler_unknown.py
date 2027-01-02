"""A scheduler (or other check) that does not answer is unknown, never healthy."""

import os
import sys
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from overwatch.checks import base, slurm, system  # noqa: E402
from test_reporter import AGENT_DIR, reporter  # noqa: E402,F401

needs_agent = pytest.mark.skipif(AGENT_DIR is None, reason="sentinel-agent code not available")


def _fake(tmp_path, monkeypatch, name, script):
    path = tmp_path / name
    path.write_text("#!/bin/sh\n" + script + "\n")
    path.chmod(0o755)
    monkeypatch.setattr(base, "find_command", lambda n: str(tmp_path / n) if (tmp_path / n).exists() else None)


def test_failing_command_is_not_an_empty_answer(tmp_path, monkeypatch):
    _fake(tmp_path, monkeypatch, "sinfo", "echo 'Unable to contact slurm controller' >&2; exit 1")
    with pytest.raises(base.CommandFailed, match="Unable to contact"):
        base.run_command(["sinfo"])


def test_hanging_command_is_a_failure_not_a_missing_command(tmp_path, monkeypatch):
    _fake(tmp_path, monkeypatch, "sinfo", "exec sleep 5")
    with pytest.raises(base.CommandFailed, match="timeout"):
        base.run_command(["sinfo"], timeout=1)
    assert not issubclass(base.CommandFailed, base.CommandMissing)


def test_scontrol_ping_may_exit_non_zero(tmp_path, monkeypatch):
    _fake(tmp_path, monkeypatch, "scontrol", "echo 'Slurmctld(primary) at infra1 is DOWN'; exit 1")
    _fake(tmp_path, monkeypatch, "sinfo", "exit 1")
    assert [f.key for f in slurm.slurmctld()] == ["slurm:slurmctld"]


def _quiet_hardware(monkeypatch):
    monkeypatch.setattr(system, "infiniband", lambda ign=(): [])
    monkeypatch.setattr(system, "sssd", lambda: [])


def _open(reporter, *plugins):
    reporter.active_issues = {p + ":scheduler": {"plugin": p} for p in plugins}


def _events(reporter):
    events, inventory = reporter._scheduler()
    return {e["plugin"]: e["status"] for e in events}, inventory


@needs_agent
@pytest.mark.parametrize("sinfo", ["echo 'Unable to contact slurm controller' >&2; exit 1", "exec sleep 5"])
def test_failing_sinfo_closes_nothing_and_is_reported(reporter, tmp_path, monkeypatch, sinfo):
    _fake(tmp_path, monkeypatch, "sinfo", sinfo)
    _fake(tmp_path, monkeypatch, "scontrol", "echo 'Slurmctld(primary) at infra1 is UP'")
    monkeypatch.setattr(base, "TIMEOUT", 1)
    (tmp_path / "ok.log").write_text("")
    monkeypatch.setattr(slurm, "LOG_SLURMCTLD", str(tmp_path / "ok.log"))
    _quiet_hardware(monkeypatch)
    _open(reporter, "overwatch_slurm_uzly_not_responding", "overwatch_slurm_ulohy_kill_task_failed")
    got, inventory = _events(reporter)
    assert inventory is None and got == {}          # one failed cycle: a restart of slurmctld is not an outage
    got, inventory = _events(reporter)
    assert inventory is None
    assert got == {"overwatch_slurm_unreachable": "CRITICAL"}


@needs_agent
def test_only_consecutive_failures_are_reported(reporter, tmp_path, monkeypatch):
    _fake(tmp_path, monkeypatch, "scontrol", "echo 'Slurmctld(primary) at infra1 is UP'")
    monkeypatch.setattr(slurm, "LOG_SLURMCTLD", str(tmp_path / "no.log"))
    _quiet_hardware(monkeypatch)
    for sinfo, expected in (("exit 1", {}), ("echo 'n1|idle|'", {}), ("exit 1", {}),
                            ("exit 1", {"overwatch_slurm_unreachable": "CRITICAL"})):
        _fake(tmp_path, monkeypatch, "sinfo", sinfo)
        assert _events(reporter)[0] == expected


@needs_agent
def test_a_dry_run_reports_the_failure_at_once(reporter, tmp_path, monkeypatch):
    _fake(tmp_path, monkeypatch, "sinfo", "exit 1")
    _quiet_hardware(monkeypatch)
    reporter.dry = True
    assert _events(reporter)[0] == {"overwatch_slurm_unreachable": "CRITICAL"}


@needs_agent
def test_unreachable_is_resolved_when_the_scheduler_answers_again(reporter, tmp_path, monkeypatch):
    _fake(tmp_path, monkeypatch, "sinfo", "echo 'n1|idle|'")
    _fake(tmp_path, monkeypatch, "scontrol", "echo 'Slurmctld(primary) at infra1 is UP'")
    monkeypatch.setattr(slurm, "LOG_SLURMCTLD", str(tmp_path / "no.log"))
    _quiet_hardware(monkeypatch)
    reporter.config["overwatch"] = {"scheduler": {"resolve_checks": 1}}
    _open(reporter, "overwatch_slurm_unreachable", "overwatch_slurm_uzly_broken")
    got, inventory = _events(reporter)
    assert inventory
    assert got == {"overwatch_slurm_unreachable": "OK", "overwatch_slurm_uzly_broken": "OK"}


@needs_agent
def test_vanished_sinfo_with_open_findings_closes_nothing(reporter, tmp_path, monkeypatch):
    monkeypatch.setattr(base, "find_command", lambda n: None)
    _quiet_hardware(monkeypatch)
    _open(reporter, "overwatch_slurm_uzly_broken")
    assert _events(reporter)[0] == {}
    got, _ = _events(reporter)
    assert got == {"overwatch_slurm_unreachable": "CRITICAL"}


@needs_agent
@pytest.mark.parametrize("unit,conf,removed", [("not-found", False, True), ("loaded", False, False),
                                              ("not-found", True, False), ("not-found", "dangling", False)])
def test_a_removed_scheduler_closes_its_findings(reporter, tmp_path, monkeypatch, unit, conf, removed):
    """A lost network mount leaves a configuration (or a link to it) or a unit behind; a removed package does not."""
    path = tmp_path / "slurm.conf"
    if conf == "dangling":
        path.symlink_to(tmp_path / "gone")
    elif conf:
        path.write_text("")
    monkeypatch.setattr(slurm, "CONF_SLURM", str(path))
    monkeypatch.setattr(slurm, "nodes", mock.Mock(side_effect=base.CommandMissing("sinfo")))
    monkeypatch.setattr(base, "run_command", _systemctl(unit, "inactive"))
    _quiet_hardware(monkeypatch)
    reporter.config["overwatch"] = {"scheduler": {"resolve_checks": 1}}
    _open(reporter, "overwatch_slurm_unreachable", "overwatch_slurm_uzly_broken")
    got = _events(reporter)[0]
    if removed:
        assert got == {"overwatch_slurm_unreachable": "OK", "overwatch_slurm_uzly_broken": "OK"}
    else:
        assert "OK" not in got.values()


@needs_agent
def test_a_disabled_scheduler_section_closes_only_its_findings(reporter, monkeypatch):
    reporter.config.setdefault("overwatch", {})["scheduler"] = {"enabled": False}
    monkeypatch.setattr(slurm, "nodes", mock.Mock(side_effect=AssertionError("the scheduler is switched off")))
    monkeypatch.setattr(system, "infiniband", lambda ign=(): [])
    monkeypatch.setattr(system, "sssd", lambda: [base.Finding("system:sssd", "critical", "sssd is not active (failed)")])
    _open(reporter, "overwatch_slurm_unreachable", "overwatch_check_job_log", "overwatch_system_sssd")
    assert _events(reporter) == ({"overwatch_slurm_unreachable": "OK", "overwatch_check_job_log": "OK",
                                  "overwatch_system_sssd": "CRITICAL"}, None)


@needs_agent
def test_failing_hardware_check_closes_only_nothing_of_its_own(reporter, monkeypatch):
    def fail(*a):
        raise base.CommandFailed("systemctl: timeout")
    monkeypatch.setattr(slurm, "nodes", mock.Mock(side_effect=base.CommandMissing("sinfo")))
    monkeypatch.setattr(system, "infiniband", fail)
    monkeypatch.setattr(system, "sssd", fail)
    _open(reporter, "overwatch_system_sssd", "overwatch_ib_port_mlx5_0_1", "overwatch_system_other")
    got, _ = _events(reporter)
    assert got == {"overwatch_system_other": "OK"}


def _systemctl(load, active):
    def run(argv, **kw):
        return "LoadState=%s\n" % load if argv[1] == "show" else active + "\n"
    return run


def test_host_without_sssd_reports_nothing():
    with mock.patch.object(base, "run_command", side_effect=_systemctl("not-found", "inactive")):
        assert system.sssd() == []


def test_stopped_sssd_is_still_critical():
    with mock.patch.object(base, "run_command", side_effect=_systemctl("loaded", "inactive")):
        assert [f.severity for f in system.sssd()] == ["critical"]


def test_sssd_state_unknown_is_not_a_finding():
    with mock.patch.object(base, "run_command", side_effect=_systemctl("loaded", "")):
        with pytest.raises(base.CommandFailed):
            system.sssd()
