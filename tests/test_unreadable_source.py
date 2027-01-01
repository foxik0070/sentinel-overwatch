"""A source that is missing or cannot be read closes nothing and is reported as a problem of the check."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from overwatch.checks import base, slurm, system  # noqa: E402
from test_reporter import reporter  # noqa: E402,F401
from test_scheduler_unknown import _events, _open, needs_agent  # noqa: E402

JOB = "overwatch_slurm_ulohy_kill_task_failed"
PORT = "overwatch_ib_port_mlx5_0_1"


@pytest.fixture
def quiet(monkeypatch, tmp_path):
    """A healthy scheduler, no InfiniBand, no sssd, a readable empty log."""
    log = tmp_path / "slurmctld.log"
    log.write_text("")
    monkeypatch.setattr(slurm, "nodes", lambda *a: ([{"uzel": "n1"}], []))
    monkeypatch.setattr(slurm, "slurmctld", lambda: [])
    monkeypatch.setattr(slurm, "LOG_SLURMCTLD", str(log))
    monkeypatch.setattr(system, "sssd", lambda: [])
    monkeypatch.setattr(system, "IB_GLOB", str(tmp_path / "ib" / "*" / "ports" / "*" / "state"))
    return tmp_path


def _port(tmp_path, dev, state="4: ACTIVE"):
    d = tmp_path / "ib" / dev / "ports" / "1"
    d.mkdir(parents=True)
    (d / "state").write_text(state)


def test_job_errors_tells_unreadable_from_clean(tmp_path):
    with pytest.raises(base.SourceUnreadable) as e:
        slurm.job_errors(str(tmp_path / "none.log"))
    assert e.value.missing
    with pytest.raises(base.SourceUnreadable) as e:
        slurm.job_errors(str(tmp_path))          # there, but not readable as a file
    assert not e.value.missing


@needs_agent
@pytest.mark.parametrize("kind", ["missing", "unreadable"])
def test_a_log_that_cannot_be_read_closes_nothing_and_is_reported(reporter, quiet, monkeypatch, kind):
    monkeypatch.setattr(slurm, "LOG_SLURMCTLD", str(quiet / "none.log" if kind == "missing" else quiet))
    _open(reporter, JOB)
    assert _events(reporter)[0] == {}
    got = _events(reporter)[0]
    assert got == {"overwatch_check_job_log": "WARNING"}
    # still open after a restart of overwatch: the first failed cycle does not close the check problem either
    _open(reporter, JOB, "overwatch_check_job_log")
    reporter._check_failures = {}
    assert _events(reporter)[0] == {"overwatch_check_job_log": "WARNING"}
    monkeypatch.setattr(slurm, "LOG_SLURMCTLD", str(quiet / "slurmctld.log"))
    assert _events(reporter)[0] == {JOB: "OK", "overwatch_check_job_log": "OK"}


@needs_agent
def test_no_default_log_and_nothing_open_is_quiet(reporter, quiet, monkeypatch):
    monkeypatch.setattr(slurm, "LOG_SLURMCTLD", str(quiet / "none.log"))
    for _ in range(3):
        assert _events(reporter)[0] == {}


@needs_agent
def test_a_configured_log_that_is_missing_is_reported(reporter, quiet):
    reporter.config["overwatch"] = {"scheduler": {"log": str(quiet / "typo.log")}}
    _events(reporter)
    assert _events(reporter)[0] == {"overwatch_check_job_log": "WARNING"}


@needs_agent
@pytest.mark.parametrize("finding", [PORT, "overwatch_ib_vse_mimo"])
def test_all_ports_gone_closes_nothing_and_is_reported(reporter, quiet, finding):
    _open(reporter, finding)
    assert _events(reporter)[0] == {}
    assert _events(reporter)[0] == {"overwatch_check_infiniband": "WARNING"}


@needs_agent
def test_one_vanished_port_keeps_its_finding(reporter, quiet):
    _port(quiet, "mlx5_1")
    _open(reporter, PORT)
    _events(reporter)
    assert _events(reporter)[0] == {"overwatch_check_infiniband": "WARNING"}
    _port(quiet, "mlx5_0")
    _open(reporter, PORT, "overwatch_check_infiniband")
    assert _events(reporter)[0] == {PORT: "OK", "overwatch_check_infiniband": "OK"}


@needs_agent
def test_an_ignored_or_switched_off_port_is_closed(reporter, quiet):
    _port(quiet, "mlx5_1")
    reporter.config["overwatch"] = {"hardware": {"ignore_ib_ports": ["mlx5_0/1"]}}
    _open(reporter, PORT)
    assert _events(reporter)[0] == {PORT: "OK"}
    reporter.config["overwatch"] = {"hardware": {"infiniband": False}}
    _open(reporter, "overwatch_ib_vse_mimo")
    assert _events(reporter)[0] == {"overwatch_ib_vse_mimo": "OK"}


@needs_agent
def test_a_host_without_infiniband_stays_quiet(reporter, quiet):
    for _ in range(3):
        assert _events(reporter)[0] == {}


@needs_agent
def test_a_failing_sssd_check_is_reported(reporter, quiet, monkeypatch):
    def fail():
        raise base.CommandFailed("systemctl: timeout")
    monkeypatch.setattr(system, "sssd", fail)
    _open(reporter, "overwatch_system_sssd")
    assert _events(reporter)[0] == {}
    assert _events(reporter)[0] == {"overwatch_check_sssd": "WARNING"}
