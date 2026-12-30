"""A scheduler or an InfiniBand port that this host had is missed even when nothing was open; config typos; clock jumps."""

import json
import os
import sys
import time
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from overwatch import __main__ as main, config  # noqa: E402
from overwatch.checks import base, slurm, system  # noqa: E402
from test_reporter import AGENT_DIR, reporter  # noqa: E402,F401
from test_scheduler_unknown import _events, needs_agent  # noqa: E402
from test_unreadable_source import _port, quiet  # noqa: E402,F401


def _nodes(monkeypatch, output):
    """slurm.nodes() for real over a substituted sinfo; None = the command is not there."""
    monkeypatch.setattr(slurm, "nodes", REAL_NODES)

    def run(argv, timeout=None):
        if argv[0] == "sinfo" and output is None:
            raise base.CommandMissing("sinfo")
        return output if argv[0] == "sinfo" else ""
    monkeypatch.setattr(base, "run_command", run)


REAL_NODES = slurm.nodes


@needs_agent
@pytest.mark.parametrize("output", [None, ""], ids=["missing", "empty"])
def test_a_scheduler_that_was_healthy_is_missed(reporter, quiet, monkeypatch, output):
    _nodes(monkeypatch, "n1|idle|")
    assert _events(reporter)[0] == {}
    reporter._save_state()                                  # survives a restart of overwatch
    with open(reporter.state_file) as f:
        reporter.last_reported_states = json.load(f)["reported_states"]
    _nodes(monkeypatch, output)
    monkeypatch.setattr(slurm, "removed", lambda: False)
    assert _events(reporter) == ({}, None)
    assert _events(reporter)[0] == {"overwatch_slurm_unreachable": "CRITICAL"}


@needs_agent
@pytest.mark.parametrize("output", [None, ""], ids=["missing", "empty"])
def test_a_host_that_never_had_nodes_stays_quiet(reporter, quiet, monkeypatch, output):
    _nodes(monkeypatch, output)
    monkeypatch.setattr(slurm, "removed", lambda: False)
    for _ in range(3):
        assert _events(reporter)[0] == {}


@needs_agent
def test_an_uninstalled_scheduler_is_forgotten(reporter, quiet, monkeypatch):
    _nodes(monkeypatch, "n1|idle|")
    _events(reporter)
    _nodes(monkeypatch, None)
    monkeypatch.setattr(slurm, "removed", lambda: True)
    _events(reporter)
    monkeypatch.setattr(slurm, "removed", lambda: False)
    for _ in range(3):
        assert _events(reporter)[0] == {}


@needs_agent
def test_a_vanished_healthy_port_is_missed_until_it_is_ignored(reporter, quiet):
    for dev in ("mlx5_0", "mlx5_1"):
        _port(quiet, dev)
    assert _events(reporter)[0] == {}
    os.unlink(str(quiet / "ib" / "mlx5_0" / "ports" / "1" / "state"))
    events, _ = reporter._scheduler()
    assert [(e["plugin"], e["status"]) for e in events] == [("overwatch_check_infiniband", "WARNING")]
    assert "mlx5_0/1" in events[0]["message"]
    os.unlink(str(quiet / "ib" / "mlx5_1" / "ports" / "1" / "state"))
    _events(reporter)
    assert _events(reporter)[0] == {"overwatch_check_infiniband": "WARNING"}
    reporter.config["overwatch"] = {"hardware": {"ignore_ib_ports": ["mlx5_0/1", "mlx5_1/1"]}}
    assert _events(reporter)[0] == {}
    reporter.config["overwatch"] = {}
    assert _events(reporter)[0] == {}, "a port ignored once is forgotten"


@needs_agent
def test_a_log_nobody_writes_is_not_a_clean_log(reporter, quiet):
    log = str(quiet / "slurmctld.log")
    _events(reporter)
    os.utime(log, (1e9, 1e9))
    _events(reporter)
    assert _events(reporter)[0] == {"overwatch_check_job_log": "WARNING"}
    reporter.config["overwatch"] = {"scheduler": {"log": False}}
    assert _events(reporter)[0] == {}


def test_the_message_slurmctld_really_writes(tmp_path):
    log = tmp_path / "slurmctld.log"
    log.write_text(time.strftime("[%Y-%m-%dT%H:%M:%S.000]") + " error: Nodes cn[1-3] not responding\n")
    found = slurm.job_errors(str(log))
    assert [(f.key, f.message) for f in found] == [
        ("slurm:ulohy:node-not-responding", "node_not_responding in the controller log in the last 6 hours")]


# ── one finding, more nodes ──────────────────────────────────────
@pytest.mark.parametrize("output,message", [
    ("n0|drained|Not responding\n" + "".join("n%d|down|Not responding\n" % i for i in range(1, 41)),
     "41 nodes in state down: Not responding (n0, n1, n10, n11, n12 and 36 more)"),
    ("n1|down|Error 1\nn2|drained|Error 2\n", "2 nodes in state down: Error 1 (n1, n2)"),
    ("n1|drained|Error 1\nn2|down|Error 2\n", "2 nodes in state down: Error 1 (n1, n2)"),
    ("n1|down$|Error 1\nn2|down|Error 2\n", "2 nodes in state down: Error 1 (n1, n2)")])
def test_the_worst_node_decides(output, message):
    with mock.patch.object(base, "run_command", return_value=output):
        _, found = slurm.nodes()
    assert [(f.severity, f.message) for f in found] == [("critical", message)]


def test_a_planned_outage_does_not_hide_a_drained_node():
    with mock.patch.object(base, "run_command", return_value="n1|down$|x\nn2|drained|x\n"):
        assert [(f.severity, f.message) for f in slurm.nodes()[1]] == [("warning", "2 nodes in state drained: x (n1, n2)")]


def test_all_partitions_are_asked_for():
    with mock.patch.object(base, "run_command", return_value="") as run:
        slurm.nodes()
    assert "-a" in run.call_args[0][0]


# ── configuration ────────────────────────────────────────────────
@needs_agent
def test_a_text_instead_of_a_list_is_one_item(reporter, quiet, monkeypatch):
    _nodes(monkeypatch, "login1|down|Not responding\nn1|down|Not responding\nm1|drained|Management node: x\n")
    reporter.config["overwatch"] = {"scheduler": {"ignore_nodes": "login*", "ignore_reasons": "management node"},
                                    "command_paths": "/opt/example/bin", "hardware": {"ignore_ib_ports": "mlx5_1/1"}}
    events, inventory = reporter._scheduler()
    assert [e["message"] for e in events] == ["1 nodes in state down: Not responding (n1)"]
    assert sorted(n["uzel"] for n in inventory if n.get("ignorovany")) == ["login1", "m1"]
    reporter._enforce_profile()
    assert base._CONFIG_PATHS == ("/opt/example/bin",)


@needs_agent
@pytest.mark.parametrize("value,expected", [("5m", 300), (None, 300), ("60", 60), (120, 120)])
def test_a_bad_interval_does_not_stop_the_cycle(reporter, monkeypatch, value, expected):
    import sentinel_agent
    monkeypatch.setattr(sentinel_agent.SentinelAgent, "run_cycle", lambda self: [])
    monkeypatch.setattr(reporter, "_ai_under_root", lambda: [])
    runs = []
    monkeypatch.setattr(reporter, "_scheduler", lambda: (runs.append(1), ([], None))[1])
    reporter.config["overwatch"] = {"scheduler": {"interval": value}}
    reporter._enforce_profile()
    clock = [1.0]
    monkeypatch.setattr("overwatch.reporter.time.monotonic", lambda: clock[0])
    for step, count in ((0, 1), (expected - 1, 1), (1, 2)):
        clock[0] += step
        assert reporter.run_cycle() == [] and len(runs) == count


def test_config_problems_are_named():
    assert config.section_problems({}) == []
    assert config.section_problems({"command_paths": "/opt/slurm/bin", "scheduler": {"ignore_nodes": ["a*"], "enabled": None,
                                                                                      "interval": 300, "log": False}}) == []
    bad = config.section_problems({"scheduler": {"interval": "5m", "ignore_nodes": {"a": 1}, "enabled": "false"},
                                   "hardware": ["x"], "root_vpn": {"networks": 5}})
    assert len(bad) == 5 and any("scheduler.interval" in p for p in bad) and any("hardware" in p for p in bad)


@needs_agent
@pytest.mark.parametrize("interval,code", [("5m", 1), ("300", 0)])
def test_check_config_returns_an_error(tmp_path, monkeypatch, capsys, interval, code):
    path = tmp_path / "config.yaml"
    path.write_text("sentinel_api: {url: 'https://sentinel.example.org', token: x, hostname: srv1}\n"
                    "agent_core: {state_file: %s}\noverwatch: {scheduler: {interval: %s}}\n" % (tmp_path / "s.json", interval))
    monkeypatch.setattr(config, "CONFIG_PATH", str(path))
    monkeypatch.setenv("OVERWATCH_AGENT_DIR", AGENT_DIR)
    assert main.main(["--check-config"]) == code
    assert ("scheduler.interval" in capsys.readouterr().err) == bool(code)
