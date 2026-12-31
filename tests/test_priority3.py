"""Short intervals with --fast, commands in the verbose log, the worst state over partitions, harmless states, cleaned
texts from sinfo, --check-config --json, the age a controller log may have."""
import json
import logging
import os
import time
from unittest import mock

import pytest

from overwatch import config
from overwatch.checks import base, slurm
from test_reporter import AGENT_DIR, reporter  # noqa: F401
from test_robustness import _config, _main

needs_agent = pytest.mark.skipif(AGENT_DIR is None, reason="sentinel-agent code not available")


def _nodes(output):
    with mock.patch.object(base, "run_command", return_value=output):
        return slurm.nodes()


@pytest.mark.parametrize("output", ["n1|drained|x\nn1|down|x\n", "n1|down|x\nn1|drained|x\n",
                                    "n1|idle|\nn1|drained|x\nn1|down|x\n"])
def test_the_worst_state_of_the_partitions_wins(output):
    inventory, found = _nodes(output)
    assert inventory[0]["stav"] == "down" and [f.severity for f in found] == ["critical"]


def test_states_of_working_nodes_are_no_fault():
    assert _nodes("n1|blocked|\nn2|perfctrs|\nn3|future|\n")[1] == []


def test_a_reason_cannot_bring_control_characters_or_endless_text():
    inventory, found = _nodes("n1|drained|bad \x1b[31m disk\u202e" + "a" * 1000 + "\n")
    assert len(inventory[0]["duvod"]) <= 200
    assert all(c.isprintable() for c in found[0].message)
    assert found[0].message.startswith("1 node in state drained: bad ")


def test_the_age_of_a_dead_log_is_configurable(tmp_path):
    log = tmp_path / "slurmctld.log"
    log.write_text("")
    old = time.time() - 5 * 86400
    os.utime(str(log), (old, old))
    with pytest.raises(base.SourceUnreadable):
        slurm.job_errors(str(log))
    assert slurm.job_errors(str(log), stale_days=7) == []
    assert config.unknown_keys({"scheduler": {"log_stale_days": 7}}) == []
    assert config.section_problems({"scheduler": {"log_stale_days": "week"}})


def test_commands_are_in_the_verbose_log(tmp_path, monkeypatch, caplog):
    fake = tmp_path / "sinfo"
    fake.write_text("#!/bin/sh\necho ok\n")
    fake.chmod(0o755)
    monkeypatch.setattr(base, "find_command", lambda name: str(fake))
    with caplog.at_level(logging.DEBUG, logger="overwatch"):
        base.run_command(["sinfo", "-h"])
    assert "%s -h: exit code 0" % fake in caplog.text


@needs_agent
def test_fast_mode_shortens_the_scheduler_interval(reporter):
    assert reporter._scheduler_interval == 300.0
    assert type(reporter)(fast_mode=True)._scheduler_interval == 30.0


@needs_agent
def test_a_dry_run_counts_the_inventory(reporter, capsys):
    reporter.dry = True
    reporter._send_inventory([{"uzel": "n1", "stav": "idle"}, {"uzel": "n2", "stav": "down"}])
    assert "node inventory: 2 nodes, 1 out of service (not sent)" in capsys.readouterr().out
    assert reporter._inventory is None


@needs_agent
@pytest.mark.parametrize("value,code", [("true", 0), ("maybe", 1)])
def test_check_config_as_json(tmp_path, monkeypatch, capsys, value, code):
    from overwatch import __main__ as main
    path = _config(tmp_path, "sentinel_api:\n  url: https://sentinel.example.com\n  token: t~1\nagent_core:\n"
                             "  state_file: %s\noverwatch:\n  ai_root: %s\n" % (tmp_path / "state.json", value))
    monkeypatch.setattr(config, "CONFIG_PATH", str(path))
    assert main.main(["--check-config", "--json"]) == code
    result = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert result["ok"] is (code == 0) and bool(result["problems"]) is (code == 1)
