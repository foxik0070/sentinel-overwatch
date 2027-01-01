"""Whatever is written in the `overwatch` section, the start and --check-config go through and say what is wrong.
A config that cannot be read ends with one sentence and the code the unit does not restart on."""
import builtins

import pytest

from overwatch import __main__, config
from test_reporter import AGENT_DIR

needs_agent = pytest.mark.skipif(AGENT_DIR is None, reason="sentinel-agent code not available")

PATHS = ["", "scheduler", "hardware", "root_vpn", "ai_root", "command_paths", "scheduler.enabled",
         "scheduler.interval", "scheduler.log", "scheduler.units", "scheduler.ignore_nodes",
         "scheduler.critical_percent", "hardware.infiniband", "hardware.ignore_ib_ports", "root_vpn.networks"]
VALUES = [True, False, 5, "text"]


def _ow(path, value):
    if not path:
        return value
    for key in reversed(path.split(".")):
        value = {key: value}
    return value


def _load(tmp_path, ow):
    import yaml
    from overwatch import reporter
    cfg = tmp_path / "config.yaml"
    cfg.write_text(yaml.safe_dump({"sentinel_api": {"url": "https://sentinel.example.org", "token": "t~1" * 12},
                                   "agent_core": {"state_file": str(tmp_path / "state.json")},
                                   "overwatch": ow}))
    return str(cfg), reporter.load_reporter_class(str(cfg), AGENT_DIR)


@needs_agent
@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("value", VALUES)
def test_no_value_stops_the_start_or_the_check(tmp_path, path, value):
    _cfg, cls = _load(tmp_path, _ow(path, value))
    r = cls()
    assert r._scheduler_interval > 0
    ow = r.config.get("overwatch")
    config.section_problems(ow)
    config.deployment_problems(r.config, lambda name: None)


@pytest.mark.parametrize("value,enabled", [(False, False), (True, True), ({"enabled": False}, False),
                                           (None, True), ("text", True)])
def test_the_scheduler_switch(value, enabled):
    assert config.section({"scheduler": value}, "scheduler").get("enabled", True) is enabled
    problems = config.section_problems({"scheduler": value})
    assert bool(problems) == (value == "text")


@needs_agent
def test_scheduler_false_asks_the_scheduler_nothing(tmp_path, monkeypatch):
    from overwatch.checks import base, slurm, system
    asked = []
    monkeypatch.setattr(slurm, "nodes", lambda *a, **k: asked.append("nodes") or ([], []))
    monkeypatch.setattr(system, "daemon", lambda name: asked.append(name) or [])
    monkeypatch.setattr(system, "sssd", lambda: [])
    monkeypatch.setattr(base, "run_command", lambda argv: "")
    _cfg, cls = _load(tmp_path, {"scheduler": False, "hardware": {"infiniband": False}})
    r = cls()
    events, inventory = r._scheduler()
    assert asked == [] and inventory is None and events == []


def test_an_unreadable_config_ends_with_one_sentence_and_78(tmp_path, monkeypatch, capsys):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("sentinel_api: {}\n")
    monkeypatch.setattr(config, "CONFIG_PATH", str(cfg))
    real = builtins.open

    def closed(path, *a, **k):
        if str(path) == str(cfg):
            raise PermissionError(13, "Permission denied")
        return real(path, *a, **k)
    monkeypatch.setattr(builtins, "open", closed)
    for argv in ([], ["--check-config"]):
        assert __main__.main(argv) == 78
        err = [line for line in capsys.readouterr().err.splitlines() if "cannot be read" in line]
        assert len(err) == 1 and "sentinel-overwatch" in err[0] and str(cfg) in err[0]


def test_a_missing_config_is_still_said_as_missing(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(config, "CONFIG_PATH", str(tmp_path / "none.yaml"))
    assert __main__.main([]) == 2
    assert "is missing" in capsys.readouterr().err
