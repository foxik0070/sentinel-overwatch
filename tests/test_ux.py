"""--check-config on the deployment, unknown keys, --doctor, scheduler daemons, limits for drained nodes and an
inventory that cannot be sent."""
import os
import time
from unittest import mock

import pytest

from overwatch import __main__, config, doctor
from overwatch.checks import base, slurm, system
from test_reporter import AGENT_DIR, reporter  # noqa: F401

needs_agent = pytest.mark.skipif(AGENT_DIR is None, reason="sentinel-agent code not available")


def _cfg(tmp_path, **api):
    return {"sentinel_api": dict({"url": "https://sentinel.example.org", "token": "CHANGE_ME"}, **api),
            "agent_core": {"state_file": str(tmp_path / "state.json")}}


def test_the_placeholder_token_is_a_problem_until_an_own_token_exists(tmp_path):
    cfg = _cfg(tmp_path)
    assert any("token" in p for p in config.deployment_problems(cfg)[0])
    (tmp_path / "agent_token").write_text("abc")
    assert config.deployment_problems(cfg) == ([], [])


def test_plain_http_missing_log_command_and_unknown_keys_are_said(tmp_path):
    cfg = _cfg(tmp_path, url="http://sentinel.example.org", token="t~1")
    cfg["overwatch"] = {"scheduler": {"log": str(tmp_path / "none.log"), "ignore_node": ["a"]}, "ai_rot": True}
    problems, warnings = config.deployment_problems(cfg, lambda name: None)
    assert problems == []
    text = " | ".join(warnings)
    for part in ("plain http", "none.log", "sinfo", "overwatch.scheduler.ignore_node", "overwatch.ai_rot"):
        assert part in text
    assert "t~1" not in text


def test_a_daemon_is_reported_only_where_it_should_run(monkeypatch):
    def show(load, file_state, active):
        monkeypatch.setattr(base, "run_command",
                            lambda argv: "LoadState=%s\nUnitFileState=%s\nActiveState=%s\n" % (load, file_state, active))
        return [f.key for f in system.daemon("munge")]
    assert show("not-found", "", "inactive") == []
    assert show("loaded", "disabled", "inactive") == []
    assert show("loaded", "enabled", "active") == []
    assert show("loaded", "enabled", "inactive") == ["system:unit:munge"]
    assert show("loaded", "disabled", "failed") == ["system:unit:munge"]


SINFO = ["n1|drained|%s|bad disk", "n2|idle|Unknown|none", "n3|idle|Unknown|none", "n4|idle|Unknown|none"]


def test_limits_raise_a_finding_and_are_off_by_default(monkeypatch):
    old = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() - 7200))
    asked = []

    def sinfo(argv):
        asked.append(argv[-1])
        if "%H" in argv[-1]:
            return "\n".join(SINFO) % old
        return "n1|drained|bad disk\nn2|idle|none\nn3|idle|none\nn4|idle|none"
    monkeypatch.setattr(base, "run_command", sinfo)
    assert slurm.nodes()[1][0].severity == "warning" and asked == ["%n|%T|%E"]
    assert slurm.nodes(critical_percent=20)[1][0].severity == "critical"
    assert slurm.nodes(critical_percent=30)[1][0].severity == "warning"
    assert slurm.nodes(critical_after_hours=1)[1][0].severity == "critical"
    found = slurm.nodes(critical_after_hours=3)[1][0]
    assert found.severity == "warning" and found.details["duvod"] == "bad disk"


@needs_agent
def test_three_failed_sends_of_the_inventory_become_a_finding(reporter, monkeypatch):  # noqa: F811
    monkeypatch.setattr(slurm, "nodes", lambda *a: ([{"uzel": "n1"}], []))
    monkeypatch.setattr(slurm, "slurmctld", lambda: [])
    monkeypatch.setattr(system, "daemon", lambda name: [])
    monkeypatch.setattr(system, "sssd", lambda: [])
    reporter.config["overwatch"] = {"scheduler": {"log": False}, "hardware": {"infiniband": False}}

    def post(url, **kw):
        raise OSError("refused")
    monkeypatch.setattr(reporter.session, "post", post)
    for _ in range(3):
        reporter._send_inventory_separately({"cluster": "c", "uzly": []})
    plugins = [e["plugin"] for e in reporter._scheduler()[0]]
    assert plugins == ["overwatch_check_node_inventory"]
    assert reporter._inventory is not None          # it goes with the next report
    reporter._inventory_taken({"cluster": "c", "uzly": []})
    assert reporter._scheduler()[0] == []


@needs_agent
def test_the_service_does_not_start_with_the_placeholder_token(tmp_path, monkeypatch, capsys):
    path = tmp_path / "config.yaml"
    path.write_text("sentinel_api:\n  url: https://sentinel.example.org\n  token: CHANGE_ME\n"
                    "agent_core:\n  state_file: %s\n" % (tmp_path / "state.json"))
    path.chmod(0o600)
    monkeypatch.setattr(config, "CONFIG_PATH", str(path))
    monkeypatch.setenv("OVERWATCH_AGENT_DIR", AGENT_DIR)
    assert __main__.main([]) == 78
    assert "CHANGE_ME" not in capsys.readouterr().out


@needs_agent
def test_doctor_names_the_problem_and_never_the_token(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("sentinel_api:\n  url: https://sentinel.invalid\n  token: s3cr~et-value\n"
                    "agent_core:\n  state_file: %s\noverwatch:\n  scheduler: {enabled: false}\n  typo: 1\n"
                    % (tmp_path / "state.json"))
    path.chmod(0o600)
    lines = []
    with mock.patch.object(doctor, "groups", return_value=[("WARN", "group x", "missing")]):
        code = doctor.run(str(path), AGENT_DIR, out=lines.append)
    text = "\n".join(lines)
    assert code == 1 and "connection" in text and "overwatch.typo" in text and "group x" in text
    assert "s3cr~et-value" not in text and "not root" not in text
