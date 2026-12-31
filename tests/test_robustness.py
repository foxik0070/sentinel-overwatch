"""One broken check must not cost the cycle, a broken or foreign config, the own unit, hidden processes, an unchanged
inventory, the command line."""
import io
import os
import sys
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import pytest

from overwatch import config
from overwatch import __main__ as cli
from test_priority_fixes import _report, _wire
from test_reporter import AGENT_DIR, reporter  # noqa: F401

needs_agent = pytest.mark.skipif(AGENT_DIR is None, reason="sentinel-agent code not available")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@needs_agent
@pytest.mark.parametrize("broken", ["_ai_under_root", "_scheduler"])
def test_a_broken_check_of_overwatch_does_not_lose_the_cycle(reporter, monkeypatch, capsys, broken):
    agent_class = type(reporter).__mro__[1]
    monkeypatch.setattr(agent_class, "run_cycle", lambda self: [{"plugin": "agent_x"}])
    monkeypatch.setattr(reporter, "_ai_under_root", lambda: [])
    monkeypatch.setattr(reporter, "_scheduler", lambda: ([], None))
    monkeypatch.setattr(reporter, broken, mock.Mock(side_effect=RuntimeError("boom")))
    assert reporter.run_cycle() == [{"plugin": "agent_x"}]
    assert "boom" in capsys.readouterr().out


@needs_agent
def test_the_restart_count_is_read_from_its_own_unit(reporter):
    from checks import selfprotect
    assert selfprotect.UNIT == "sentinel-overwatch.service"


@needs_agent
def test_hidden_processes_do_not_close_ai_under_root(reporter, monkeypatch):
    from overwatch import reporter as rep
    monkeypatch.setattr(reporter, "_scan_proc",
                        lambda: [{"pid": 1, "user": "root", "tool": "agent-x", "category": "agent"}])
    monkeypatch.setattr(reporter, "_who_and_from", lambda pid: ("bob", ""))
    assert reporter._ai_under_root()[0]["status"] == "CRITICAL"
    monkeypatch.setattr(reporter, "_scan_proc", lambda: [])
    monkeypatch.setattr(rep, "processes_hidden", lambda: True)
    assert reporter._ai_under_root() == []
    monkeypatch.setattr(rep, "processes_hidden", lambda: False)
    assert reporter._ai_under_root()[0]["status"] == "OK"


@needs_agent
def test_processes_are_hidden_only_when_the_root_helper_does_not_answer(reporter, monkeypatch):
    procfs = pytest.importorskip("checks.procfs")
    from overwatch import reporter as rep
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(procfs, "table", lambda timeout=60: {})
    for restricted, answered, hidden in ((False, False, False), (True, True, False), (True, False, True)):
        monkeypatch.setattr(procfs, "restricted", lambda: restricted)
        monkeypatch.setattr(procfs, "answered", lambda: answered)
        assert rep.processes_hidden() is hidden


@needs_agent
def test_an_unchanged_inventory_is_sent_once_an_hour(reporter, monkeypatch):
    calls = _wire(reporter, monkeypatch, {"status": "success", "inventory": {"written": 1}})
    clock = [1000.0]
    monkeypatch.setattr("overwatch.reporter.time.monotonic", lambda: clock[0])

    def carried():
        _report(reporter)
        return b"overwatch_inventory" in calls[-1][1]["data"]
    assert carried()
    assert not carried()
    clock[0] += 3600
    assert carried()


@needs_agent
def test_a_change_that_is_taken_back_before_it_left_is_not_sent(reporter, monkeypatch):
    _wire(reporter, monkeypatch, {"status": "success", "inventory": {"written": 1}})
    _report(reporter)
    reporter._send_inventory([{"uzel": "n2"}])
    reporter._send_inventory([{"uzel": "n1"}])
    assert reporter._inventory is None


def _config(tmp_path, text):
    p = tmp_path / "config.yaml"
    p.write_text(text)
    p.chmod(0o600)
    return str(p)


def _main(path, monkeypatch, *args):
    monkeypatch.setattr(config, "CONFIG_PATH", path)
    monkeypatch.setenv("OVERWATCH_AGENT_DIR", AGENT_DIR or "")
    err = io.StringIO()
    with redirect_stderr(err), redirect_stdout(err):      # the agent says it on stdout
        code = cli.main(list(args))
    return code, err.getvalue()


@needs_agent
def test_a_broken_config_is_named_without_its_content(tmp_path, monkeypatch):
    path = _config(tmp_path, 'sentinel_api:\n  token: "top~secret\n  url: x\n')
    code, err = _main(path, monkeypatch)
    assert code == 78 and "line" in err and path in err and "top~secret" not in err
    with open(os.path.join(ROOT, "service", "sentinel-overwatch.service")) as f:
        assert "RestartPreventExitStatus=78" in f.read()


def test_a_missing_config_and_an_unknown_mode(tmp_path, monkeypatch):
    assert _main(str(tmp_path / "none.yaml"), monkeypatch)[0] == 2
    assert _main(_config(tmp_path, "rezim: server\n"), monkeypatch)[0] == 2


@needs_agent
def test_check_config_returns_a_code(tmp_path, monkeypatch, capsys):
    base = ("sentinel_api:\n  url: https://sentinel.example.org\n  token: a~b\n"
            "agent_core:\n  state_file: %s\noverwatch:\n  ai_root: %%s\n" % (tmp_path / "state.json"))
    assert _main(_config(tmp_path, base % "true"), monkeypatch, "--check-config")[0] == 0
    code, err = _main(_config(tmp_path, base % "maybe"), monkeypatch, "--check-config")
    assert code == 1 and "ai_root" in err


@needs_agent
def test_once_is_described_as_what_it_does(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    assert "nothing is sent" in " ".join(capsys.readouterr().out.split())


@pytest.mark.parametrize("uid,mode,expected", [(0, 0o600, []), (0, 0o640, []), (1000, 0o600, ["owned"]),
                                               (0, 0o660, ["group"])])
def test_who_may_change_the_config(tmp_path, uid, mode, expected):
    path = _config(tmp_path, "a: 1\n")
    st = list(os.stat(path))
    st[0], st[4] = (st[0] & ~0o777) | mode, uid
    with mock.patch.object(config.os, "stat", return_value=os.stat_result(st)):
        found = config.config_permission_warnings(path)
    assert len(found) == len(expected) and all(word in text for word, text in zip(expected, found))
