"""--doctor (colours, JSON, fix commands), --dry-run table, --test-send, --explain, --check-config as root, the log in
the journal, and the unit file."""
import io
import json
import logging
import os
import re
import shutil
import subprocess
from unittest import mock

import pytest

from overwatch import __main__, config, doctor
from overwatch.explain import explain
from test_checks_p2 import _nodes, cycle, make_reporter, needs_agent, world  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UNIT = os.path.join(ROOT, "service", "sentinel-overwatch.service")

RESULTS = [("OK", "config", "valid"), ("WARN", "group systemd-journal", "x is not in it"),
           ("FAIL", "config permissions", "readable"), ("WARN", "route 2 clock", "90 s off")]


def _lines(**kw):
    lines = []
    code = doctor.report(RESULTS, "/etc/sentinel-overwatch/config.yaml", out=lines.append, **kw)
    return code, lines


def test_the_doctor_says_how_to_fix_each_problem():
    code, lines = _lines()
    text = "\n".join(lines)
    assert code == 1 and "\033[" not in text and "1 OK" not in text
    assert "usermod -aG systemd-journal sentinel-overwatch" in text
    assert "chmod 640 /etc/sentinel-overwatch/config.yaml" in text and "timedatectl" in text
    assert text.count("fix: ") == 3
    for name in ("config", "settings", "server address", "signing", "routes", "certificate pin", "connection",
                 "account", "state directory", "last report", "sinfo", "controller log", "root helper", "other"):
        assert doctor.fix(name, "detail", "/etc/x.yaml")


def test_the_doctor_on_a_terminal_has_colours_and_counts():
    text = "\n".join(_lines(color=True)[1])
    assert "\033[31m[FAIL]\033[0m" in text and "1 OK, 2 WARN, 1 FAIL" in text


def test_the_doctor_as_json():
    code, lines = _lines(as_json=True, color=True)
    data = json.loads(lines[-1])
    assert code == 1 and len(lines) == 1 and data["ok"] is False
    assert "fix" not in data["results"][0] and data["results"][1]["fix"].startswith("usermod")


def test_the_doctor_tells_the_last_accepted_report(tmp_path):
    state = tmp_path / "state.json"
    cfg = {"agent_core": {"state_file": str(state)}}
    assert doctor.last_report(cfg)[0][0] == "WARN"
    state.write_text(json.dumps({"reported_states": {"overwatch:state": json.dumps({"last_sent": 0})}}))
    assert "no report" in doctor.last_report(cfg)[0][2]
    import time
    state.write_text(json.dumps({"reported_states": {"overwatch:state": json.dumps({"last_sent": time.time()})}}))
    assert doctor.last_report(cfg)[0][0] == "OK"


def test_every_kind_of_finding_has_an_explanation():
    keys = ["slurm:uzly:bad-disk", "slurm:unreachable", "slurm:slurmctld", "slurm:slurmctld:backup",
            "slurm:slurmctld:primary", "slurm:partition:gpu", "slurm:queue:pending-reqnodenotavail",
            "slurm:queue:pending-launch-failed", "slurm:queue:completing", "slurm:state:space",
            "slurm:state:readonly", "slurm:state:clock", "slurm:ulohy:kill-task-failed", "ib:vse-mimo",
            "ib:port:mlx5_0:1", "system:sssd", "system:unit:munge", "mount:/shared",
            "server:certificate:sentinel.example.org", "check:job log", "overwatch_ai_root:processes",
            "overwatch_slurm_uzly_bad_disk:scheduler"]
    for key in keys:
        assert "What to do" in explain(key), key
    assert explain("slurm:slurmctld:backup") != explain("slurm:slurmctld")
    assert explain("nothing:like:this") == ""


def test_explain_needs_no_config(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(config, "CONFIG_PATH", str(tmp_path / "none"))
    assert __main__.main(["--explain", "system:sssd"]) == 0
    assert "sssd" in capsys.readouterr().out
    assert __main__.main(["--explain", "zzz"]) == 1


@needs_agent
def test_a_dry_run_shows_a_table_of_findings_first(world, tmp_path, capsys, monkeypatch):  # noqa: F811
    r = make_reporter(world, tmp_path)
    _nodes(world)
    r.dry = True
    agent_class = type(r).__mro__[1]
    monkeypatch.setattr(agent_class, "run_cycle", lambda self: [])
    monkeypatch.setattr(r, "_ai_under_root", lambda: [])
    r.run_cycle()
    out = capsys.readouterr().out
    assert re.search(r"severity +key +text", out)
    assert re.search(r"(high|medium) +overwatch_slurm_uzly_bad_disk:scheduler +1 node in state drained", out)


@needs_agent
def test_test_send_keeps_the_open_findings_and_saves_nothing(world, tmp_path, monkeypatch):  # noqa: F811
    r = make_reporter(world, tmp_path)
    _nodes(world)
    cycle(r)
    saved = (tmp_path / "state.json").read_text()
    agent_class = type(r).__mro__[1]
    sent = []

    def push(self, events):
        sent.extend(events)
        self._save_state()
        return False
    monkeypatch.setattr(agent_class, "push_to_sentinel", push)
    del r.push_to_sentinel
    r.pending_events = [{"x": 1}]
    assert __main__._test_send(r) == 1
    assert [e["plugin"] for e in sent] == ["overwatch_slurm_uzly_bad_disk"] and "since" not in sent[0]
    assert (tmp_path / "state.json").read_text() == saved


def test_test_send_runs_as_the_service_user(monkeypatch):
    account = mock.Mock(pw_uid=990, pw_gid=991)
    monkeypatch.setattr(__main__.pwd, "getpwnam", lambda name: account)
    done = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    for name in ("initgroups", "setgid", "setuid"):
        monkeypatch.setattr(os, name, lambda *a, n=name: done.append(n))
    assert __main__._become_service_user() and done == ["initgroups", "setgid", "setuid"]
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert not __main__._become_service_user()


def test_root_checks_the_files_as_the_service_user(tmp_path, monkeypatch):
    if os.geteuid() != 0:
        pytest.skip("this environment cannot raise a capability")
    closed = tmp_path / "closed.yaml"
    closed.write_text("x")
    closed.chmod(0o600)
    asked = {}

    def run(argv, **kw):
        asked.update(kw)
        return mock.Mock(stdout=str(closed) + "\n")
    account = mock.Mock(pw_uid=65534, pw_gid=65534)
    monkeypatch.setattr(config.pwd, "getpwnam", lambda name: account)
    monkeypatch.setattr(os, "getgrouplist", lambda *a: [65534])
    assert config.unreadable_for_service([str(closed)], run=run) == [str(closed)]
    assert asked["user"] == 65534 and asked["extra_groups"] == [65534]


@needs_agent
def test_check_config_by_root_is_not_green_when_the_service_cannot_read(world, tmp_path, monkeypatch, capsys):  # noqa
    make_reporter(world, tmp_path)
    path = tmp_path / "config.yaml"
    path.chmod(0o600)
    monkeypatch.setattr(config, "CONFIG_PATH", str(path))
    monkeypatch.setenv("OVERWATCH_AGENT_DIR", os.environ.get("OVERWATCH_AGENT_DIR")
                       or os.environ.get("SENTINEL_AGENT_DIR") or "")
    monkeypatch.setattr(config, "unreadable_for_service", lambda files: list(files))
    assert __main__.main(["--check-config"]) == 1
    assert "cannot be read by user sentinel-overwatch" in capsys.readouterr().err


def test_the_journal_gets_priorities(monkeypatch):
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(__main__._JournalFormatter("%(message)s"))
    logger = logging.getLogger("test-journal")
    logger.addHandler(handler)
    logger.propagate = False
    logger.error("boom")
    logger.warning("careful")
    assert stream.getvalue() == "<3>overwatch: boom\n<4>overwatch: careful\n"


def test_overwatch_itself_logs_and_does_not_print_problems():
    with open(os.path.join(ROOT, "overwatch", "reporter.py")) as f:
        source = f.read()
    assert '"[!]' not in source and '"[-]' not in source


def test_unit_passes_systemd_analyze():
    tool = shutil.which("systemd-analyze")
    if not tool:
        pytest.skip("systemd-analyze is not installed")
    verify = subprocess.run([tool, "verify", UNIT], capture_output=True, text=True, timeout=60)
    assert "sentinel-overwatch.service:" not in verify.stderr, verify.stderr
    version = subprocess.run([tool, "--version"], capture_output=True, text=True, timeout=30).stdout.split()[1]
    if int(version.split(".")[0]) >= 250:       # --offline; the exposure level times ten must not grow over this
        score = subprocess.run([tool, "security", "--offline=true", "--threshold=50", UNIT], capture_output=True,
                               text=True, timeout=60)
        assert score.returncode == 0, score.stdout[-2000:]


def test_the_unit_says_why_other_processes_are_not_hidden():
    with open(UNIT) as f:
        unit = f.read()
    assert "ProtectProc" in unit and "ProcSubset" in unit
    assert not re.search(r"^(ProtectProc|ProcSubset)=", unit, re.M)


def test_the_readme_and_the_example_cover_the_settings():
    with open(os.path.join(ROOT, "README.md")) as f:
        readme = f.read()
    with open(os.path.join(ROOT, "config.example.yaml")) as f:
        example = f.read()
    for section, keys in config.KNOWN_KEYS.items():
        for key in keys:
            assert key in readme and key in example, (section, key)
    for text in ("## Troubleshooting", "IPAddressAllow=", "planned maintenance", "--test-send", "--explain"):
        assert text in readme, text
    import yaml
    assert config.section_problems(yaml.safe_load(example)["overwatch"]) == []


def test_ci_runs_the_oldest_and_newest_python_and_both_agents():
    import yaml
    with open(os.path.join(ROOT, ".gitea", "workflows", "check.yml")) as f:
        text = f.read()
    job = next(iter(yaml.safe_load(text)["jobs"].values()))
    assert job["strategy"]["matrix"]["python"][0] == "3.9" and len(job["strategy"]["matrix"]["python"]) == 2
    assert "SENTINEL_AGENT_DEV_REPO" in text
