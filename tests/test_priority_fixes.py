"""Capabilities of commands, the inventory inside the signed report, a dry run that changes nothing, job errors within a
time window and node names in the finding."""
import json
import os
import subprocess
import sys
import time
from unittest import mock

import pytest

from overwatch.checks import base, slurm
from test_reporter import AGENT_DIR, reporter  # noqa: F401

needs_agent = pytest.mark.skipif(AGENT_DIR is None, reason="sentinel-agent code not available")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Raises CAP_DAC_READ_SEARCH into the ambient set, as the unit does, and runs a stand-in for sinfo through run_command.
AMBIENT = r"""
import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
head = (ctypes.c_uint32 * 2)(0x20080522, 0)
data = (ctypes.c_uint32 * 6)()
assert libc.capget(head, data) == 0
data[2] |= 1 << 2
assert libc.capset(head, data) == 0
if libc.prctl(47, 2, 2, 0, 0) != 0:
    sys.exit(77)
sys.path.insert(0, sys.argv[1])
from overwatch.checks import base
base.shutil.which = lambda name: None
base.set_paths([sys.argv[2]])
print(base.run_command(["sinfo"]).strip())
print(open("/proc/self/status").read().split("CapAmb:")[1].split()[0])
"""


def test_commands_get_no_ambient_capability(tmp_path):
    fake = tmp_path / "sinfo"
    fake.write_text("#!/bin/sh\ngrep CapAmb /proc/self/status\n")
    fake.chmod(0o755)
    p = subprocess.run([sys.executable, "-c", AMBIENT, ROOT, str(tmp_path)], capture_output=True, text=True)
    if p.returncode == 77 or "capset" in p.stderr:
        pytest.skip("this environment cannot raise a capability")
    assert p.returncode == 0, p.stderr
    child, parent = p.stdout.split("\n")[0].split()[1], p.stdout.split("\n")[1]
    assert int(child, 16) == 0
    assert int(parent, 16) == 1 << 2        # the reporter itself keeps reading the logs


class Answer:
    status_code = 200

    def __init__(self, data):
        self.data = data

    def json(self):
        return self.data

    def raise_for_status(self):
        pass

    def iter_content(self, n):
        return iter([json.dumps(self.data).encode()])


def _wire(reporter, monkeypatch, answer):
    """Records every request of the reporter's session."""
    calls = []

    def post(url, **kw):
        calls.append((url, kw))
        return Answer({"status": "success"} if url.endswith("/overwatch/ingest") else answer)
    monkeypatch.setattr(reporter.session, "post", post)
    reporter.dry = False
    return calls


def _report(reporter):
    reporter._send_inventory([{"uzel": "n1"}])
    reporter.push_to_sentinel([])


@needs_agent
@pytest.mark.parametrize("mode", ["auto", "only"])
def test_the_inventory_travels_inside_the_report(reporter, monkeypatch, mode):
    reporter.config["sentinel_api"]["sign_requests"] = mode
    calls = _wire(reporter, monkeypatch, {"status": "success", "inventory": {"written": 1}})
    _report(reporter)
    assert len(calls) == 1
    body = json.loads(calls[0][1]["data"])
    assert body["overwatch_inventory"] == {"cluster": "srv1", "uzly": [{"uzel": "n1"}]}
    assert "X-Overwatch-Token" not in calls[0][1]["headers"]
    assert reporter._inventory is None


@needs_agent
def test_an_old_server_gets_the_inventory_the_old_way(reporter, monkeypatch):
    calls = _wire(reporter, monkeypatch, {"status": "success"})
    _report(reporter)
    assert [u.split("/api/", 1)[1] for u, _ in calls] == ["v1/agent/ingest", "overwatch/ingest"]
    assert calls[1][1]["headers"]["X-Overwatch-Token"] == reporter.token
    assert calls[1][1]["allow_redirects"] is False


@needs_agent
def test_with_signing_only_the_token_never_leaves(reporter, monkeypatch, capsys):
    reporter.config["sentinel_api"]["sign_requests"] = "only"
    calls = _wire(reporter, monkeypatch, {"status": "success"})
    _report(reporter)
    _report(reporter)
    assert [u.split("/api/", 1)[1] for u, _ in calls] == ["v1/agent/ingest", "v1/agent/ingest"]
    for _url, kw in calls:
        assert reporter.token not in str(kw["headers"]) and reporter.token.encode() not in kw["data"]
    assert capsys.readouterr().out.count("node inventory not sent") == 1


@needs_agent
def test_an_inventory_not_taken_goes_with_the_next_report(reporter, monkeypatch):
    calls = _wire(reporter, monkeypatch, {"status": "pending_approval"})
    _report(reporter)
    assert len(calls) == 1 and reporter._inventory is not None


def _files(d):
    return {n: (d / n).read_text() for n in os.listdir(d) if (d / n).is_file()}


@needs_agent
def test_a_dry_run_changes_nothing_in_the_state_directory(reporter, monkeypatch, tmp_path):
    state = tmp_path / "state.json"
    (tmp_path / "auth_journal.cursor").write_text("old")
    seen = []

    def cycle():
        d = os.path.dirname(reporter.state_file)
        with open(os.path.join(d, "auth_journal.cursor")) as f:
            seen.append(f.read())              # the run starts where the service stands
        for name in ("auth_journal.cursor", "oom_journal.cursor"):
            with open(os.path.join(d, name), "w") as f:
                f.write("moved")
        reporter._save_state()
        return []
    monkeypatch.setattr(reporter, "run_cycle", cycle)
    before = _files(tmp_path)
    reporter.run_dry()
    assert seen == ["old"]
    assert _files(tmp_path) == before
    assert reporter.state_file == str(state)


def _log(tmp_path, *lines):
    log = tmp_path / "slurmctld.log"
    log.write_text("".join(line + "\n" for line in lines))
    return str(log)


def _stamp(age_s):
    return "[%s.123]" % time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() - age_s))


def test_old_job_errors_are_over(tmp_path):
    assert slurm.job_errors(_log(tmp_path, _stamp(3 * 86400) + " error: Kill task failed", _stamp(5) + " ok")) == []


def test_the_text_of_a_job_error_does_not_change_with_the_count(tmp_path):
    line = _stamp(60) + " error: Kill task failed"
    one = slurm.job_errors(_log(tmp_path, line))[0]
    two = slurm.job_errors(_log(tmp_path, _stamp(10 * 86400) + " Kill task failed", line, line))[0]
    assert one.message == two.message
    assert two.details["pocet"] == 2


def test_lines_without_a_known_time_still_count(tmp_path):
    assert slurm.job_errors(_log(tmp_path, "error: Kill task failed"))[0].details["pocet"] == 1


def test_the_finding_names_the_nodes():
    out = "".join("cn%02d|drained|NHC failed\n" % n for n in range(1, 21))
    with mock.patch.object(base, "run_command", return_value=out):
        message = slurm.nodes()[1][0].message
    assert "cn01, cn02, cn03, cn04, cn05" in message and "15 more" in message and "cn06" not in message
