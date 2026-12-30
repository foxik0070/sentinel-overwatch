"""Local reporter on top of the sentinel-agent code.

Uses the real agent code: OVERWATCH_AGENT_DIR, else a sibling checkout
(../sentinel-agent), else the installed package in /opt/sentinel-agent.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _agent_dir():
    for d in (os.environ.get("OVERWATCH_AGENT_DIR"),
              os.path.join(os.path.dirname(ROOT), "sentinel-agent"),
              "/opt/sentinel-agent"):
        if d and os.path.isfile(os.path.join(d, "sentinel_agent.py")):
            return d
    return None


AGENT_DIR = _agent_dir()
pytestmark = pytest.mark.skipif(AGENT_DIR is None, reason="sentinel-agent code not available")


@pytest.fixture
def reporter(tmp_path, monkeypatch):
    from overwatch import reporter as rep
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        "sentinel_api:\n  url: https://sentinel.example.com\n  token: shared-token\n"
        "  hostname: srv1\n"
        "agent_core:\n  state_file: %s\n"
        "checks:\n  ai:\n    monitor_sessions: true\n"
        "overwatch:\n  scheduler:\n    interval: 300\n" % (tmp_path / "state.json"))
    cls = rep.load_reporter_class(str(cfg), AGENT_DIR)
    r = cls()
    return r


def test_who_and_from_uses_the_shim_when_available(reporter, monkeypatch):
    import types
    import sys as _sys
    fake = types.ModuleType("privileged_shim")
    fake.who_and_from = lambda pid: ("bob", "10.0.0.9")
    monkeypatch.setitem(_sys.modules, "privileged_shim", fake)
    assert reporter._who_and_from(123) == ("bob", "10.0.0.9")


def test_who_and_from_falls_back_without_the_shim(reporter, monkeypatch):
    import sys as _sys
    monkeypatch.setitem(_sys.modules, "privileged_shim", None)   # import raises ImportError
    who, src = reporter._who_and_from(os.getpid())
    assert isinstance(who, str) and isinstance(src, str)         # our own process: readable directly either way


def test_kind_and_version(reporter):
    from overwatch import __version__
    assert reporter.kind == "overwatch"
    assert reporter.agent_version == __version__


def test_responses_are_disabled_in_code(reporter):
    from checks import response
    plan = {"steps": [{"action": "kill", "pid": 1}]}
    assert response.apply_plan(plan, {"mode": "enforce"})["executed"] is False
    assert response.apply_ai_plan(plan, {"mode": "enforce"})["executed"] is False


def test_user_ai_sessions_not_inventoried(reporter):
    assert reporter.config["checks"]["ai"]["monitor_sessions"] is False
    assert reporter.check_ai_sessions() == []


def test_reload_keeps_profile(reporter):
    reporter._reload_config(None, None)
    assert reporter.config["checks"]["ai"]["monitor_sessions"] is False


def _procs(monkeypatch, reporter, procs):
    monkeypatch.setattr(reporter, "_scan_proc", lambda: procs)
    monkeypatch.setattr(reporter, "_who_and_from", staticmethod(lambda pid: ("alice", "10.0.0.5")))


def test_ai_agent_as_root_is_critical(reporter, monkeypatch):
    _procs(monkeypatch, reporter, [{"pid": 10, "user": "root", "category": "cli", "tool": "claude"}])
    ev = reporter._ai_under_root()
    assert ev and ev[0]["status"] == "CRITICAL" and ev[0]["severity"] == "critical"
    assert "claude (started by alice from 10.0.0.5)" in ev[0]["message"]


def test_local_runtime_as_root_is_fine(reporter, monkeypatch):
    _procs(monkeypatch, reporter, [{"pid": 11, "user": "root", "category": "runtime", "tool": "ollama"},
                                   {"pid": 12, "user": "bob", "category": "cli", "tool": "claude"}])
    assert reporter._ai_under_root() == []


def test_ai_root_resolves(reporter, monkeypatch):
    _procs(monkeypatch, reporter, [{"pid": 10, "user": "root", "category": "cli", "tool": "claude"}])
    reporter._ai_under_root()
    _procs(monkeypatch, reporter, [])
    ev = reporter._ai_under_root()
    assert ev and ev[0]["status"] == "OK"


class _F:
    def __init__(self, key, sev, msg):
        self.key, self.severity, self.message = key, sev, msg


def test_scheduler_findings_and_closing(reporter, monkeypatch):
    from overwatch.checks import slurm, system
    monkeypatch.setattr(slurm, "nodes", lambda ign=(), nodes=(): ([{"uzel": "n1"}], [_F("node:n1", "warning", "n1 down")]))
    monkeypatch.setattr(slurm, "slurmctld", lambda: [])
    monkeypatch.setattr(slurm, "job_errors", lambda path: [])
    monkeypatch.setattr(system, "infiniband", lambda ign=(): [])
    monkeypatch.setattr(system, "sssd", lambda: [])
    ev, inv = reporter._scheduler()
    assert inv == [{"uzel": "n1"}]
    assert [(e["plugin"], e["status"]) for e in ev] == [("overwatch_node_n1", "WARNING")]
    # The open finding is persisted as an active issue; once gone it is closed,
    # also after a restart (read from active_issues, not from memory).
    reporter.active_issues = {"overwatch_node_n1:scheduler": ev[0]}
    monkeypatch.setattr(slurm, "nodes", lambda ign=(), nodes=(): ([{"uzel": "n1"}], []))
    ev, _ = reporter._scheduler()
    assert [(e["plugin"], e["status"]) for e in ev] == [("overwatch_node_n1", "OK")]


def test_no_scheduler_on_host(reporter, monkeypatch):
    from overwatch.checks import base, slurm, system
    def missing(ign=(), nodes=()):
        raise base.CommandMissing("sinfo")
    monkeypatch.setattr(slurm, "nodes", missing)
    monkeypatch.setattr(system, "infiniband", lambda ign=(): [])
    monkeypatch.setattr(system, "sssd", lambda: [])
    assert reporter._scheduler() == ([], None)


def test_dry_run_sends_no_inventory(reporter, monkeypatch):
    import requests
    sent = []
    monkeypatch.setattr(requests, "post", lambda *a, **k: sent.append(a))
    reporter.dry = True
    reporter._send_inventory([{"uzel": "n1"}])
    assert sent == []


def test_inventory_uses_the_pinned_session_and_follows_no_redirect(reporter, monkeypatch, capsys):
    calls = []

    class Redirect:
        status_code = 307

    def post(url, **kw):
        calls.append(kw)
        return Redirect()
    monkeypatch.setattr(reporter.session, "post", post)
    import requests
    monkeypatch.setattr(requests, "post", lambda *a, **k: pytest.fail("a request outside the pinned session"))
    reporter.dry = False
    reporter._send_inventory_separately({"cluster": "c", "uzly": [{"uzel": "n1"}]})
    assert len(calls) == 1 and calls[0]["allow_redirects"] is False
    assert calls[0]["headers"]["X-Overwatch-Token"] == reporter.token
    assert "307" in capsys.readouterr().out


def test_payload_carries_kind(reporter, monkeypatch):
    import requests
    seen = {}

    class R:
        status_code = 200
        def json(self):
            return {}
        def raise_for_status(self):
            pass
    import json as _json

    def post(url, json=None, data=None, **k):
        # the agent sends the exact bytes it signs (data=), older code sent json=
        seen.update(json or (_json.loads(data) if data else {}))
        return R()
    monkeypatch.setattr(requests, "post", post)
    monkeypatch.setattr(requests.Session, "post", lambda self, url, json=None, data=None, **k: post(url, json=json, data=data))
    reporter.push_to_sentinel([])
    assert seen.get("kind") == "overwatch"


def _root_sessions(monkeypatch, reporter, ips, names):
    import sentinel_agent as sa
    monkeypatch.setattr(sa.SentinelAgent, "check_security_metrics", lambda self: [
        {"plugin": "agent_security_root_monitor", "target": "root_users", "status": "WARNING",
         "message": "x", "sessions": [{"tty": "pts/1", "ip": ip, "since": ""} for ip in ips]}])
    monkeypatch.setattr(reporter, "_describe_address", lambda ip: names.get(ip, "%s (no PTR)" % ip))


def test_a_vpn_looking_name_alone_does_not_lower_the_severity(reporter, monkeypatch):
    # whoever owns an address names it as they like: without a configured pattern a "vpn-" name means nothing
    _root_sessions(monkeypatch, reporter, ["203.0.113.7"], {"203.0.113.7": "203.0.113.7 (vpn-x.attacker.example.net)"})
    assert reporter.check_security_metrics()[0]["severity"] == "critical"


def test_root_from_vpn_is_warning(reporter, monkeypatch):
    reporter.config["overwatch"]["root_vpn"] = {"ptr_patterns": ["vpn-*.example.com"]}
    _root_sessions(monkeypatch, reporter, ["10.1.0.7"], {"10.1.0.7": "10.1.0.7 (vpn-alice.example.com)"})
    assert reporter.check_security_metrics()[0]["severity"] == "medium"


def test_root_from_inside_is_critical(reporter, monkeypatch):
    reporter.config["overwatch"]["root_vpn"] = {"ptr_patterns": ["vpn-*.example.com"]}
    _root_sessions(monkeypatch, reporter, ["10.1.0.7", "10.2.0.9"],
                   {"10.1.0.7": "10.1.0.7 (vpn-alice.example.com)"})
    assert reporter.check_security_metrics()[0]["severity"] == "critical"


def test_root_ptr_mismatch_is_not_vpn(reporter, monkeypatch):
    reporter.config["overwatch"]["root_vpn"] = {"ptr_patterns": ["vpn-*.example.com"]}
    _root_sessions(monkeypatch, reporter, ["10.1.0.7"],
                   {"10.1.0.7": "10.1.0.7 (vpn-alice.example.com, PTR mismatch)"})
    assert reporter.check_security_metrics()[0]["severity"] == "critical"


def test_root_vpn_network(reporter, monkeypatch):
    reporter.config["overwatch"]["root_vpn"] = {"networks": ["10.1.0.0/16"]}
    _root_sessions(monkeypatch, reporter, ["10.1.0.7"], {})
    assert reporter.check_security_metrics()[0]["severity"] == "medium"


def test_reaffirmation_reevaluates_root_severity(reporter, monkeypatch):
    reporter.active_issues = {"agent_security_root_monitor:root_users": {
        "plugin": "agent_security_root_monitor", "target": "root_users", "status": "WARNING",
        "message": "x", "severity": "critical", "sessions": [{"ip": "10.1.0.7"}]}}
    reporter.config["overwatch"]["root_vpn"] = {"networks": ["10.1.0.0/16"]}
    reporter.config["checks"]["security"] = {"monitor_root_logins": True}
    sent = []
    monkeypatch.setattr(reporter, "push_to_sentinel", lambda ev: sent.extend(ev))
    monkeypatch.setattr(reporter, "_save_state", lambda: None)
    reporter._apply_and_push([])
    root = [e for e in sent if e["plugin"] == "agent_security_root_monitor"]
    assert root and root[0]["severity"] == "medium"


def _api(reporter, **kw):
    reporter.config["sentinel_api"] = dict(kw)


def test_weak_transport_is_warned_about(reporter, capsys):
    capsys.readouterr()
    _api(reporter, url="http://192.0.2.10:5050", verify_tls=False)
    reporter._warn_transport()
    out = capsys.readouterr().out
    assert "plain http" in out and "verify_tls is off" in out


def test_good_transport_is_quiet(reporter, capsys):
    capsys.readouterr()
    _api(reporter, url="https://sentinel.example.org")
    reporter._warn_transport()
    _api(reporter, url="https://sentinel.example.org", verify_tls=False, ca_bundle="/etc/ssl/private-ca.pem")
    reporter._warn_transport()
    assert capsys.readouterr().out == ""
