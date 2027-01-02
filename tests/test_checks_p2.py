"""The checks of 2027.01.002, each against fake `sinfo`, `scontrol`, `squeue`, `systemctl` and `mountpoint` commands
in a directory: a whole cycle without replacing anything inside the checks."""
import json
import os
import ssl
import time
from unittest import mock

import pytest

from overwatch import config
from overwatch.checks import base, server, slurm, system
from test_reporter import AGENT_DIR

needs_agent = pytest.mark.skipif(AGENT_DIR is None, reason="sentinel-agent code not available")

SHIMS = {
    "sinfo": 'case "$*" in *"%R|%n"*) f=partitions;; *--summarize*) f=summary;; *) f=nodes;; esac',
    "scontrol": 'case "$1" in ping) f=ping;; *) f=config;; esac',
    "squeue": "f=queue",
    "systemctl": 'for a in "$@"; do last=$a; done; case "$1" in is-active) f=active_$last;; *) f=unit_$last;; esac',
    "mountpoint": 'f=mounted; [ -f "$D/$f" ] || exit 32',
}


def _stamp(seconds_ago=0):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() - seconds_ago))


class World:
    def __init__(self, root):
        self.root = root
        self.bin = root / "bin"
        self.bin.mkdir()
        for name, choose in SHIMS.items():
            path = self.bin / name
            path.write_text('#!/bin/sh\nD="%s"\n%s\n[ -f "$D/$f" ] && /bin/cat "$D/$f"\nexit 0\n' % (root, choose))
            path.chmod(0o755)
        self.healthy()

    def put(self, name, text):
        (self.root / name).write_text(text + "\n")

    def healthy(self):
        self.put("nodes", "n1|idle|none|Unknown\nn2|idle|none|Unknown")
        self.put("partitions", "work|n1\nwork|n2")
        self.put("summary", "work up")
        self.put("ping", "Slurmctld(primary) at ctl1 is UP\nSlurmctld(backup) at ctl2 is UP")
        self.put("config", "Configuration data as of %s" % _stamp())
        self.put("queue", "")
        self.put("unit_sssd", "LoadState=not-found")
        self.put("unit_munge", "LoadState=not-found")
        self.put("mounted", "")
        self.put("slurmctld.log", "")


@pytest.fixture
def world(tmp_path, monkeypatch):
    root = tmp_path / "world"
    root.mkdir()
    w = World(root)
    monkeypatch.setenv("PATH", "%s:/usr/bin:/bin" % w.bin)
    return w


def make_reporter(world, tmp_path, **overwatch):
    import yaml
    from overwatch import reporter
    ow = {"scheduler": {"log": str(world.root / "slurmctld.log"), "units": ["munge"]},
          "hardware": {"infiniband": False}, "mounts": ["/shared"]}
    for key, value in overwatch.items():
        if isinstance(value, dict):
            ow.setdefault(key, {}).update(value)
        else:
            ow[key] = value
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({"sentinel_api": {"url": "https://sentinel.example.org", "token": "t~1" * 12},
                                    "agent_core": {"state_file": str(tmp_path / "state.json")}, "overwatch": ow}))
    r = reporter.load_reporter_class(str(path), AGENT_DIR)()
    r.push_to_sentinel = lambda events: True
    return r


def cycle(r):
    events, _inventory = r._scheduler()
    r._apply_and_push(events)
    return {e["plugin"]: e["status"] for e in events}


def messages(r):
    return {e["plugin"]: e["message"] for e in r._scheduler()[0]}


# -- every kind of finding survives a restart between opening and closing ---------------------------------------------

def _nodes(w):
    w.put("nodes", "n1|drained|bad disk|2026-12-30T10:00:00\nn2|idle|none|Unknown")


def _job_log(w):
    w.put("slurmctld.log", "[%s.000] error: Kill task failed" % _stamp())


def _partition(w):
    w.put("nodes", "n1|idle|none|Unknown\nn2|down|broken|Unknown")
    w.put("partitions", "work|n1\ngpu|n2")


def _queue(w):
    w.put("queue", "7|PENDING|%s|N/A||ReqNodeNotAvail, UnavailableNodes:n2" % _stamp(7200))


def _clock(w):
    w.put("config", "Configuration data as of %s" % _stamp(900))


def _backup(w):
    w.put("ping", "Slurmctld(primary) at ctl1 is UP\nSlurmctld(backup) at ctl2 is DOWN")


def _unit(w):
    w.put("unit_munge", "LoadState=loaded\nUnitFileState=enabled\nActiveState=failed")


def _sssd(w):
    w.put("unit_sssd", "LoadState=loaded")
    w.put("active_sssd", "inactive")


def _mount(w):
    (w.root / "mounted").unlink()


def _unreachable(w):
    (w.bin / "sinfo.off").write_text((w.bin / "sinfo").read_text())
    (w.bin / "sinfo").write_text("#!/bin/sh\nexit 1\n")


def _mend(w):
    if (w.bin / "sinfo.off").exists():
        (w.bin / "sinfo").write_text((w.bin / "sinfo.off").read_text())
    w.healthy()


KINDS = [(_nodes, "overwatch_slurm_uzly_bad_disk"), (_job_log, "overwatch_slurm_ulohy_kill_task_failed"),
         (_partition, "overwatch_slurm_partition_gpu"), (_queue, "overwatch_slurm_queue_pending_reqnodenotavail"),
         (_clock, "overwatch_slurm_state_clock"), (_backup, "overwatch_slurm_slurmctld_backup"),
         (_unit, "overwatch_system_unit_munge"), (_sssd, "overwatch_system_sssd"), (_mount, "overwatch_mount_shared"),
         (_unreachable, "overwatch_slurm_unreachable")]


@needs_agent
@pytest.mark.parametrize("breaks,plugin", KINDS, ids=[k[1] for k in KINDS])
def test_a_finding_opened_before_a_restart_is_closed_after_it(world, tmp_path, breaks, plugin):
    first = make_reporter(world, tmp_path)
    breaks(world)
    cycle(first)
    assert cycle(first).get(plugin) in ("WARNING", "CRITICAL")
    again = make_reporter(world, tmp_path)
    assert cycle(again).get(plugin) in ("WARNING", "CRITICAL"), "a restart closed it while it lasts"
    _mend(world)
    assert "OK" in (cycle(again).get(plugin), cycle(again).get(plugin))
    assert plugin + ":scheduler" not in again.active_issues


@needs_agent
def test_infiniband_and_ai_root_survive_a_restart(world, tmp_path, monkeypatch):
    port = tmp_path / "ib" / "mlx5_0" / "ports" / "1"
    port.mkdir(parents=True)
    (port / "state").write_text("1: DOWN\n")
    monkeypatch.setattr(system, "IB_GLOB", str(tmp_path / "ib" / "*" / "ports" / "*" / "state"))
    first = make_reporter(world, tmp_path, hardware={"infiniband": True})
    first._scan_proc = lambda: [{"pid": 1, "user": "root", "category": "cli", "tool": "claude"}]
    first._who_and_from = lambda pid: ("alice", "")
    assert cycle(first)["overwatch_ib_port_mlx5_0_1"] == "WARNING"
    first._apply_and_push(first._ai_under_root())
    again = make_reporter(world, tmp_path, hardware={"infiniband": True})
    (port / "state").write_text("4: ACTIVE\n")
    again._scan_proc = lambda: []
    assert cycle(again)["overwatch_ib_port_mlx5_0_1"] == "OK"
    monkeypatch.setattr("overwatch.reporter.processes_hidden", lambda: False)
    assert again._ai_under_root()[0]["status"] == "OK"


@needs_agent
def test_switching_a_check_off_closes_what_it_left_open(world, tmp_path):
    r = make_reporter(world, tmp_path)
    for breaks in (_nodes, _unit, _mount):
        breaks(world)
    cycle(r)
    r._scan_proc = lambda: [{"pid": 1, "user": "root", "category": "cli", "tool": "claude"}]
    r._who_and_from = lambda pid: ("alice", "")
    r._apply_and_push(r._ai_under_root())
    off = make_reporter(world, tmp_path, ai_root=False, mounts=[], scheduler={"units": []})
    got = cycle(off)
    assert got["overwatch_system_unit_munge"] == "OK" and got["overwatch_mount_shared"] == "OK"
    event = off._ai_under_root()
    assert [(e["plugin"], e["status"]) for e in event] == [("overwatch_ai_root", "OK")]
    off._apply_and_push(event)
    assert off._ai_under_root() == [] and "overwatch_ai_root:processes" not in off.active_issues
    gone = make_reporter(world, tmp_path, scheduler=False)
    assert cycle(gone)["overwatch_slurm_uzly_bad_disk"] == "OK"


@needs_agent
def test_a_flapping_node_stays_one_finding(world, tmp_path):
    r = make_reporter(world, tmp_path)
    for _ in range(3):
        _nodes(world)
        assert cycle(r)["overwatch_slurm_uzly_bad_disk"] != "OK"
        world.healthy()
        assert "overwatch_slurm_uzly_bad_disk" not in cycle(r)
        assert "overwatch_slurm_uzly_bad_disk:scheduler" in r.active_issues
    assert cycle(r)["overwatch_slurm_uzly_bad_disk"] == "OK"


# -- the checks themselves -------------------------------------------------------------------------------------------

def test_one_spelling_of_a_reason_and_since_when(world):
    world.put("nodes", "n1|drained|bad disk.|2026-12-30T10:00:00\nn2|drained|Bad Disk|2026-12-29T08:00:00\n"
                       "n3|drained|Bad Disk|2026-12-31T08:00:00")
    _inventory, found = slurm.nodes()
    assert len(found) == 1 and "Bad Disk" in found[0].message and "bad disk." not in found[0].message
    assert found[0].message.endswith("since 2026-12-29 08:00") and found[0].details["od"] == "2026-12-29 08:00"


def test_planned_maintenance_is_information_and_never_critical(world):
    world.put("nodes", "n1|drained$|upgrade|2026-12-01T10:00:00\nn2|maint|none|Unknown\nn3|idle|none|Unknown")
    inventory, found = slurm.nodes(critical_percent=1, critical_after_hours=1)
    assert [f.severity for f in found] == ["warning"]
    assert [n.get("planovana_udrzba", False) for n in inventory] == [True, True, False]


def test_a_partition_in_maintenance_or_with_ignored_nodes_is_not_an_outage(world):
    world.put("nodes", "n1|drained$|upgrade|Unknown\nlogin1|down|x|Unknown\nn3|idle~|none|Unknown")
    world.put("partitions", "a|n1\nb|login1\nc|n3")
    inventory, _found = slurm.nodes(ignored_nodes=["login*"])
    assert slurm.partitions(inventory) == []


def test_jobs_waiting_their_turn_are_not_stuck(world):
    world.put("queue", "\n".join((
        "1|PENDING|%s|N/A||Priority" % _stamp(90000),
        "2|PENDING|%s|N/A||ReqNodeNotAvail, Reserved for maintenance" % _stamp(90000),
        "3|PENDING|%s|N/A||launch failed requeued held" % _stamp(60),
        "4|COMPLETING|%s|%s|n1|None" % (_stamp(90000), _stamp(60)))))
    assert slurm.queue() == []
    world.put("queue", "3|PENDING|%s|N/A||launch failed requeued held\n4|COMPLETING|%s|%s|n1|None"
              % (_stamp(7200), _stamp(90000), _stamp(3600)))
    found = {f.key: f.message for f in slurm.queue()}
    assert sorted(found) == ["slurm:queue:completing", "slurm:queue:pending-launch-failed"]
    assert "n1" in found["slurm:queue:completing"]


def test_the_state_directory_of_the_controller(world, tmp_path, monkeypatch):
    spool = tmp_path / "spool"
    spool.mkdir()
    world.put("config", "Configuration data as of %s\nStateSaveLocation       = %s" % (_stamp(), spool))
    mountinfo = tmp_path / "mountinfo"
    monkeypatch.setattr(slurm, "MOUNTINFO", str(mountinfo))
    # read-only for this service only (the unit does that) is not a read-only file system
    mountinfo.write_text("1 0 8:1 / / ro,relatime - ext4 /dev/sda1 rw\n")
    assert slurm.controller_state() == []         # not the controller: nothing of its state is here
    (spool / "job_state").write_text("")
    assert slurm.controller_state() == []
    mountinfo.write_text("1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 8:2 / %s rw - ext4 /dev/sdb1 ro\n" % spool)
    assert [f.key for f in slurm.controller_state()] == ["slurm:state:readonly"]
    full = mock.Mock(f_bavail=0, f_frsize=4096, f_blocks=1000, f_favail=10, f_files=1000)
    monkeypatch.setattr(os, "statvfs", lambda path: full)
    assert "slurm:state:space" in [f.key for f in slurm.controller_state()]


def test_a_hung_mount_is_told_and_not_asked_again(world, monkeypatch):
    base._STUCK.clear()
    (world.bin / "mountpoint").write_text("#!/bin/sh\nexec /bin/sleep 5\n")
    monkeypatch.setattr(base, "TIMEOUT", 0.2)
    found = system.mounts(["/shared", "relative"])
    assert [f.key for f in found] == ["mount:/shared"] and "does not answer" in found[0].message
    (world.bin / "mountpoint").write_text("#!/bin/sh\nexit 32\n")
    assert "is not mounted" in system.mounts(["/shared"])[0].message


def test_a_file_system_call_that_hangs_is_not_repeated():
    base._STUCK.clear()
    calls = []

    def hang():
        calls.append(1)
        time.sleep(1)
    for _ in range(2):
        with pytest.raises(base.CommandFailed):
            base.bounded("x", hang, timeout=0.05)
    assert calls == [1]


def test_commands_see_a_clean_environment(world, monkeypatch):
    (world.bin / "who").write_text("#!/bin/sh\n/usr/bin/env\n")
    (world.bin / "who").chmod(0o755)
    monkeypatch.setenv("OVERWATCH_SECRET", "s~1")
    monkeypatch.setenv("LANG", "cs_CZ.UTF-8")
    out = base.run_command(["who"])
    assert "s~1" not in out and "LANG=C\n" in out and "PATH=/usr/sbin:/usr/bin:/sbin:/bin" in out


def test_a_command_directory_others_can_write_is_said(tmp_path):
    loose = tmp_path / "bin"
    loose.mkdir()
    loose.chmod(0o777)
    assert str(loose) in base.unsafe_dirs([str(loose), str(tmp_path / "none")])
    assert any(str(loose) in w for w in config.command_path_warnings({"command_paths": [str(loose)]}))
    loose.chmod(0o755)
    assert str(loose) not in base.unsafe_dirs([str(loose)])


def test_the_ping_text_is_cleaned(monkeypatch):
    def run(argv):
        if argv[0] == "sinfo":
            raise base.CommandFailed("sinfo: timeout")
        return "Slurmctld(primary) at ctl1 is DOWN\x1b[31m\x00\n"
    monkeypatch.setattr(base, "run_command", run)
    ping = slurm.slurmctld()[0].details["ping"]
    assert ping.isprintable()


def test_the_backup_takes_over(world):
    world.put("ping", "Slurmctld(primary) at ctl1 is DOWN\nSlurmctld(backup) at ctl2 is UP")
    assert [f.key for f in slurm.slurmctld()] == ["slurm:slurmctld:primary"]
    world.put("ping", "Slurmctld(primary) at ctl1 is DOWN")
    assert slurm.slurmctld() == []


def test_a_ping_that_fails_closes_nothing(monkeypatch):
    monkeypatch.setattr(base, "run_command", mock.Mock(side_effect=base.CommandFailed("scontrol: timeout")))
    with pytest.raises(base.CommandFailed):
        slurm.slurmctld()


def test_a_chatty_log_closes_nothing_it_has_not_read(tmp_path, monkeypatch):
    log = tmp_path / "slurmctld.log"
    old = "[%s.0] error: Kill task failed\n" % _stamp(3600)
    noise = "[%s.0] debug: %s\n" % (_stamp(60), "x" * 100)
    log.write_text(old + noise * 40)
    found = slurm.job_errors(str(log), limit_bytes=1024)
    assert [f.key for f in found] == ["slurm:ulohy:kill-task-failed"] and not found.partial
    monkeypatch.setattr(slurm, "MAX_CHUNKS", 2)
    found = slurm.job_errors(str(log), limit_bytes=1024)
    assert found == [] and found.partial


@needs_agent
def test_open_job_errors_stay_when_the_window_was_not_covered(world, tmp_path, monkeypatch):
    r = make_reporter(world, tmp_path)
    _job_log(world)
    cycle(r)
    partial = slurm.Found()
    partial.partial = True
    monkeypatch.setattr(slurm, "job_errors", lambda *a, **k: partial)
    assert "overwatch_slurm_ulohy_kill_task_failed" not in cycle(r)


def test_the_certificate_of_the_server(monkeypatch):
    ends = {"value": time.time() + 10 * 86400}
    asked = []
    monkeypatch.setattr(server, "_not_after", lambda url, ca: asked.append(url) or ends["value"])
    ways, cache = [{"url": "https://sentinel.example.org"}], {}
    assert [f.severity for f in server.certificate(ways, cache)] == ["warning"]
    assert server.certificate(ways, cache) and len(asked) == 1          # asked a few times a day, not every run
    ends["value"] = 0.0
    assert "has expired" in server.certificate(ways, {})[0].message
    ends["value"] = time.time() + 90 * 86400
    assert server.certificate(ways, {}) == []
    assert server.certificate([{"url": "http://192.0.2.1"}, {"url": "https://192.0.2.1", "verify_tls": False}],
                              {}) == []
    monkeypatch.setattr(server, "_not_after", mock.Mock(side_effect=ssl.SSLError("no")))
    with pytest.raises(base.SourceUnreadable):
        server.certificate(ways, {})


# -- the section, the state and the log -------------------------------------------------------------------------------

@pytest.mark.parametrize("ow", [{"hardware": True}, {"root_vpn": "text"}, "text", True, 5,
                                {"scheduler": {"critical_percent": "x", "critical_after_hours": True}}])
def test_the_typed_section_never_carries_a_wrong_type(ow):
    got = config.settings(ow)
    assert got.problems and isinstance(got.critical_percent, float if got.critical_percent else int)
    assert isinstance(got.infiniband, bool) and isinstance(got.networks, tuple)
    assert isinstance(config.unknown_keys(ow), list)


def test_a_quoted_number_counts_and_is_said():
    got = config.settings({"scheduler": {"critical_percent": "20"}})
    assert got.critical_percent == 20.0 and "critical_percent" in got.problems[0]


@needs_agent
@pytest.mark.parametrize("ow", [{"hardware": True}, {"root_vpn": 5}, {"scheduler": {"critical_percent": "20"}},
                                {"scheduler": {"critical_percent": "20 %"}}, {"scheduler": {"critical_after_hours": "48"}}])
def test_a_wrong_value_costs_no_findings(world, tmp_path, ow):
    import yaml
    from overwatch import reporter
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({"sentinel_api": {"url": "https://sentinel.example.org", "token": "t~1" * 12},
                                    "agent_core": {"state_file": str(tmp_path / "state.json")}, "overwatch": ow}))
    r = reporter.load_reporter_class(str(path), AGENT_DIR)()
    _nodes(world)
    events = {e["plugin"] for e in r._scheduler()[0]}
    assert "overwatch_slurm_uzly_bad_disk" in events and "overwatch_slurm_unreachable" not in events
    assert r._from_vpn("192.0.2.7") is False


@needs_agent
def test_a_bad_config_on_reload_keeps_the_running_one(world, tmp_path, capsys):
    r = make_reporter(world, tmp_path)
    before = r.config
    for bad in ("sentinel_api: [unclosed", "sentinel_api:\n  url: https://sentinel.example.org\n"):
        (tmp_path / "config.yaml").write_text(bad)
        r._reload_config(None, None)
        assert r.config is before and r._settings().mounts == ("/shared",)
    assert "keeping old config" in capsys.readouterr().out


@needs_agent
def test_a_report_is_remembered_and_recovery_checks_at_once(world, tmp_path, monkeypatch):
    r = make_reporter(world, tmp_path)
    del r.push_to_sentinel
    agent_class = type(r).__mro__[1]
    result = [False]
    monkeypatch.setattr(agent_class, "push_to_sentinel", lambda self, events: result[0])
    r._scheduler_last = 100.0
    r.push_to_sentinel([])
    assert r._scheduler_last == 100.0 and not r.memory.last_sent
    result[0] = True
    r.push_to_sentinel([])
    assert r._scheduler_last is None and time.time() - r.memory.last_sent < 5
    r._save_state()
    assert make_reporter(world, tmp_path).memory.last_sent == r.memory.last_sent


def test_a_damaged_memory_is_an_empty_one():
    from overwatch.reporter import SchedulerState
    for text in ("{", "[1]", json.dumps({"absent": 5, "scheduler_failures": "x"}), None):
        assert SchedulerState.load(text) == SchedulerState()


@needs_agent
def test_the_first_cycle_is_shifted_at_random(world, tmp_path, monkeypatch):
    r = make_reporter(world, tmp_path)
    agent_class = type(r).__mro__[1]
    delays = []
    monkeypatch.setattr(agent_class, "run_loop", lambda self: delays.append(self.config["intervals"]["boot_delay_sec"]))
    for _ in range(2):
        r.config["intervals"] = {"boot_delay_sec": 60}
        r.run_loop()
    assert all(60 <= d <= 120 for d in delays) and delays[0] != delays[1]
