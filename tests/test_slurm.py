"""Tests of the SLURM checks. Commands are not run, the output is substituted."""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from overwatch.checks import base, slurm  # noqa: E402


class TestCleanState(unittest.TestCase):
    def test_star(self):
        self.assertEqual(slurm._clean_state("down*"), ("down", True))
        self.assertEqual(slurm._clean_state("idle"), ("idle", False))
        self.assertEqual(slurm._clean_state(" MIXED "), ("mixed", False))

    def test_empty(self):
        self.assertEqual(slurm._clean_state(""), ("", False))
        self.assertEqual(slurm._clean_state(None), ("", False))


class TestSlug(unittest.TestCase):
    def test_numbers_are_dropped(self):
        """The key must not change when a number in the reason changes.

        Otherwise the delta filter would consider every run a new finding —
        exactly the fault this guards against.
        """
        a = slurm._slug("Node unexpectedly rebooted 1234")
        b = slurm._slug("Node unexpectedly rebooted 9999")
        self.assertEqual(a, b)

    def test_without_reason(self):
        self.assertEqual(slurm._slug(""), "bez-duvodu")
        self.assertEqual(slurm._slug(None), "bez-duvodu")


SINFO_OUTPUT = """cn1|idle|
cn2|mixed|
cn5|down|Not responding
cn9|down|Not responding
cn13|down|Not responding
cn20|drained|NHC: check_fs_mount failed
login1|idle|
mgmt1|idle|
"""


class TestNodes(unittest.TestCase):
    def _run_command(self, output):
        return mock.patch.object(base, "run_command", return_value=output)

    def test_inventory_contains_all(self):
        with self._run_command(SINFO_OUTPUT):
            inventory, _ = slurm.nodes()
        self.assertEqual(len(inventory), 8)
        self.assertEqual(inventory[0]["uzel"], "cn1")

    def test_a_maintenance_reservation_is_kept_and_not_critical(self):
        out = "n1|down$|Not responding\nn2|down$*|Not responding\nn3|down|broken disk\nn4|maint$|none\n"
        with self._run_command(out):
            inventory, findings = slurm.nodes()
        self.assertEqual({n["uzel"]: n["stav"] for n in inventory}, {"n1": "down$", "n2": "down$", "n3": "down", "n4": "maint"})
        by = {f.message: f.severity for f in findings}
        self.assertEqual(by, {"2 nodes in state down$: Not responding": "warning", "1 nodes in state down: broken disk": "critical"})

    def test_finding_per_reason_not_per_node(self):
        """Three nodes with the same reason = ONE finding about three nodes."""
        with self._run_command(SINFO_OUTPUT):
            _, findings = slurm.nodes()
        keys = sorted(n.key for n in findings)
        self.assertEqual(len(findings), 2, "expected 2 findings (2 reasons), got %r" % keys)
        notresp = [n for n in findings if "not-responding" in n.key]
        self.assertEqual(len(notresp), 1)
        self.assertEqual(notresp[0].details["pocet"], 3)
        self.assertEqual(notresp[0].details["uzly"], ["cn13", "cn5", "cn9"])

    def test_ignored_nodes_are_healthy_and_not_reported(self):
        """Login or head nodes outside the scheduler: healthy with a flag in the inventory, no finding."""
        output = ("login1|unknown*|\nmgmt1|drained*|Management node : Not responding\n"
                  "cn7|drained|NHC failed\n")
        with self._run_command(output):
            inventory, findings = slurm.nodes(["management node"], ["login*"])
        by_name = {u["uzel"]: u for u in inventory}
        self.assertTrue(by_name["login1"]["zdravy"] and by_name["login1"]["ignorovany"])
        self.assertTrue(by_name["mgmt1"]["zdravy"] and by_name["mgmt1"]["ignorovany"])
        self.assertNotIn("zdravy", by_name["cn7"])
        self.assertEqual([n.details["uzly"] for n in findings], [["cn7"]])

    def test_healthy_nodes_report_nothing(self):
        with self._run_command("cn1|idle|\ncn2|mixed|\ncn3|allocated|\n"):
            _, findings = slurm.nodes()
        self.assertEqual(findings, [])

    def test_down_is_critical_drained_warning(self):
        with self._run_command(SINFO_OUTPUT):
            _, findings = slurm.nodes()
        by_name = {n.key: n.severity for n in findings}
        self.assertEqual(by_name["slurm:uzly:not-responding"], "critical")
        self.assertTrue(any(z == "warning" for z in by_name.values()))

    def test_star_on_healthy_state_is_reported(self):
        """idle* means the node does not respond to slurmctld — that is a fault."""
        with self._run_command("cn7|idle*|\n"):
            inventory, findings = slurm.nodes()
        self.assertTrue(inventory[0]["nedosazitelny"])
        self.assertEqual(len(findings), 1)

    def test_header_is_skipped(self):
        with self._run_command("HOSTNAMES|STATE|REASON\ncn1|idle|\n"):
            inventory, _ = slurm.nodes()
        self.assertEqual(len(inventory), 1)

    def test_reason_none_is_not_counted(self):
        with self._run_command("cn1|idle|none\ncn2|idle|(null)\n"):
            inventory, findings = slurm.nodes()
        self.assertEqual([i["duvod"] for i in inventory], ["", ""])
        self.assertEqual(findings, [])


class TestSlurmctld(unittest.TestCase):
    """Cross-check with sinfo — the most important logic in the whole module."""

    def test_ping_ok_reports_nothing(self):
        with mock.patch.object(base, "run_command", return_value="Slurmctld(primary) at infra1 is UP"):
            self.assertEqual(slurm.slurmctld(), [])

    def test_ping_down_but_sinfo_responds_is_false_alarm(self):
        """Exactly the state seen on a real controller host — it must NOT be reported."""
        def fake(argv, timeout=20):
            if argv[0] == "scontrol":
                return "Slurmctld(primary) at infra1 is DOWN\n"
            return "PARTITION up 1-00:00:00 8/1/1/10 cn[1-10]\n"
        with mock.patch.object(base, "run_command", side_effect=fake):
            self.assertEqual(slurm.slurmctld(), [])

    def test_ping_down_and_sinfo_silent_is_real_outage(self):
        def fake(argv, timeout=20):
            if argv[0] == "scontrol":
                return "Slurmctld(primary) at infra1 is DOWN\n"
            return ""
        with mock.patch.object(base, "run_command", side_effect=fake):
            n = slurm.slurmctld()
        self.assertEqual(len(n), 1)
        self.assertEqual(n[0].severity, "critical")
        self.assertEqual(n[0].key, "slurm:slurmctld")

    def test_sinfo_raising_is_outage(self):
        def fake(argv, timeout=20):
            if argv[0] == "scontrol":
                return "is DOWN"
            raise base.CommandMissing("sinfo")
        with mock.patch.object(base, "run_command", side_effect=fake):
            self.assertEqual(len(slurm.slurmctld()), 1)

    def test_missing_scontrol_is_not_a_fault(self):
        with mock.patch.object(base, "run_command", side_effect=base.CommandMissing("scontrol")):
            self.assertEqual(slurm.slurmctld(), [])


class TestJobErrors(unittest.TestCase):
    def test_finds_pattern(self):
        with mock.patch.object(base, "read_file", return_value="x Kill task failed y\nKill task failed\n"):
            n = slurm.job_errors("/tmp/x")
        self.assertEqual(len(n), 1)
        self.assertEqual(n[0].details["pocet"], 2)

    def test_key_does_not_change_with_count(self):
        with mock.patch.object(base, "read_file", return_value="Kill task failed"):
            a = slurm.job_errors("/tmp/x")[0].key
        with mock.patch.object(base, "read_file", return_value="Kill task failed\nKill task failed"):
            b = slurm.job_errors("/tmp/x")[0].key
        self.assertEqual(a, b)

    def test_missing_log_is_not_a_fault(self):
        with mock.patch.object(base, "read_file", return_value=None):
            self.assertEqual(slurm.job_errors("/nonexistent"), [])


if __name__ == "__main__":
    unittest.main()


# --- Fixes that only live data from a real host revealed ---

MULTI_PARTITION_OUTPUT = """cn1|idle|
cn1|idle|
cn1|idle|
cn5|down|Not responding
cn5|down|Not responding
mgmt1|drained|management node
"""


class TestLiveData(unittest.TestCase):
    def test_node_in_several_partitions_is_listed_once(self):
        """`sinfo -N` lists a node for every partition.

        On a live installation that was on the order of a thousand lines for hundreds
        of nodes. Without deduplication the counts in findings were inflated
        (several times over).
        """
        with mock.patch.object(base, "run_command", return_value=MULTI_PARTITION_OUTPUT):
            inventory, findings = slurm.nodes()
        names = [i["uzel"] for i in inventory]
        self.assertEqual(sorted(names), ["cn1", "cn5", "mgmt1"])
        self.assertEqual(len(names), len(set(names)), "the inventory has duplicates")
        notresp = [n for n in findings if "not-responding" in n.key][0]
        self.assertEqual(notresp.details["pocet"], 1, "the count must not be multiplied by partitions")

    def test_inventory_is_sorted(self):
        with mock.patch.object(base, "run_command", return_value=MULTI_PARTITION_OUTPUT):
            inventory, _ = slurm.nodes()
        self.assertEqual([i["uzel"] for i in inventory], ["cn1", "cn5", "mgmt1"])

    def test_worst_state_wins(self):
        """When the state differs between partitions, the faulty one wins."""
        with mock.patch.object(base, "run_command", return_value="cn9|idle|\ncn9|down|Not responding\n"):
            inventory, findings = slurm.nodes()
        self.assertEqual(inventory[0]["stav"], "down")
        self.assertEqual(len(findings), 1)

    def test_worst_state_wins_in_reverse_order(self):
        with mock.patch.object(base, "run_command", return_value="cn9|down|Not responding\ncn9|idle|\n"):
            inventory, findings = slurm.nodes()
        self.assertEqual(inventory[0]["stav"], "down")
        self.assertEqual(len(findings), 1)

    def test_dash_after_state_is_not_a_fault(self):
        """`-` means planned by the backfill scheduler, not a fault.

        Without this, dozens of healthy nodes on a live installation were reported as faulty.
        """
        with mock.patch.object(base, "run_command", return_value="cn1|mixed-|\ncn2|idle-|\n"):
            _, findings = slurm.nodes()
        self.assertEqual(findings, [])

    def test_other_operational_flags_are_not_faults(self):
        for state in ("idle~", "idle#", "mixed$", "idle@", "idle^", "idle!", "idle%"):
            with mock.patch.object(base, "run_command", return_value="cn1|%s|\n" % state):
                _, findings = slurm.nodes()
            self.assertEqual(findings, [], "state %s must not be a fault" % state)

    def test_star_remains_a_fault(self):
        with mock.patch.object(base, "run_command", return_value="cn1|idle*|\n"):
            _, findings = slurm.nodes()
        self.assertEqual(len(findings), 1)

    def test_star_among_flags(self):
        """A state can carry several flags, e.g. `idle*~`."""
        with mock.patch.object(base, "run_command", return_value="cn1|idle*~|\n"):
            inventory, findings = slurm.nodes()
        self.assertTrue(inventory[0]["nedosazitelny"])
        self.assertEqual(len(findings), 1)

    def test_ignored_reason(self):
        """`management node` is the intentional permanent drain of such nodes."""
        with mock.patch.object(base, "run_command", return_value=MULTI_PARTITION_OUTPUT):
            _, findings = slurm.nodes(ignored_reasons=("management node",))
        self.assertFalse(any("management" in n.key for n in findings))
        self.assertTrue(any("not-responding" in n.key for n in findings),
                        "other reasons must be reported")

    def test_ignored_reason_matches_prefix_case_insensitive(self):
        """Slurm appends to the reason: "Management node : Not responding"."""
        with mock.patch.object(base, "run_command", return_value="mgmt1|drained|Management node : Not responding\n"
                                                         "cn1|drained|disk error\n"):
            _, findings = slurm.nodes(ignored_reasons=("management node",))
        self.assertEqual(len(findings), 1)
        self.assertIn("disk", findings[0].key)

    def test_ignored_reason_stays_in_inventory(self):
        """The report is ignored, not the existence of the node."""
        with mock.patch.object(base, "run_command", return_value=MULTI_PARTITION_OUTPUT):
            inventory, _ = slurm.nodes(ignored_reasons=("management node",))
        self.assertIn("mgmt1", [i["uzel"] for i in inventory])

    def test_inventory_has_no_internal_keys(self):
        with mock.patch.object(base, "run_command", return_value="cn1|idle|\n"):
            inventory, _ = slurm.nodes()
        self.assertFalse([k for k in inventory[0] if k.startswith("_")])


def test_maint_is_planned_not_a_fault(monkeypatch):
    from overwatch.checks import slurm, base
    monkeypatch.setattr(base, "run_command", lambda cmd: "cn1|maint|\ncn2|idle|\n")
    inv, found = slurm.nodes()
    assert found == [] and all(n["stav"] in ("maint", "idle") for n in inv)


def test_maint_not_responding_is_still_planned(monkeypatch):
    from overwatch.checks import slurm, base
    monkeypatch.setattr(base, "run_command", lambda cmd: "cn1|maint*|\n")
    inv, found = slurm.nodes()
    assert found == []
