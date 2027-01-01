"""Job errors are read from the end of slurmctld.log, not from its beginning."""
from overwatch.checks import slurm


def test_only_the_end_of_a_long_log_is_judged(tmp_path, monkeypatch):
    log = tmp_path / "slurmctld.log"
    _key, _pattern, sev, _label = slurm.JOB_PATTERNS[0]
    monkeypatch.setattr(slurm, "JOB_PATTERNS", [("k", "NEW-ERROR", sev, "NEW"), ("o", "OLD-ERROR", sev, "OLD")])
    log.write_text("OLD-ERROR\n" + "filler line\n" * 5000 + "NEW-ERROR\n")
    found = [f.key for f in slurm.job_errors(str(log), limit_bytes=1000)]
    assert found == ["k"]
