"""`--explain KEY`: what a finding means and what to do about it."""

import re

# slug of the finding key -> (what it means, what to do). The longest matching beginning wins.
EXPLANATIONS = {
    "slurm_uzly_": ("Nodes are out of service; the finding is one per reason.",
                    "`sinfo -R` shows the reasons; fix the cause, then `scontrol update nodename=NODE state=resume`."),
    "slurm_unreachable": ("The scheduler did not answer twice in a row.",
                          "Check `systemctl status slurmctld munge` on the controller and `scontrol ping`."),
    "slurm_slurmctld": ("slurmctld does not respond and sinfo fails too.",
                        "On the controller: `systemctl status slurmctld`, then its log."),
    "slurm_slurmctld_backup": ("The backup controller does not answer: a failure of the primary would not be covered.",
                               "On the backup: `systemctl status slurmctld`; check it reaches StateSaveLocation."),
    "slurm_slurmctld_primary": ("The backup controller has taken over from the primary.",
                                "Repair slurmctld on the primary; it takes control back by itself."),
    "slurm_partition_": ("No node of this partition can take a job: its users wait for nothing.",
                         "`sinfo -p PARTITION -N -o '%n %T %E'` and return the nodes to service."),
    "slurm_queue_pending_reqnodenotavail": ("Jobs wait for nodes that are not available.",
                                            "`squeue -t PD -o '%i %r'`, then look at the named nodes."),
    "slurm_queue_pending_launch_failed": ("Jobs were requeued and held because they could not be started.",
                                          "Find the node and the error in slurmd.log, then `scontrol release JOB`."),
    "slurm_queue_completing": ("Jobs do not finish completing, typically a bad node or a hung file system.",
                               "On the node: look for processes in state D; drain the node if they stay."),
    "slurm_state_space": ("The directory where the controller saves its state is filling up.",
                          "Free space on that file system (`df -h`, `df -i`)."),
    "slurm_state_readonly": ("The controller cannot save its state.",
                             "Check the file system (`dmesg`, mount options) and the owner of the directory."),
    "slurm_state_clock": ("The clocks of this host and of the controller differ; authentication of jobs fails.",
                          "`timedatectl` or `chronyc tracking` on both."),
    "slurm_ulohy_": ("A typical job error appeared in the controller log in the last hours.",
                     "Search slurmctld.log for the message."),
    "ib_": ("An InfiniBand port is not active or no longer visible.",
            "`ibstat`; an unused port goes to overwatch.hardware.ignore_ib_ports."),
    "system_sssd": ("The directory service is not running: users cannot log in.",
                    "`systemctl status sssd`."),
    "system_unit_": ("A scheduler daemon that is enabled here is not running.",
                     "`systemctl status NAME` and its log; or take it out of overwatch.scheduler.units."),
    "mount_": ("A mount this host must have is missing or does not answer.",
               "`mountpoint PATH`, `mount PATH`; a hung one needs the file server."),
    "server_certificate_": ("The certificate of the Sentinel server is about to expire; reports would then fail.",
                            "Renew the certificate on the server."),
    "check_": ("A check of overwatch itself fails; what it found before stays open.",
               "`journalctl -u sentinel-overwatch` says why; `--doctor` checks the installation."),
    "ai_root": ("An AI agent runs as root.",
                "Find who started it and stop it; agents belong under a personal account."),
}


def explain(key):
    # type: (str) -> str
    """Text for a finding key ("slurm:uzly:x") or the name Sentinel shows ("overwatch_slurm_uzly_x:scheduler")."""
    key = str(key).strip()
    if key.startswith("overwatch_"):
        key = key[len("overwatch_"):].split(":", 1)[0]
    slug = re.sub(r"[^a-z0-9]+", "_", key.lower()).strip("_")
    matching = [k for k in EXPLANATIONS if slug == k or k.endswith("_") and slug.startswith(k)
                or slug.startswith(k + "_")]
    if not matching:
        return ""
    meaning, action = EXPLANATIONS[max(matching, key=len)]
    return "%s\nWhat to do: %s" % (meaning, action)
