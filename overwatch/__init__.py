"""sentinel-overwatch — local read-only status reporter for Sentinel.

Built on top of the sentinel-agent code. Reads ONLY locally on the host it
runs on, so it needs no SSH access to other machines.

Overwatch ONLY REPORTS. No automatic responses, no interventions.

Python 3.9 — the system Python of the target hosts (RHEL 9), so no `match`,
no `X | Y` in signatures.
"""

import os

__all__ = ["__version__"]


def _read_version():
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "VERSION")
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return "0.0.0"


__version__ = _read_version()
