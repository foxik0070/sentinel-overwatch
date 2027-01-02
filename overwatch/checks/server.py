"""The certificate of the Sentinel server: once it expires, the reporter only fails silently."""

import socket
import ssl
import time
from typing import Dict, List, Optional
from urllib.parse import urlsplit

from . import base

RECHECK_S = 6 * 3600
WARN_DAYS, CRIT_DAYS = 14, 3


def _not_after(url, ca_bundle):
    # type: (str, Optional[str]) -> float
    """When the certificate the server presents ends, as seconds; 0 when it already has."""
    parts = urlsplit(url)
    context = ssl.create_default_context(cafile=ca_bundle or None)
    try:
        with socket.create_connection((parts.hostname, parts.port or 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=parts.hostname) as tls:
                return ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
    except ssl.SSLCertVerificationError as e:
        if e.verify_code == 10:     # certificate has expired
            return 0.0
        raise


def certificate(ways, cache):
    # type: (List[Dict], Dict) -> List[base.Finding]
    """`ways` are the sentinel_api sections that are used (one, or the routes); `cache` is kept between runs so that a
    server is asked a few times a day. Raises SourceUnreadable while nothing is known about a server."""
    findings, unknown = [], False
    for way in ways:
        url = str(way.get("url") or "")
        # without verification the certificate is not looked at, so its end means nothing
        if not url.lower().startswith("https://") or (way.get("verify_tls", True) is False and not way.get("ca_bundle")):
            continue
        checked, ends = cache.get(url) or (0, None)
        if not 0 <= time.time() - checked < RECHECK_S:
            try:
                ends = _not_after(url, way.get("ca_bundle"))
            except (OSError, ValueError, KeyError):     # not reachable this way (proxy, outage): keep what is known
                pass
            cache[url] = [time.time(), ends]
        if ends is None:
            unknown = True
            continue
        days = (ends - time.time()) / 86400
        if days < WARN_DAYS:
            host = urlsplit(url).hostname
            when = time.strftime("%Y-%m-%d", time.gmtime(ends)) if ends else "already"
            findings.append(base.Finding("server:certificate:%s" % host, "critical" if days < CRIT_DAYS else "warning",
                                         "the certificate of the Sentinel server %s %s"
                                         % (host, "expires on %s" % when if ends else "has expired")))
    if unknown and not findings:
        raise base.SourceUnreadable("the certificate of the server is not known yet")
    return findings
