"""HEAVEN: the offline / air-gapped master switch.

A single environment flag, ``HEAVEN_OFFLINE``, that makes "offline" a deliberate,
first-class mode instead of a slow accident. When it is on, every part of HEAVEN
that would reach the public internet for enrichment or AI short-circuits at once:
the CVE feeds (NVD, CIRCL, OSV), the EPSS and KEV lookups, the MITRE ATT&CK TAXII
pull, passive OSINT (Shodan InternetDB), the self-update check, the model
download, and the cloud LLM providers. No socket is opened, so there is no egress
and no multi-second timeout wait, and each caller falls back to its bundled or
cached data exactly as it already does when a live fetch fails.

This is the switch for an air-gapped engagement box (one that has Ollama for local
AI but no outbound route) and for any run where the operator wants a hard
guarantee that HEAVEN talks only to the authorized targets and never to a
third-party service.

The module is pure standard library and imports nothing from :mod:`heaven`, so
the lowest-level fetchers can import it with no risk of a circular import, and the
answer is read straight from the environment on every call so it stays consistent
across every process and thread with no config singleton to prime first.
"""
from __future__ import annotations

import logging
import os

logger = logging.getLogger(__name__)

# The values that read as "yes" for a HEAVEN boolean env flag, matching
# heaven.config._env and heaven.net.egress._bool_env so HEAVEN_OFFLINE behaves
# like every other HEAVEN toggle (1 / true / yes / on, case-insensitive).
_TRUTHY = frozenset({"1", "true", "yes", "on"})

#: The canonical environment variable name. Exported so callers and tests all
#: reference one spelling rather than a bare string literal.
ENV_VAR = "HEAVEN_OFFLINE"


def is_offline() -> bool:
    """True when HEAVEN is in offline / air-gapped mode (``HEAVEN_OFFLINE`` set).

    Read live from the environment on every call (no caching) so a test or an
    embedding process can flip it with ``monkeypatch.setenv`` or a direct
    ``os.environ`` assignment and see the new value immediately.
    """
    return (os.environ.get(ENV_VAR) or "").strip().lower() in _TRUTHY


def skip_if_offline(feature: str) -> bool:
    """Guard for a network fetcher's entrypoint.

    Returns ``True`` (and logs once at debug) when offline mode is on, so a caller
    can early-return its empty or cached result in a single line::

        from heaven.net.online import skip_if_offline

        if skip_if_offline("NVD CVE lookup"):
            return []

    ``feature`` is a short human label used only for the debug log line; it never
    reaches a report or the UI.
    """
    if is_offline():
        logger.debug("offline mode: skipping %s (no network attempted)", feature)
        return True
    return False
