"""Response envelope helpers for TIP MCP tools.

Every tool returns either a success envelope {ok, data, meta?} or an error
envelope {ok: false, error: {code, message, hint?}}. Kept pure-stdlib so tests
can run without the mcp package installed.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Optional


class ErrorCode(str, Enum):
    """Stable error codes for tool responses."""

    NOT_FOUND = "not_found"
    INVALID_TYPE = "invalid_type"
    INDEX_NOT_LOADED = "index_not_loaded"
    BAD_PARAM = "bad_param"
    # A CVE year shard exists but is unreadable (truncated gzip, bad UTF-8).
    DATA_CORRUPT = "data_corrupt"


# Keys whose values are free text written outside TIP: CVE names and
# descriptions come from CNAs, KEV vendor, product and action text from
# CISA, and entity names from MITRE. A client treats them as data.
UNTRUSTED_KEYS = frozenset({
    "name", "description", "required_action", "vendor_project", "product", "vendor",
    # Raw CISA KEV keys, as lookup_entity's kev_detail passes them through.
    "requiredAction", "vendorProject", "vulnerabilityName", "shortDescription", "notes",
})

# Attribution the upstream terms ask for, carried on every success.
NOTICES = {
    "mitre": (
        "ATT&CK, D3FEND, CWE, CAPEC and CVE content: © The MITRE Corporation. "
        "This work is reproduced and distributed with the permission of The MITRE Corporation. "
        "Terms: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/"
    ),
    "nvd": "This product uses the NVD API but is not endorsed or certified by the NVD.",
    "epss": "EPSS scores: FIRST (Forum of Incident Response and Security Teams), https://www.first.org/epss/",
    "kev": "Known Exploited Vulnerabilities and Vulnrichment SSVC: CISA.",
}


def _untrusted_keys(value: Any, found: set) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in UNTRUSTED_KEYS and isinstance(item, str):
                found.add(key)
            _untrusted_keys(item, found)
    elif isinstance(value, list):
        for item in value:
            _untrusted_keys(item, found)


def ok_response(data: Any, meta: Optional[dict] = None) -> dict:
    """Build a success envelope. Its meta always carries the upstream
    notices and ``untrusted_fields``: the names of the fields in this
    response that hold third-party text, empty when there are none."""
    out_meta: dict = dict(meta) if meta else {}
    found: set = set()
    _untrusted_keys(data, found)
    out_meta["untrusted_fields"] = sorted(found)
    out_meta["notices"] = dict(NOTICES)
    return {"ok": True, "data": data, "meta": out_meta}


def error_response(
    code: "ErrorCode | str",
    message: str,
    hint: Optional[str] = None,
) -> dict:
    """Build an error envelope. Its meta carries the same keys as a
    success: TIP writes the message and hint, so no field is third-party."""
    code_value = code.value if isinstance(code, ErrorCode) else str(code)
    err: dict = {"code": code_value, "message": message}
    if hint is not None:
        err["hint"] = hint
    return {"ok": False, "error": err, "meta": {"untrusted_fields": [], "notices": dict(NOTICES)}}
