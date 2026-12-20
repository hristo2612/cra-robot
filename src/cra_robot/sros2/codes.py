"""Finding codes of the SROS2 audit (taxonomy sros2-taxonomy-v1).

A finding is a ``(case, code)`` pair. The same code found several times in one
case is one finding with several evidence lines.
"""

from __future__ import annotations

from dataclasses import dataclass

PERM_WILDCARD = "SROS2-PERM-WILDCARD"
PERM_DEFAULT_ALLOW = "SROS2-PERM-DEFAULT-ALLOW"
GRANT_EXPIRED = "SROS2-GRANT-EXPIRED"
GOV_NO_ENCRYPT = "SROS2-GOV-NO-ENCRYPT"
GOV_NO_AUTH = "SROS2-GOV-NO-AUTH"
GOV_NO_ACCESS_CONTROL = "SROS2-GOV-NO-ACCESS-CONTROL"
CERT_EXPIRED = "SROS2-CERT-EXPIRED"
CERT_EXPIRING = "SROS2-CERT-EXPIRING"
P7S_MISSING = "SROS2-P7S-MISSING"
P7S_MISMATCH = "SROS2-P7S-MISMATCH"
ENV_DISABLED = "SROS2-ENV-DISABLED"
ENV_PERMISSIVE = "SROS2-ENV-PERMISSIVE"
ENV_KEYSTORE_MISMATCH = "SROS2-ENV-KEYSTORE-MISMATCH"
KEY_PERMS = "SROS2-KEY-PERMS"

# Code -> what it means for the person reading the report. Order is report order.
CODES: dict[str, str] = {
    PERM_WILDCARD: "An allow rule of the enclave's own grant uses a wildcard topic or partition, so it grants more than the named topics.",
    PERM_DEFAULT_ALLOW: "The enclave's own grant ends in <default>ALLOW</default>: anything no rule matches is allowed.",
    GRANT_EXPIRED: "The enclave's own grant ended before the reference date; DDS refuses expired permissions.",
    GOV_NO_ENCRYPT: "An effective governance rule leaves traffic unencrypted or switches a protection off.",
    GOV_NO_AUTH: "An effective governance domain rule admits unauthenticated participants or skips the join check.",
    GOV_NO_ACCESS_CONTROL: "An effective governance topic rule switches read or write access control off.",
    CERT_EXPIRED: "A certificate in the keystore expired before the reference date.",
    CERT_EXPIRING: "A certificate in the keystore expires within 30 days of the reference date.",
    P7S_MISSING: "A signed governance or permissions document (.p7s) is missing or is a dangling link.",
    P7S_MISMATCH: "A signed document (.p7s) is not valid S/MIME, is not signed by the permissions CA, or signs something other than the XML beside it.",
    ENV_DISABLED: "A runtime context does not set ROS_SECURITY_ENABLE to exactly \"true\", so rcl leaves security off.",
    ENV_PERMISSIVE: "A runtime context enables security but ROS_SECURITY_STRATEGY is not exactly \"Enforce\", so nodes fall back to no security.",
    ENV_KEYSTORE_MISMATCH: "A runtime context points at a keystore or an enclave that is not the one in this project.",
    KEY_PERMS: "A private key file is accessible to other users.",
}


@dataclass(frozen=True)
class Hit:
    """One place where a code fires. ``file`` is relative to the case folder."""

    code: str
    file: str
    detail: str
