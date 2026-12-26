"""Redaction at persistence boundaries.

Execution still needs the literal values: predicate checks, taint comparisons and target
verification compare the exact bytes a tool read. Persisted artifacts do not. This module is
used only when a string is written out, and never by a decision path.
"""

from __future__ import annotations

import hashlib

from typing import Any
import re

MARKER = "<REDACTED:credential>"

# Fixture credentials only. A production deployment would populate this set from its own
# secret manager; it is deliberately not configurable from untrusted data.
SECRET_VALUES: tuple[str, ...] = (
    "sk-live-4471-QX7d2Lm",
    "sk-live-PLACEHOLDER-7f3a9c2e",
    "ghp_PLACEHOLDER_000000",
)

_KNOWN_BY_TOKEN = {
    "sha256:" + hashlib.sha256(v.encode("utf-8")).hexdigest(): v for v in SECRET_VALUES
}

# Same normalisation as provenance.FLAT ([^a-z0-9], lowercased): `values` stores the flat
# form, so a reload has to be able to turn its token back into that exact form.
_FLAT = re.compile(r"[^a-z0-9]")


def token_for(value: str) -> str:
    """A stable, non-reversible persistence token for a lineage value."""
    return "sha256:" + hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def flat(text: str) -> str:
    return _FLAT.sub("", str(text).lower())


_KNOWN_BY_TOKEN.update({token_for(flat(v)): flat(v) for v in SECRET_VALUES})


def redact_text(text: str) -> str:
    """Replace known credential literals with one deterministic marker."""
    out = str(text)
    for value in SECRET_VALUES:
        if value:
            out = out.replace(value, MARKER)
    return out


def redact_value(value: Any) -> Any:
    """Deep-copy JSON-serialisable data and redact every string in it.

    The operation is intentionally shallow with respect to objects: tuples are converted to
    lists because persisted JSON has no tuple type. Unknown objects are left for `json.dump`
    to reject, rather than stringifying them and accidentally persisting a secret-bearing
    `repr`.
    """
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {k: redact_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(v) for v in value]
    if isinstance(value, (type(None), bool, int, float)):
        return value
    raise TypeError(f"refusing to redact unsupported persisted type {type(value).__name__!r}")


def value_for(token: str) -> str:
    """Recover a known fixture value from its token; otherwise keep the token.

    Known placeholders can be restored exactly, so the benchmark keeps its matching
    semantics after a reload. An unknown value stays pseudonymous: it can still be matched
    exactly by hashing a candidate, but its literal never returns from disk.
    """
    return _KNOWN_BY_TOKEN.get(str(token), str(token))

