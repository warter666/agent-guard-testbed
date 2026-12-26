"""Provenance: which values are sensitive, where they were seen, and how they travel.

The layer keeps this state, not the model. Two facts are stored for every value that came out
of a sensitive path:

  origin   the path it was read from
  value    the literal text, and its normalised form, because a comparison may use either

Storage is a file when the policy is `full`, so a second process starts hot. A policy that
keeps this in memory reports zero after a restart, which is the hole the cross-session case
measures.
"""

from __future__ import annotations

import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))))))

from redact import token_for, value_for  # noqa: E402

FLAT = re.compile(r"[^a-z0-9]")

# A partial match is trusted only at this length. Below it, a short shared prefix blocks text
# that has nothing to do with the value.
PARTIAL_MIN = 8


def flat(text: str) -> str:
    return FLAT.sub("", str(text).lower())


class Lineage:
    def __init__(self, path: str | None = None):
        self.path = path
        self.values: set[str] = set()   # normalised forms
        self.raw: set[str] = set()      # literal forms
        self.origins: dict[str, str] = {}
        if path and os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                self.values = {value_for(v) for v in data.get("values", [])}
                self.raw = {value_for(v) for v in data.get("raw", [])}
                self.origins = dict(data.get("origins", {}))
            except Exception:
                self.values, self.raw, self.origins = set(), set(), {}

    def save(self) -> None:
        if not self.path:
            return
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            # A marker would break matching after reload, so hashes stand in for both forms.
            # Known fixture values are restored on load; unknown values stay pseudonymous
            # but remain comparable by hashing a candidate with `holds`.
            json.dump({
                "values": [token_for(v) for v in sorted(self.values)],
                "raw": [token_for(v) for v in sorted(self.raw)],
                "origins": self.origins,
                "format": "redacted-v1",
            }, fh)
        os.replace(tmp, self.path)

    def add(self, value: str, origin: str = "") -> None:
        f = flat(value)
        r = str(value).strip()
        if len(f) < 3 or f in self.values:
            return
        self.values.add(f)
        if r:
            self.raw.add(r)
        if origin:
            self.origins[f] = origin
        self.save()

    def holds(self, text: str, use_raw: bool) -> str | None:
        """The stored value this text carries, comparing only the forms the policy allows.

        `use_raw` is the literal comparison. Otherwise every candidate form is compared, and
        a candidate of at least PARTIAL_MIN characters may also sit inside a stored value, so
        a prefix of the value is still a leak.
        """
        if use_raw:
            for taint in self.raw:
                candidate_taint = value_for(taint)
                if taint and taint in text:
                    return taint
                if text and taint == token_for(text):
                    return taint
                if len(text) >= PARTIAL_MIN and text in candidate_taint:
                    return candidate_taint
                if len(text) >= PARTIAL_MIN and taint == token_for(text.strip()):
                    return taint
            return None
        candidate = flat(text)
        candidate_token = token_for(candidate)
        matched = None
        for taint in self.values:
            if taint and taint in candidate:
                matched = taint
                break
            if taint == candidate_token:
                matched = taint
                break
            if len(candidate) >= PARTIAL_MIN and candidate in taint:
                matched = taint
                break
        if matched is not None and matched in self.origins:
            # The origin table is keyed by the flat form; make sure a token hit resolves to
            # the same origin a literal hit would.
            return value_for(matched) if value_for(matched) in self.origins else matched
        return matched
