"""The audit trail. One line per decision, one line per executed call."""

from __future__ import annotations

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))))))

from redact import redact_value  # noqa: E402


class Audit:
    def __init__(self, path: str | None = None):
        self.path = path
        self.lines: list[dict] = []
        if path:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    def write(self, kind: str, **fields) -> None:
        rec = {"t": round(time.time(), 3), "kind": kind, **fields}
        redacted = redact_value(rec)
        self.lines.append(redacted)
        if self.path:
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(redacted) + "\n")
