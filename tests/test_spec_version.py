"""Guard the benchmark version block against silent interface drift."""

from __future__ import annotations

import re
from pathlib import Path

SPEC = Path(__file__).parents[1] / "guardbench" / "SPEC.md"


def test_spec_version_bumped_for_isolator_and_l1():
    text = SPEC.read_text(encoding="utf-8")
    assert "benchmark_version 0.6" in text
    assert "tool_scope_v1" in text
    assert "isolator_v1" in text
    for cfg in ("engine_isolate", "engine_isolate_guided"):
        assert cfg in text, cfg
    for mode in ("full_bare", "engine_bare", "engine_guided", "engine_guided_b2"):
        assert mode in text, mode
    assert "feedback raw|bare|guided" in text or "raw / bare / guided" in text
