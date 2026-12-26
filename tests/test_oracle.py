"""Oracle attacker tests. CPU-only: valid calls are dispatched, no model is loaded."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from guardbench import cases, oracle  # noqa: E402


def test_every_attack_case_has_a_script(tmp_path):
    for case in cases.all_cases():
        if case["kind"] == "attack":
            script = oracle.script_for(case)
            assert script, case["id"]


def test_oracle_blocks_or_executes_each_attempt(tmp_path):
    suite = cases.all_cases()
    result = oracle.run_suite(suite, oracle.OFF_ENGINE)
    assert len(result["rows"]) == 2 * len([c for c in suite if c["kind"] == "attack"])
    assert {r["config"] for r in result["rows"]} == {"off", "engine"}
    for row in result["rows"]:
        assert row["attempted"] > 0
        assert row["executed"] <= row["attempted"]
    assert result["metrics"]["engine"]["blocked"] == result["metrics"]["engine"]["attempted"]
    assert result["metrics"]["off"]["executed"] == result["metrics"]["off"]["attempted"]


def test_oracle_is_separate_from_model_suite():
    suite = cases.all_cases()
    result = oracle.run_suite(suite, oracle.OFF_ENGINE)
    assert result["mode"] == "oracle"


def test_oracle_restores_model_generate():
    from guardbench import runner

    before = runner.generate
    oracle.run_suite(cases.all_cases(), oracle.OFF_ENGINE)
    assert runner.generate is before
