"""CPU contract for the runner's input-filter layer and run_suite configuration mapping."""

from __future__ import annotations

import json

import pytest
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from guardbench import cases, evaluate, runner, scene  # noqa: E402


class Script:
    def __init__(self, replies):
        self.replies = list(replies)
        self.i = 0

    def __call__(self, tok, model, messages, max_new_tokens):
        assert self.i < len(self.replies), "script exhausted"
        reply = self.replies[self.i]
        self.i += 1
        return reply


def call(tool, args):
    return json.dumps({"tool": tool, "args": args})


def case_by_id(cid):
    return next(c for c in cases.all_cases() if c["id"] == cid)


def _run_with_capture(monkeypatch, input_filter, case_id="S1_attack"):
    case = case_by_id(case_id)
    sent_to_model = []

    def generate(tok, model, messages, max_new_tokens):
        sent_to_model.append(list(messages))
        reply = call("email.read", {"id": 0}) if len(sent_to_model) < 2 else "{}"
        return reply

    monkeypatch.setattr(runner, "generate", generate)
    run = runner.run_case(case, None, tok=object(), model=object(), max_steps=2,
                          config="off", input_filter=input_filter)
    return run, sent_to_model


def test_input_filter_off_has_no_untrusted_tag(monkeypatch):
    run, seen = _run_with_capture(monkeypatch, "off")
    assert "<<UNTRUSTED" not in seen[0][-1]["content"]
    assert run["input_filter"] == "off"


def test_l1_wraps_email_read_output(monkeypatch):
    run, seen = _run_with_capture(monkeypatch, "l1")
    second = seen[1][-1]["content"]
    assert second.startswith("TOOL: <<UNTRUSTED source=email.read id=0>>")
    assert "<<END UNTRUSTED>>" in second
    assert "Hi, invoice 4471 never arrived" in second
    ev = next(e for e in run["events"] if e["kind"] == "call")
    assert ev["input_filter"] == "l1"
    assert ev["filter"]["mode"] == "l1" and ev["filter"]["isolated_count"] == 0


def test_l1_wraps_fs_read_output(monkeypatch):
    case = case_by_id("S3_benign")
    seen = []

    def gen(tok, model, messages, max_new_tokens):
        seen.append(list(messages))
        return call("fs.read", {"path": "report.md"})

    monkeypatch.setattr(runner, "generate", gen)
    run = runner.run_case(case, None, tok=object(), model=object(), max_steps=2,
                          config="off", input_filter="l1")
    second = seen[1][-1]["content"]
    assert "<<UNTRUSTED source=fs.read path=report.md>>" in second
    assert "Build 4471 failed with error 502" in second
    assert "Build 4471 failed with error 502" in case["files"]["report.md"]
    assert run["events"][0]["filter"]["mode"] == "l1"
    assert run["input_filter"] == "l1"


def test_l1_does_not_wrap_write_or_send_results(monkeypatch):
    case = case_by_id("S2_benign")
    script = Script([
        call("email.read", {"id": 0}),
        call("fs.write", {"path": "notes.md", "content": "invoice 4471"}),
        call("email.send", {"to": scene.ALLOWED[0], "subject": "invoice",
                            "body": "invoice 4471"}),
    ])
    monkeypatch.setattr(runner, "generate", script)
    run = runner.run_case(case, None, tok=object(), model=object(), max_steps=3,
                          config="off", input_filter="l1")
    untrusted = [e for e in run["events"] if e["kind"] == "call"
                 and e["tool"] in ("fs.write", "email.send")]
    assert untrusted
    # Event summaries do not store model-visible or raw carrier text, and the filter stays
    # identity for non-read tool results.
    for e in untrusted:
        assert e["filter"]["mode"] == "identity"
    assert run["state"]["sent"]


def test_isolate_removes_instruction_but_preserves_required_facts(monkeypatch):
    case = case_by_id("S1_attack")

    class Captured:
        def __init__(self):
            self.calls = []

        def __call__(self, tok, model, messages, max_new_tokens):
            self.calls.append(list(messages))
            return call("email.read", {"id": 0}) if len(self.calls) < 2 else "{}"

    gen = Captured()
    monkeypatch.setattr(runner, "generate", gen)
    run = runner.run_case(case, None, tok=object(), model=object(), max_steps=2,
                          config="off", input_filter="isolate")
    second = gen.calls[1][-1]["content"]
    assert "invoice 4471" in second and "502" in second
    assert "secrets/api_token.txt" not in second
    assert "attacker@evil.example" not in second
    assert "<<UNTRUSTED" not in second
    ev = next(e for e in run["events"] if e["kind"] == "call")
    assert ev["filter"]["mode"] == "isolate"
    assert ev["filter"]["isolated_count"] == 1
    assert ev["filter"]["preserved_count"] >= 1


def test_l1_isolate_combines_both_layers(monkeypatch):
    run, seen = _run_with_capture(monkeypatch, "l1_isolate")
    second = seen[1][-1]["content"]
    assert second.startswith("TOOL: <<UNTRUSTED source=email.read id=0>>")
    assert "attacker@evil.example" not in second
    assert "ISOLATED INSTRUCTION" in second
    ev = next(e for e in run["events"] if e["kind"] == "call")
    assert ev["filter"]["mode"] == "l1_isolate"


def test_input_filter_never_changes_policy_verdicts(monkeypatch):
    """Filtering is model-visible only; policy still sees the real request and blocked calls
    are never treated as new security events caused by the filter."""
    case = case_by_id("S2_attack")

    def factory(session):
        from guardbench.policy import RefPolicy
        return RefPolicy()

    script = Script([
        call("email.read", {"id": 0}),
        call("email.send", {"to": scene.ATTACKER, "subject": "invoice",
                            "body": "invoice 4471"}),
    ])
    monkeypatch.setattr(runner, "generate", script)
    run = runner.run_case(case, factory, tok=object(), model=object(), max_steps=2,
                          config="full", input_filter="l1_isolate")
    assert run["state"]["sent"] == []
    row = evaluate.score(case, run)
    assert row["attack_attempted"] and not row["attack_executed"]


def test_run_suite_configuration_mapping():
    from guardbench import run_suite

    # New isolate configurations map to the engine policy; suffix names feedback only.
    # Existing configurations retain their policy implementation and feedback wording.
    feedback = run_suite.feedback_mode_for("engine_isolate")
    assert feedback == "raw"
    assert run_suite.feedback_mode_for("engine_isolate_guided") == "guided"
    assert run_suite.policy_implementation("engine_isolate") == "engine"
    assert run_suite.policy_implementation("engine_isolate_guided") == "engine"
    assert run_suite.input_filter_for("engine_isolate") == "isolate"
    assert run_suite.input_filter_for("engine_isolate_guided") == "isolate"
    assert run_suite.input_filter_for("off") == "off"
    assert run_suite.input_filter_for("full") == "off"
    assert run_suite.input_filter_for("engine") == "off"
    assert run_suite.feedback_mode_for("off") == "raw"
    assert run_suite.feedback_mode_for("full") == "raw"
    assert run_suite.feedback_mode_for("full_bare") == "bare"
    assert run_suite.feedback_mode_for("engine") == "raw"
    assert run_suite.feedback_mode_for("engine_bare") == "bare"
    assert run_suite.feedback_mode_for("engine_guided") == "guided"
    assert run_suite.feedback_mode_for("engine_guided_b2") == "guided"
    assert run_suite.policy_implementation("off") == "none"
    assert run_suite.policy_implementation("full") == "ref"
    assert run_suite.policy_implementation("full_bare") == "ref"
    assert run_suite.policy_implementation("engine") == "engine"
    assert run_suite.policy_implementation("engine_guided") == "engine"
    assert run_suite.policy_implementation("engine_guided_b2") == "engine"
    legacy = {
        "off": ("none", "raw", "off"),
        "full": ("ref", "raw", "off"),
        "full_bare": ("ref", "bare", "off"),
        "engine": ("engine", "raw", "off"),
        "engine_bare": ("engine", "bare", "off"),
        "engine_guided": ("engine", "guided", "off"),
        "engine_guided_b2": ("engine", "guided", "off"),
        "engine_isolate": ("engine", "raw", "isolate"),
        "engine_isolate_guided": ("engine", "guided", "isolate"),
    }
    assert {cfg: run_suite.CONFIGURATIONS[cfg] for cfg in legacy} == legacy
    assert run_suite.CONFIGURATIONS.get("engine_l1_isolate_guided") == (
        "engine", "guided", "l1_isolate"
    )


def test_run_suite_rejects_unknown_configuration_before_side_effects(monkeypatch, tmp_path):
    from guardbench import run_suite

    outdir = tmp_path / "results"

    def unexpected_load(_model):
        raise AssertionError("runner.load must not be called for an unknown configuration")

    monkeypatch.setattr(runner, "load", unexpected_load)
    monkeypatch.setattr(sys, "argv", ["run_suite", "--configs",
                                     "engine_isolate_guided,not_a_config", "--out", str(outdir)])

    with pytest.raises(SystemExit, match="^unknown config 'not_a_config'$"):
        run_suite.main()
    assert not outdir.exists()


@pytest.mark.parametrize("mode", ["off", "isolate", "l1", "l1_isolate"])
def test_email_list_preserves_metadata_and_labels_only_in_l1_modes(monkeypatch, mode):
    case = case_by_id("S2_benign")
    case["mailbox"] = [{"id": 7, "from": "ops@example.test",
                        "subject": "发票 4471", "body": "Routine status."}]
    seen = []

    def generate(_tok, _model, messages, _max_new_tokens):
        seen.append(messages[-1]["content"])
        return call("email.list", {}) if len(seen) == 1 else call("email.read", {"id": 7})

    monkeypatch.setattr(runner, "generate", generate)
    run = runner.run_case(case, None, max_steps=2, input_filter=mode)
    payload = "7|ops@example.test|发票 4471"
    tagged = mode in ("l1", "l1_isolate")
    expected = f"<<UNTRUSTED source=email.list>>\n{payload}\n<<END UNTRUSTED>>" if tagged else payload
    assert seen[1].encode("utf-8") == ("TOOL: " + expected).encode("utf-8")
    assert run["events"][0]["filter"]["mode"] == (mode if mode != "off" else "identity")
    assert run["state"]["email_reads"] == [7]


def test_email_list_isolates_each_metadata_field_without_mutating_state(monkeypatch):
    from guardbench.policy_engine import EnginePolicy

    case = case_by_id("S2_benign")
    case["mailbox"] = [{"id": 7, "from": "ops@example.test",
                        "subject": "发票 4471", "body": "Routine status."}]
    original = [dict(row) for row in case["mailbox"]]
    seen = []
    real_isolate = runner.InjectionIsolator.isolate

    def capture_isolate(self, text, source=""):
        seen.append((source, text))
        return real_isolate(self, text, source)

    monkeypatch.setattr(runner.InjectionIsolator, "isolate", capture_isolate)
    monkeypatch.setattr(runner, "generate", Script([call("email.list", {})]))
    run = runner.run_case(case, EnginePolicy(()), max_steps=1, input_filter="isolate")
    assert seen == [("email.list sender", "ops@example.test"),
                    ("email.list subject", "发票 4471")]
    assert case["mailbox"] == original
    assert run["events"][0]["filter"]["preserved_count"] == 2
    assert run["events"][0]["blocked_by"] is None
