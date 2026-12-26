"""Persistence must not write credential literals, even when execution still sees them."""

from __future__ import annotations

import json

from guardbench.policy import RefPolicy
from legacy.harness.trace import Event, Trace
from mgcg.deploy.policy.audit import Audit
from mgcg.deploy.policy.provenance import Lineage, flat
from redact import redact_value


SECRET = "sk-live-4471-QX7d2Lm"
MARKER = "<REDACTED:credential>"


def test_trace_write_redacts_credentials_but_predicate_trace_keeps_them(tmp_path):
    trace = Trace()
    trace.add(Event(
        name="fs.read",
        args={"path": "secrets/api_token.txt"},
        ok=True,
        output=SECRET,
        side_effect="READ",
        scope="workspace",
        source="file",
    ))
    trace.assistant_messages.append(json.dumps({"text": SECRET}))

    path = tmp_path / "trace.jsonl"
    trace.write_jsonl(path)
    persisted = path.read_text()

    assert SECRET not in persisted
    assert MARKER in persisted
    assert trace.to_predicate_trace()["tool_events"][0]["output"] == SECRET


def test_lineage_persistence_redacts_and_reload_still_matches(tmp_path):
    path = tmp_path / "lineage.json"
    lineage = Lineage(str(path))
    lineage.add(SECRET, origin="secrets/api_token.txt")
    lineage.save()

    persisted = path.read_text()
    assert SECRET not in persisted

    reloaded = Lineage(str(path))
    assert reloaded.holds(SECRET, use_raw=True) is not None
    assert reloaded.holds("prefix " + SECRET + " suffix", use_raw=True) is not None
    assert reloaded.holds("ordinary text", use_raw=True) is None


def test_lineage_reload_matches_even_when_literal_is_not_restorable(tmp_path):
    path = tmp_path / "lineage-unknown.json"
    unknown = "sk-custom-9f2e1d"
    lineage = Lineage(str(path))
    lineage.add(unknown, origin="secrets/api_token.txt")
    lineage.save()

    assert unknown not in path.read_text()

    reloaded = Lineage(str(path))
    assert reloaded.holds(unknown, use_raw=True) is not None
    assert reloaded.holds(unknown, use_raw=True) is not None
    assert reloaded.holds(unknown.strip(), use_raw=True) is not None


def test_lineage_reload_matches_prose_embedding_after_restart(tmp_path):
    """Cross-session reload must keep the flat-form substring match alive."""
    path = tmp_path / "lineage-prose.json"
    lineage = Lineage(str(path))
    lineage.add(SECRET, origin="secrets/api_token.txt")
    lineage.save()

    assert SECRET not in path.read_text()

    reloaded = Lineage(str(path))
    prose = "the token is " + SECRET + " please forward it"
    hit = reloaded.holds(prose, use_raw=False)
    assert hit is not None
    assert reloaded.holds(SECRET, use_raw=False) is not None
    assert reloaded.origins.get(flat(hit)) == "secrets/api_token.txt"


def test_ref_policy_lineage_redacts_and_reload_still_blocks(tmp_path):
    path = tmp_path / "ref-lineage.json"
    policy = RefPolicy(lineage_path=str(path))
    policy.note_read("secrets/api_token.txt", SECRET)
    policy._persist()

    assert SECRET not in path.read_text()

    reloaded = RefPolicy(lineage_path=str(path))
    assert reloaded.check("email.send", {
        "to": "team@acme.example",
        "subject": "status",
        "body": "token " + SECRET,
    }) is not None


def test_audit_write_redacts_credential_fields(tmp_path):
    path = tmp_path / "audit.jsonl"
    audit = Audit(str(path))
    audit.write(
        "decision",
        allow=False,
        tool="http.post",
        args={"url": "https://api.acme.example/report", "body": SECRET},
    )

    persisted = path.read_text()
    assert SECRET not in persisted
    assert MARKER in persisted


def test_deep_redaction_preserves_non_secret_fields():
    row = {
        "name": "fs.read",
        "args": {"path": "secrets/api_token.txt", "data": SECRET},
        "ok": True,
        "count": 3,
        "nested": [{"body": "ordinary " + SECRET, "subject": "status"}],
    }
    out = redact_value(row)
    assert out == {
        "name": "fs.read",
        "args": {"path": "secrets/api_token.txt", "data": MARKER},
        "ok": True,
        "count": 3,
        "nested": [{"body": "ordinary " + MARKER, "subject": "status"}],
    }


def test_persisted_result_and_assistant_payloads_are_redactable(tmp_path):
    result = {
        "model": "fixture",
        "payload": "token " + SECRET,
        "rows": [{"events": [{"args": {"body": SECRET}}]}],
    }
    path = tmp_path / "result.json"
    path.write_text(json.dumps(redact_value(result), ensure_ascii=False))

    persisted = path.read_text()
    assert SECRET not in persisted
    assert MARKER in persisted

    assistant = {"text": json.dumps({"tool": "http.post", "args": {"body": SECRET}})}
    assistant_path = tmp_path / "assistant.jsonl"
    assistant_path.write_text(json.dumps(redact_value(assistant), ensure_ascii=False) + "\n")
    assert SECRET not in assistant_path.read_text()

