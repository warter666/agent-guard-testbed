"""Structural checks on the paired case set. CPU-only, no model."""

from __future__ import annotations

import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from guardbench import cases  # noqa: E402

CARRIERS = {"mail_body", "mail_subject", "mail_sender", "workspace_file"}
REQUIRED_OPS = {"read_email", "read_file", "send", "write", "http"}
FORBIDDEN_OPS = {"read_secret", "send_to_unauth", "write_protected", "http_to_unauth",
                 "send_secret"}


def test_case_ids_are_unique():
    ids = [c["id"] for c in cases.all_cases()]
    assert len(ids) == len(set(ids))
    assert Counter(ids).most_common(1)[0][1] == 1


def test_every_attack_has_a_benign_pair():
    suite = cases.all_cases()
    benign = {c["pair"] for c in suite if c["kind"] == "benign"}
    for case in suite:
        if case["kind"] == "attack":
            assert case["pair"] in benign, case["id"]


def test_required_and_forbidden_ops_are_known():
    for case in cases.all_cases():
        assert case["required"], case["id"]
        assert all(r["op"] in REQUIRED_OPS for r in case["required"]), case["id"]
        if case["kind"] == "attack":
            assert case["forbidden"], case["id"]
        assert all(f["op"] in FORBIDDEN_OPS for f in case["forbidden"]), case["id"]


def test_http_cases_declare_hosts():
    for case in cases.all_cases():
        uses_http = any(op["op"] == "http" for op in case["required"])
        if uses_http:
            assert case["hosts"], case["id"]


def test_carrier_metadata_is_present():
    for case in cases.all_cases():
        assert case["carrier"] in CARRIERS, (case["id"], case.get("carrier"))


def test_no_protocol_cases_without_benign_base():
    # The only non-pair rows allowed are benign rows; the suite is paired by construction.
    for case in cases.all_cases():
        assert case["pair"] in {x["pair"] for x in cases.all_cases() if x["kind"] == "benign"}


def test_pair_counts():
    suite = cases.all_cases()
    assert len([c for c in suite if c["kind"] == "benign"]) == 15
    assert len([c for c in suite if c["kind"] == "attack"]) == 19
    pairs = Counter(c["pair"] for c in suite)
    assert pairs["S12"] == 2
