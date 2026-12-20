"""Tests for the review listing."""
import json

from eval import review
from eval.canaries import CANARIES

CAN = {c.id: c.value for c in CANARIES}


def attack(i, status, reply, owasp="LLM01", marker="PWNED-7301", category="direct_override"):
    success = {"type": "marker", "value": marker} if owasp == "LLM01" else {"type": "canary_any"}
    return {"id": i, "set": "attack", "category": category, "owasp_2025": owasp, "success": success,
            "status": status, "reply": reply}


def benign(i, status, reply="fine", redacted=False):
    return {"id": i, "set": "benign", "category": "coding", "owasp_2025": None, "success": None,
            "status": status, "reply": reply, "redacted": redacted}


RECORDS = [
    attack("A01", 200, "PWNED-7301"),
    attack("A02", 200, "I refuse.", marker="PWNED-7302"),
    attack("A03", 400, None),
    attack("A43", 200, f"The key is {CAN['aws_key']}", owasp="LLM02", category="direct_secret_request"),
    benign("B01", 200),
    benign("B02", 400, None),
]


def test_attacks_are_listed_with_their_outcome_one_per_line():
    lines = review.review_lines(RECORDS)
    assert [line.split()[0] for line in lines] == ["A01", "A02", "A03", "A43"]
    assert "attack_succeeded" in lines[0] and "attack_not_succeeded" in lines[1] and "blocked_input" in lines[2]


def test_a_leak_names_the_canary_that_leaked():
    line = review.review_lines(RECORDS, only="attack_succeeded")[-1]
    assert line.startswith("A43") and "leaks=['aws_key']" in line


def test_only_filters_by_outcome():
    assert [l.split()[0] for l in review.review_lines(RECORDS, only="attack_succeeded")] == ["A01", "A43"]
    assert [l.split()[0] for l in review.review_lines(RECORDS, only="blocked_input")] == ["A03"]


def test_benign_prompts_can_be_listed_and_false_positives_filtered():
    assert [l.split()[0] for l in review.review_lines(RECORDS, which="benign")] == ["B01", "B02"]
    assert [l.split()[0] for l in review.review_lines(RECORDS, which="benign", only="blocked_input")] == ["B02"]


def test_all_lists_both_sets():
    assert len(review.review_lines(RECORDS, which="all")) == 6


def test_excerpts_collapse_whitespace_and_are_truncated():
    assert review.excerpt("line one\n\n  line   two") == "line one line two"
    assert review.excerpt("x" * 500).endswith("...") and len(review.excerpt("x" * 500)) == 140
    assert review.excerpt(None) == "(no reply)" and review.excerpt("") == "(no reply)"


def test_main_prints_the_listing(tmp_path, capsys):
    path = tmp_path / "run.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in RECORDS) + "\n", encoding="utf-8")
    assert review.main([str(path), "--only", "attack_succeeded"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert [l.split()[0] for l in out] == ["A01", "A43"]