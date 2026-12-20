"""Tests for the JSON-lines audit log."""
import json
import logging
import re
import threading
from dataclasses import fields
from datetime import datetime, timezone

import pytest

from app.audit import AuditLog, AuditRecord, InputAudit, OutputAudit


def make_record(**overrides) -> AuditRecord:
    values = dict(
        request_id="req-1",
        http_status=200,
        model="llama3.2:1b",
        input=InputAudit(action="allow", risk_score=0.01, classifier_score=0.01),
        output=OutputAudit(action="allow"),
        guard_ms=12.3456,
        llm_ms=850.0,
        total_ms=870.5,
    )
    values.update(overrides)
    return AuditRecord(**values)


def read_lines(path):
    return path.read_text(encoding="utf-8").splitlines()


# ---------- what gets written ----------
def test_one_record_is_one_json_line(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.write(make_record())
    lines = read_lines(tmp_path / "audit.jsonl")
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["request_id"] == "req-1"
    assert entry["http_status"] == 200
    assert entry["model"] == "llama3.2:1b"
    assert entry["input"]["action"] == "allow"
    assert entry["latency_ms"] == {"guard": 12.35, "llm": 850.0, "total": 870.5}


def test_records_are_appended(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.write(make_record(request_id="a"))
    log.write(make_record(request_id="b"))
    assert [json.loads(line)["request_id"] for line in read_lines(tmp_path / "audit.jsonl")] == ["a", "b"]


def test_missing_folders_are_created(tmp_path):
    path = tmp_path / "logs" / "nested" / "audit.jsonl"
    AuditLog(path).write(make_record())
    assert path.exists()


def test_timestamp_is_utc_with_milliseconds(tmp_path):
    fixed = datetime(2026, 12, 5, 12, 30, 45, 123456, tzinfo=timezone.utc)
    log = AuditLog(tmp_path / "audit.jsonl", clock=lambda: fixed)
    log.write(make_record())
    assert json.loads(read_lines(tmp_path / "audit.jsonl")[0])["ts"] == "2026-12-05T12:30:45.123Z"


def test_default_clock_gives_a_utc_timestamp(tmp_path):
    AuditLog(tmp_path / "audit.jsonl").write(make_record())
    ts = json.loads(read_lines(tmp_path / "audit.jsonl")[0])["ts"]
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", ts)


def test_blocked_input_record(tmp_path):
    record = make_record(
        http_status=400,
        input=InputAudit(action="block", risk_score=0.9, rules_triggered=("ignore_previous_instructions",)),
        output=None,
    )
    AuditLog(tmp_path / "audit.jsonl").write(record)
    entry = json.loads(read_lines(tmp_path / "audit.jsonl")[0])
    assert entry["input"]["rules_triggered"] == ["ignore_previous_instructions"]
    assert entry["input"]["risk_score"] == 0.9
    assert entry["output"] is None  # the reply never reached the output guard


def test_output_findings_hold_only_type_and_score(tmp_path):
    record = make_record(
        output=OutputAudit(action="redact", findings=(("EMAIL_ADDRESS", 1.0), ("PHONE_NUMBER", 0.4)))
    )
    AuditLog(tmp_path / "audit.jsonl").write(record)
    findings = json.loads(read_lines(tmp_path / "audit.jsonl")[0])["output"]["findings"]
    assert findings == [
        {"entity_type": "EMAIL_ADDRESS", "score": 1.0},
        {"entity_type": "PHONE_NUMBER", "score": 0.4},
    ]


def test_a_guard_error_records_the_error_type_and_what_the_policy_did(tmp_path):
    record = make_record(
        http_status=503,
        output=OutputAudit(action="error", error_type="RuntimeError", fail_mode="block"),
    )
    AuditLog(tmp_path / "audit.jsonl").write(record)
    out = json.loads(read_lines(tmp_path / "audit.jsonl")[0])["output"]
    assert (out["action"], out["error_type"], out["fail_mode"]) == ("error", "RuntimeError", "block")


# ---------- safe by construction ----------
def test_the_record_has_no_field_that_could_hold_prompt_or_reply_text():
    assert {f.name for f in fields(AuditRecord)} == {
        "request_id", "http_status", "model", "input", "output", "guard_ms", "llm_ms", "total_ms",
    }
    assert {f.name for f in fields(InputAudit)} == {
        "action", "risk_score", "rules_triggered", "classifier_score", "error_type", "fail_mode",
    }
    assert {f.name for f in fields(OutputAudit)} == {"action", "findings", "error_type", "fail_mode"}


def test_the_written_line_has_exactly_the_expected_keys(tmp_path):
    AuditLog(tmp_path / "audit.jsonl").write(make_record())
    entry = json.loads(read_lines(tmp_path / "audit.jsonl")[0])
    assert set(entry) == {"ts", "request_id", "http_status", "model", "input", "output", "latency_ms"}


def test_newlines_cannot_split_or_forge_a_log_line(tmp_path):
    evil = make_record(
        request_id='x"\n{"forged":"line"}',
        input=InputAudit(action="block", rules_triggered=("rule\nwith newline",)),
    )
    AuditLog(tmp_path / "audit.jsonl").write(evil)
    lines = read_lines(tmp_path / "audit.jsonl")
    assert len(lines) == 1
    assert json.loads(lines[0])["request_id"] == 'x"\n{"forged":"line"}'


def test_non_ascii_text_is_escaped(tmp_path):
    AuditLog(tmp_path / "audit.jsonl").write(make_record(model="mod\u00e8le-\u4e2d\u6587"))
    line = read_lines(tmp_path / "audit.jsonl")[0]
    assert line.isascii()
    assert json.loads(line)["model"] == "mod\u00e8le-\u4e2d\u6587"


# ---------- reliability ----------
def test_a_failed_write_does_not_raise_and_logs_only_the_error_type(tmp_path, caplog):
    blocker = tmp_path / "blocker"
    blocker.write_text("I am a file, not a folder")
    log = AuditLog(blocker / "audit.jsonl")  # its parent "folder" is a file: writing must fail
    with caplog.at_level(logging.ERROR, logger="llm_firewall"):
        log.write(make_record(request_id="secret-looking-id"))  # must not raise
    assert "audit log write failed" in caplog.text
    assert "secret-looking-id" not in caplog.text
    assert str(blocker) not in caplog.text


def test_concurrent_writes_never_interleave(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")

    def worker(n):
        for i in range(25):
            log.write(make_record(request_id=f"t{n}-{i}"))

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    lines = read_lines(tmp_path / "audit.jsonl")
    assert len(lines) == 500
    assert len({json.loads(line)["request_id"] for line in lines}) == 500  # all valid, none lost