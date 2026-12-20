"""Structured JSON audit log: one line per /chat request.

SAFE BY CONSTRUCTION: a record has no free-text fields. It holds only rule names,
entity types, scores, numbers and exception CLASS names. Prompts, replies and matched
text can never be written, because there is no field to put them in. (A test fails if
someone adds one.)
"""
import json
import logging
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

logger = logging.getLogger("llm_firewall")


@dataclass(frozen=True)
class InputAudit:
    action: str  # "allow" | "block" | "log_only" | "error"
    risk_score: float | None = None
    rules_triggered: tuple[str, ...] = ()  # regex rule NAMES
    classifier_score: float | None = None
    error_type: str | None = None  # exception class NAME only, never its message
    fail_mode: str | None = None  # "block" | "allow": what the policy did about the error


@dataclass(frozen=True)
class OutputAudit:
    action: str  # "allow" | "log_only" | "redact" | "block" | "error"
    findings: tuple[tuple[str, float], ...] = ()  # (entity type, score): never the text
    error_type: str | None = None
    fail_mode: str | None = None


@dataclass(frozen=True)
class AuditRecord:
    request_id: str
    http_status: int
    model: str
    input: InputAudit
    output: OutputAudit | None = None  # None = the reply never reached the output guard
    guard_ms: float | None = None  # time spent in the guards (input + output)
    llm_ms: float | None = None  # time spent waiting for Ollama
    total_ms: float | None = None

    def to_dict(self) -> dict:
        def ms(value: float | None) -> float | None:
            return None if value is None else round(value, 2)

        return {
            "request_id": self.request_id,
            "http_status": self.http_status,
            "model": self.model,
            "input": {
                "action": self.input.action,
                "risk_score": self.input.risk_score,
                "rules_triggered": list(self.input.rules_triggered),
                "classifier_score": self.input.classifier_score,
                "error_type": self.input.error_type,
                "fail_mode": self.input.fail_mode,
            },
            "output": None
            if self.output is None
            else {
                "action": self.output.action,
                "findings": [
                    {"entity_type": entity, "score": score}
                    for entity, score in self.output.findings
                ],
                "error_type": self.output.error_type,
                "fail_mode": self.output.fail_mode,
            },
            "latency_ms": {
                "guard": ms(self.guard_ms),
                "llm": ms(self.llm_ms),
                "total": ms(self.total_ms),
            },
        }


class AuditLog:
    """Appends one JSON object per line (JSON Lines) to a file."""

    def __init__(self, path: str | Path, clock: Callable[[], datetime] | None = None):
        self.path = Path(path)
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()  # one line at a time, even from several threads

    def write(self, record: AuditRecord) -> None:
        """Never raises: a broken audit log must not change an answer that is already
        decided. The failure is reported on the console (error type only)."""
        try:
            ts = self._clock().isoformat(timespec="milliseconds").replace("+00:00", "Z")
            # json.dumps escapes newlines and non-ASCII, so one record is always one line.
            line = json.dumps({"ts": ts, **record.to_dict()}, separators=(",", ":"))
            with self._lock:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(line + "\n")
        except Exception as exc:  # noqa: BLE001 - see docstring
            logger.error(
                "audit log write failed (error_type=%s); the response is unchanged",
                type(exc).__name__,
            )