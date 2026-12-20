"""Settings (environment variables) and the security policy (policy.yaml)."""
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError


# ---------- Settings: where Ollama is, which model ----------
@dataclass(frozen=True)
class Settings:
    # Inside Docker, set OLLAMA_URL to http://host.docker.internal:11434
    # (or the compose service name) instead of localhost.
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2:1b"
    ollama_timeout_seconds: float = 120.0  # local LLMs on CPU can be slow


def load_settings() -> Settings:
    defaults = Settings()
    return Settings(
        ollama_url=os.getenv("OLLAMA_URL", defaults.ollama_url),
        ollama_model=os.getenv("OLLAMA_MODEL", defaults.ollama_model),
        ollama_timeout_seconds=float(
            os.getenv("OLLAMA_TIMEOUT_SECONDS", defaults.ollama_timeout_seconds)
        ),
    )


# ---------- Policy: what the guards do (app/policy.yaml) ----------
POLICY_PATH = Path(__file__).parent / "policy.yaml"

InputAction = Literal["block", "log_only"]  # we never rewrite prompts, so no "redact"
OutputAction = Literal["redact", "block", "log_only"]
FailMode = Literal["block", "allow"]  # what to do if a guard crashes


class _Strict(BaseModel):
    # A typo in a key must stop the app, not silently weaken the policy.
    model_config = ConfigDict(extra="forbid")


class InputGuardPolicy(_Strict):
    threshold: float = Field(0.5, gt=0, le=1)  # block when risk score >= threshold
    classifier_action: InputAction = "block"  # when the classifier alone reaches it
    on_error: FailMode = "block"
    rules: dict[str, InputAction] = {}  # per regex rule; a rule not listed = block


class OutputGuardPolicy(_Strict):
    min_score: float = Field(0.5, ge=0, le=1)
    entity_min_scores: dict[str, float] = {}  # per-entity override of min_score
    on_error: FailMode = "block"
    entities: dict[str, OutputAction]  # ONLY these entity types are detected


class AuditPolicy(_Strict):
    path: str = "logs/audit.jsonl"


class Policy(_Strict):
    input_guard: InputGuardPolicy = Field(default_factory=InputGuardPolicy)
    output_guard: OutputGuardPolicy  # required: it must be written down on purpose
    audit: AuditPolicy = Field(default_factory=AuditPolicy)


class PolicyError(ValueError):
    """The policy file is missing, unreadable or invalid. The app refuses to start."""


def load_policy(path: str | Path | None = None) -> Policy:
    """Load and validate the policy. Order: argument, POLICY_PATH env var, default file."""
    path = Path(path or os.getenv("POLICY_PATH") or POLICY_PATH)
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"Cannot read policy file {path}: {exc.strerror or exc}") from exc
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise PolicyError(f"Policy file {path} is not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise PolicyError(f"Policy file {path} must contain sections such as 'input_guard:'")
    try:
        return Policy.model_validate(data)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(part) for part in e['loc'])}: {e['msg']}" for e in exc.errors()
        )
        raise PolicyError(f"Invalid policy {path}: {problems}") from exc