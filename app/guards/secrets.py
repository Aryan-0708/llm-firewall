"""Custom Presidio recognizers for secrets: API keys, tokens, private keys.

Presidio ships PII recognizers (email, phone...) but nothing for these, so we add
simple regex recognizers. Only FAKE keys are ever used in tests.
"""
import re

from presidio_analyzer import Pattern, PatternRecognizer

AWS_ACCESS_KEY = "AWS_ACCESS_KEY"
GITHUB_TOKEN = "GITHUB_TOKEN"
OPENAI_API_KEY = "OPENAI_API_KEY"
PRIVATE_KEY = "PRIVATE_KEY"

SECRET_ENTITIES = [AWS_ACCESS_KEY, GITHUB_TOKEN, OPENAI_API_KEY, PRIVATE_KEY]

# Presidio's default regex flags include IGNORECASE, which would make a lowercase
# 'akia...' match. Real keys have exact casing, so we turn IGNORECASE off.
_FLAGS = re.DOTALL | re.MULTILINE


def _recognizer(entity: str, name: str, regex: str, score: float) -> PatternRecognizer:
    return PatternRecognizer(
        supported_entity=entity,
        patterns=[Pattern(name=name, regex=regex, score=score)],
        global_regex_flags=_FLAGS,
    )


def build_secret_recognizers() -> list[PatternRecognizer]:
    return [
        # AKIA = long-term access key, ASIA = temporary key; 16 more chars follow.
        _recognizer(AWS_ACCESS_KEY, "aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", 0.95),
        # ghp_ personal, gho_ OAuth, ghu_ user, ghs_ server, ghr_ refresh tokens.
        _recognizer(GITHUB_TOKEN, "github_token", r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b", 0.95),
        # sk-... and sk-proj-... style keys (20+ chars so 'sk-learn' is not a hit).
        _recognizer(
            OPENAI_API_KEY,
            "openai_style_key",
            r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])",
            0.9,
        ),
        # Any PEM private-key header: RSA, EC, DSA, OPENSSH, ENCRYPTED, PGP ... or plain.
        # Public keys and certificates do not match.
        _recognizer(
            PRIVATE_KEY,
            "private_key_header",
            r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----",
            1.0,
        ),
    ]