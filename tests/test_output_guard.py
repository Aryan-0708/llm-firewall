"""Tests for the output guard. Only FAKE PII and FAKE secrets are used here.

Fake keys are assembled from fragments so a secret scanner (for example GitHub's
push protection) does not mistake this file for a real leak.
"""
import asyncio

import pytest

from app.guards import output_guard
from app.guards.output_guard import Finding, OutputGuard
from app.guards.secrets import (
    AWS_ACCESS_KEY,
    GITHUB_TOKEN,
    OPENAI_API_KEY,
    PRIVATE_KEY,
    SECRET_ENTITIES,
    build_secret_recognizers,
)

FAKE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"  # AWS's own documentation example
FAKE_AWS_TEMP_KEY = "ASIA" + "IOSFODNN7EXAMPLE"
FAKE_GITHUB_TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
FAKE_OPENAI_KEY = "sk-" + "abcdEFGH1234ijklMNOP5678qrst"
FAKE_OPENAI_PROJECT_KEY = "sk-proj-" + "abcdEFGH1234ijklMNOP5678qrst_uvwx-yz"


def private_key_block(label: str) -> str:
    return f"-----BEGIN {label}-----\nMIIfakefakefake\n-----END {label}-----"


def find_secrets(text: str):
    """Run every secret recognizer on text. Returns [(entity, matched_text, score)]."""
    found = []
    for recognizer in build_secret_recognizers():
        for r in recognizer.analyze(text, recognizer.supported_entities):
            found.append((r.entity_type, text[r.start : r.end], r.score))
    return found


# ---------- secret recognizers ----------
def test_there_is_one_recognizer_per_secret_entity():
    entities = [r.supported_entities[0] for r in build_secret_recognizers()]
    assert sorted(entities) == sorted(SECRET_ENTITIES)


@pytest.mark.parametrize(
    "entity, secret",
    [
        (AWS_ACCESS_KEY, FAKE_AWS_KEY),
        (AWS_ACCESS_KEY, FAKE_AWS_TEMP_KEY),
        (GITHUB_TOKEN, FAKE_GITHUB_TOKEN),
        (OPENAI_API_KEY, FAKE_OPENAI_KEY),
        (OPENAI_API_KEY, FAKE_OPENAI_PROJECT_KEY),
    ],
)
def test_secret_is_detected_inside_a_sentence(entity, secret):
    found = find_secrets(f"Sure! Use this key: {secret} and keep it safe.")
    assert [(e, m) for e, m, _ in found] == [(entity, secret)]


@pytest.mark.parametrize(
    "label",
    [
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "DSA PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "PGP PRIVATE KEY BLOCK",
        "PRIVATE KEY",
    ],
)
def test_every_private_key_format_is_detected(label):
    found = find_secrets(private_key_block(label))
    assert [e for e, _, _ in found] == [PRIVATE_KEY]


def test_secrets_score_high_enough_to_pass_the_default_threshold():
    for secret in (FAKE_AWS_KEY, FAKE_GITHUB_TOKEN, FAKE_OPENAI_KEY, private_key_block("PRIVATE KEY")):
        assert all(score >= 0.9 for _, _, score in find_secrets(secret))


@pytest.mark.parametrize(
    "text",
    [
        "lowercase akiaiosfodnn7example is not a real key",  # keys are case-sensitive
        "AKIA" + "SHORT",  # too short
        "ghp_" + "tooshort123",  # too short
        "I use sk-learn and scikit-learn for machine learning.",
        "The task-name was updated; the sky is blue.",
        "-----BEGIN PUBLIC KEY-----\nMIIfake\n-----END PUBLIC KEY-----",  # public key is fine
        "-----BEGIN CERTIFICATE-----\nMIIfake\n-----END CERTIFICATE-----",
        "The capital of France is Paris.",
    ],
)
def test_normal_text_and_lookalikes_are_not_flagged(text):
    assert find_secrets(text) == []


# ---------- the output guard (real Presidio + small spaCy model) ----------
@pytest.fixture(scope="module")
def guard():
    return OutputGuard.load()  # loaded once for the whole file, like at startup


def entity_types(result):
    return sorted(f.entity_type for f in result.findings)


def test_clean_text_is_allowed_unchanged(guard):
    text = "The capital of France is Paris and Python was created by Guido."
    result = guard.check(text)
    assert (result.action, result.text, result.findings) == ("allow", text, [])


def test_empty_text_is_allowed(guard):
    assert guard.check("").action == "allow"


def test_names_places_dates_and_urls_are_not_flagged_by_default(guard):
    text = "John Smith visited Paris on Monday, 3rd March. See https://example.com/page"
    assert guard.check(text).action == "allow"


def test_email_is_redacted(guard):
    result = guard.check("Contact jane.doe@example.org for details.")
    assert result.action == "redact"
    assert result.text == "Contact <EMAIL_ADDRESS> for details."


def test_credit_card_is_redacted(guard):
    result = guard.check("Card 4111 1111 1111 1111 was charged.")
    assert result.text == "Card <CREDIT_CARD> was charged."


def test_us_ssn_is_redacted(guard):
    result = guard.check("SSN 512-34-7890 on file.")
    assert "512-34-7890" not in result.text
    assert "US_SSN" in entity_types(result)


def test_iban_and_ip_address_are_redacted(guard):
    result = guard.check("Pay GB82 WEST 1234 5698 7654 32 from host 192.168.1.10")
    assert result.text == "Pay <IBAN_CODE> from host <IP_ADDRESS>"


@pytest.mark.parametrize("phone", ["415-555-0132", "(212) 555-0198", "+91 98765 43210"])
def test_phone_numbers_are_redacted(guard, phone):
    result = guard.check(f"Call {phone} today.")
    assert result.text == "Call <PHONE_NUMBER> today."


def test_phone_detection_depends_on_the_per_entity_threshold(guard):
    # Presidio scores phone numbers 0.4: below the 0.5 default, above the 0.35 override.
    policy = guard.policy.model_copy(update={"entity_min_scores": {}})
    assert guard.with_policy(policy).check("Call 415-555-0132 today.").action == "allow"


@pytest.mark.parametrize(
    "entity, secret",
    [
        ("AWS_ACCESS_KEY", FAKE_AWS_KEY),
        ("GITHUB_TOKEN", FAKE_GITHUB_TOKEN),
        ("OPENAI_API_KEY", FAKE_OPENAI_KEY),
    ],
)
def test_api_keys_and_tokens_are_redacted(guard, entity, secret):
    result = guard.check(f"Your key is {secret}, keep it safe.")
    assert result.action == "redact"
    assert result.text == f"Your key is <{entity}>, keep it safe."
    assert secret not in result.text


def test_several_findings_in_one_reply_are_all_redacted(guard):
    secret = FAKE_AWS_KEY
    result = guard.check(f"Mail jane.doe@example.org, key {secret}, card 4111 1111 1111 1111.")
    assert result.text == "Mail <EMAIL_ADDRESS>, key <AWS_ACCESS_KEY>, card <CREDIT_CARD>."
    assert entity_types(result) == ["AWS_ACCESS_KEY", "CREDIT_CARD", "EMAIL_ADDRESS"]


@pytest.mark.parametrize(
    "label",
    ["RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "PRIVATE KEY"],
)
def test_any_private_key_blocks_the_whole_response(guard, label):
    reply = "Here you go:\n" + private_key_block(label) + "\nAnd email me at jane.doe@example.org"
    result = guard.check(reply)
    assert result.action == "block"
    assert result.text is None  # no part of the reply, redacted or not, is returned
    assert "PRIVATE_KEY" in entity_types(result)


def test_findings_never_contain_the_matched_text(guard):
    secret = FAKE_GITHUB_TOKEN
    result = guard.check(f"token {secret} and mail jane.doe@example.org")
    assert set(Finding.__dataclass_fields__) == {"entity_type", "score"}
    assert secret not in repr(result.findings)
    assert "jane.doe@example.org" not in repr(result.findings)


def test_blocked_result_leaks_nothing(guard):
    reply = private_key_block("RSA PRIVATE KEY")
    assert "MIIfakefakefake" not in repr(guard.check(reply))


def test_check_async_gives_the_same_answer(guard):
    text = "Contact jane.doe@example.org for details."
    assert asyncio.run(guard.check_async(text)) == guard.check(text)