"""Tests: the output guard follows the policy (entities, actions, minimum scores)."""
import pytest

from app.config import OutputGuardPolicy, PolicyError
from app.guards.output_guard import OutputGuard

EMAIL = "jane.doe@example.org"
CARD = "4111 1111 1111 1111"
SSN = "512-34-7890"


@pytest.fixture(scope="module")
def guard():
    return OutputGuard.load()  # default policy; loaded once for this file


def pol(entities: dict, **kwargs) -> OutputGuardPolicy:
    return OutputGuardPolicy(entities=entities, **kwargs)


def types(result):
    return sorted(f.entity_type for f in result.findings)


# ---------- per-entity actions ----------
def test_log_only_entity_is_reported_but_the_text_is_unchanged(guard):
    g = guard.with_policy(pol({"EMAIL_ADDRESS": "log_only"}))
    text = f"Mail {EMAIL} please."
    result = g.check(text)
    assert (result.action, result.text) == ("log_only", text)
    assert types(result) == ["EMAIL_ADDRESS"]


def test_mixed_actions_redact_one_entity_and_leave_the_log_only_one(guard):
    g = guard.with_policy(pol({"EMAIL_ADDRESS": "log_only", "CREDIT_CARD": "redact"}))
    result = g.check(f"Mail {EMAIL}, card {CARD}.")
    assert result.action == "redact"
    assert result.text == f"Mail {EMAIL}, card <CREDIT_CARD>."
    assert types(result) == ["CREDIT_CARD", "EMAIL_ADDRESS"]  # both are recorded


def test_an_entity_set_to_block_blocks_the_whole_reply(guard):
    g = guard.with_policy(pol({"IP_ADDRESS": "block"}))
    result = g.check("The server is at 192.168.1.10 today.")
    assert (result.action, result.text) == ("block", None)
    assert types(result) == ["IP_ADDRESS"]


def test_block_beats_redact(guard):
    g = guard.with_policy(pol({"IP_ADDRESS": "block", "EMAIL_ADDRESS": "redact"}))
    result = g.check(f"Mail {EMAIL} from host 192.168.1.10")
    assert (result.action, result.text) == ("block", None)


# ---------- which entities are detected ----------
def test_entities_not_in_the_policy_are_not_detected(guard):
    g = guard.with_policy(pol({"EMAIL_ADDRESS": "redact"}))
    text = f"Card {CARD}, key AKIA" + "IOSFODNN7EXAMPLE"
    result = g.check(text)
    assert (result.action, result.text) == ("allow", text)


def test_an_empty_entity_list_detects_nothing_not_everything(guard):
    # Presidio itself treats an empty list as "look for everything".
    g = guard.with_policy(pol({}))
    text = f"Mail {EMAIL}, card {CARD}"
    result = g.check(text)
    assert (result.action, result.text, result.findings) == ("allow", text, [])


def test_person_can_be_opted_in_by_name(guard):
    text = "My name is John Smith and I live here."
    assert guard.check(text).action == "allow"  # not detected by default
    g = guard.with_policy(pol({"PERSON": "redact"}))
    result = g.check(text)
    assert "John Smith" not in result.text
    assert "<PERSON>" in result.text


# ---------- minimum scores ----------
def test_min_score_can_be_raised(guard):
    # Presidio scores an email 1.0 but a US SSN 0.85.
    g = guard.with_policy(pol({"EMAIL_ADDRESS": "redact", "US_SSN": "redact"}, min_score=0.9))
    result = g.check(f"Mail {EMAIL}, SSN {SSN}.")
    assert "<EMAIL_ADDRESS>" in result.text
    assert SSN in result.text  # 0.85 < 0.9, so it is no longer detected


def test_per_entity_min_score_overrides_the_general_one(guard):
    base = {"PHONE_NUMBER": "redact"}
    detected = guard.with_policy(pol(base, entity_min_scores={"PHONE_NUMBER": 0.35}))
    ignored = guard.with_policy(pol(base, entity_min_scores={"PHONE_NUMBER": 0.5}))
    assert detected.check("Call 415-555-0132 today.").action == "redact"
    assert ignored.check("Call 415-555-0132 today.").action == "allow"


def test_a_score_exactly_at_the_minimum_is_detected(guard):
    g = guard.with_policy(pol({"PHONE_NUMBER": "redact"}, entity_min_scores={"PHONE_NUMBER": 0.4}))
    assert g.check("Call 415-555-0132 today.").action == "redact"  # the phone score is 0.4


# ---------- unknown names are rejected at startup ----------
def test_default_policy_names_are_all_valid(guard):
    assert guard.policy.entities["PRIVATE_KEY"] == "block"  # loading it already validated names


def test_unknown_entity_name_is_rejected_and_supported_names_are_listed(guard):
    with pytest.raises(PolicyError, match="EMAIL_ADRESS") as excinfo:
        guard.with_policy(pol({"EMAIL_ADRESS": "redact"}))
    assert "EMAIL_ADDRESS" in str(excinfo.value)


def test_unknown_name_in_entity_min_scores_is_rejected(guard):
    with pytest.raises(PolicyError, match="PHONE_NUMBR"):
        guard.with_policy(pol({"PHONE_NUMBER": "redact"}, entity_min_scores={"PHONE_NUMBR": 0.3}))


# ---------- findings stay free of matched text, whatever the action ----------
def test_log_only_findings_do_not_contain_the_matched_text(guard):
    g = guard.with_policy(pol({"EMAIL_ADDRESS": "log_only"}))
    assert EMAIL not in repr(g.check(f"Mail {EMAIL} please.").findings)