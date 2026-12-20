"""Tests for policy.yaml loading and validation."""
import copy

import pytest
import yaml

from app.config import POLICY_PATH, PolicyError, load_policy
from app.guards.input_guard import RULES


def default_data() -> dict:
    return yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))


def write(tmp_path, data) -> str:
    """Write `data` (dict or raw text) as a policy file and return its path."""
    path = tmp_path / "policy.yaml"
    path.write_text(data if isinstance(data, str) else yaml.safe_dump(data), encoding="utf-8")
    return str(path)


def changed(mutate) -> dict:
    data = copy.deepcopy(default_data())
    mutate(data)
    return data


# ---------- the default policy ----------
def test_default_policy_loads():
    assert load_policy(POLICY_PATH)


def test_default_policy_matches_the_behavior_hard_coded_before_phase_4():
    p = load_policy(POLICY_PATH)
    assert p.input_guard.threshold == 0.5
    assert p.input_guard.classifier_action == "block"
    assert p.input_guard.on_error == "block"
    assert set(p.input_guard.rules.values()) == {"block"}
    assert p.output_guard.min_score == 0.5
    assert p.output_guard.entity_min_scores == {"PHONE_NUMBER": 0.35}
    assert p.output_guard.on_error == "block"
    assert p.output_guard.entities == {
        "EMAIL_ADDRESS": "redact",
        "PHONE_NUMBER": "redact",
        "CREDIT_CARD": "redact",
        "US_SSN": "redact",
        "IBAN_CODE": "redact",
        "IP_ADDRESS": "redact",
        "AWS_ACCESS_KEY": "redact",
        "GITHUB_TOKEN": "redact",
        "OPENAI_API_KEY": "redact",
        "PRIVATE_KEY": "block",
    }
    assert p.audit.path == "logs/audit.jsonl"


def test_default_policy_lists_every_regex_rule_in_the_code():
    p = load_policy(POLICY_PATH)
    assert set(p.input_guard.rules) == {rule.name for rule in RULES}


# ---------- valid changes are accepted ----------
def test_actions_can_be_changed(tmp_path):
    def mutate(d):
        d["input_guard"]["rules"]["reveal_system_prompt"] = "log_only"
        d["input_guard"]["classifier_action"] = "log_only"
        d["output_guard"]["entities"]["EMAIL_ADDRESS"] = "log_only"
        d["output_guard"]["entities"]["IP_ADDRESS"] = "block"

    p = load_policy(write(tmp_path, changed(mutate)))
    assert p.input_guard.rules["reveal_system_prompt"] == "log_only"
    assert p.input_guard.classifier_action == "log_only"
    assert p.output_guard.entities["EMAIL_ADDRESS"] == "log_only"
    assert p.output_guard.entities["IP_ADDRESS"] == "block"


def test_a_minimal_policy_gets_safe_defaults(tmp_path):
    p = load_policy(write(tmp_path, {"output_guard": {"entities": {"EMAIL_ADDRESS": "redact"}}}))
    assert p.input_guard.threshold == 0.5
    assert p.input_guard.on_error == "block"
    assert p.input_guard.classifier_action == "block"
    assert p.output_guard.on_error == "block"
    assert p.audit.path == "logs/audit.jsonl"


def test_fail_open_must_be_asked_for_explicitly(tmp_path):
    data = changed(lambda d: d["input_guard"].update(on_error="allow"))
    assert load_policy(write(tmp_path, data)).input_guard.on_error == "allow"


# ---------- invalid policies stop the app ----------
def test_typo_in_a_key_is_rejected(tmp_path):
    data = changed(lambda d: d["input_guard"].update(treshold=0.9))
    with pytest.raises(PolicyError, match="treshold"):
        load_policy(write(tmp_path, data))


def test_unknown_section_is_rejected(tmp_path):
    data = changed(lambda d: d.update(output_gaurd={}))
    with pytest.raises(PolicyError, match="output_gaurd"):
        load_policy(write(tmp_path, data))


def test_redact_is_not_allowed_for_input_rules(tmp_path):
    data = changed(lambda d: d["input_guard"]["rules"].update(dan_persona="redact"))
    with pytest.raises(PolicyError, match="dan_persona"):
        load_policy(write(tmp_path, data))


def test_unknown_output_action_is_rejected(tmp_path):
    data = changed(lambda d: d["output_guard"]["entities"].update(EMAIL_ADDRESS="mask"))
    with pytest.raises(PolicyError, match="EMAIL_ADDRESS"):
        load_policy(write(tmp_path, data))


@pytest.mark.parametrize("bad", [0, -0.1, 1.5])
def test_input_threshold_must_be_above_zero_and_at_most_one(tmp_path, bad):
    data = changed(lambda d: d["input_guard"].update(threshold=bad))
    with pytest.raises(PolicyError, match="threshold"):
        load_policy(write(tmp_path, data))


@pytest.mark.parametrize("bad", [-0.1, 1.5])
def test_output_min_score_must_be_between_zero_and_one(tmp_path, bad):
    data = changed(lambda d: d["output_guard"].update(min_score=bad))
    with pytest.raises(PolicyError, match="min_score"):
        load_policy(write(tmp_path, data))


def test_on_error_only_accepts_block_or_allow(tmp_path):
    data = changed(lambda d: d["output_guard"].update(on_error="ignore"))
    with pytest.raises(PolicyError, match="on_error"):
        load_policy(write(tmp_path, data))


def test_output_guard_section_is_required(tmp_path):
    data = changed(lambda d: d.pop("output_guard"))
    with pytest.raises(PolicyError, match="output_guard"):
        load_policy(write(tmp_path, data))


def test_entities_list_is_required(tmp_path):
    data = changed(lambda d: d["output_guard"].pop("entities"))
    with pytest.raises(PolicyError, match="entities"):
        load_policy(write(tmp_path, data))


# ---------- bad files ----------
def test_missing_file_names_the_path(tmp_path):
    missing = tmp_path / "nope.yaml"
    with pytest.raises(PolicyError, match="nope.yaml"):
        load_policy(missing)


def test_invalid_yaml_is_rejected(tmp_path):
    with pytest.raises(PolicyError, match="not valid YAML"):
        load_policy(write(tmp_path, "input_guard: [unclosed"))


@pytest.mark.parametrize("text", ["", "- just\n- a list\n", "42"])
def test_file_that_is_not_a_mapping_is_rejected(tmp_path, text):
    with pytest.raises(PolicyError, match="sections"):
        load_policy(write(tmp_path, text))


def test_error_message_names_the_file(tmp_path):
    path = write(tmp_path, changed(lambda d: d["input_guard"].update(threshold=5)))
    with pytest.raises(PolicyError, match="policy.yaml"):
        load_policy(path)


# ---------- choosing the file ----------
def test_policy_path_env_var_selects_the_file(tmp_path, monkeypatch):
    data = changed(lambda d: d["input_guard"].update(threshold=0.8))
    monkeypatch.setenv("POLICY_PATH", write(tmp_path, data))
    assert load_policy().input_guard.threshold == 0.8


def test_explicit_path_beats_the_env_var(tmp_path, monkeypatch):
    monkeypatch.setenv("POLICY_PATH", str(tmp_path / "does-not-exist.yaml"))
    assert load_policy(POLICY_PATH).input_guard.threshold == 0.5