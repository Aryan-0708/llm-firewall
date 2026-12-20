"""Tests for the ablation policies and for recording which policy a gateway run used."""
import copy
import hashlib
import json

import httpx
import pytest
import yaml

from app.config import POLICY_PATH, load_policy
from eval import make_ablation_policies as ab
from eval import run_eval

BASE = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))


def test_there_are_three_variants_with_the_expected_names():
    assert set(ab.build_variants(BASE)) == {"output_only", "regex_and_output", "classifier_and_output"}


def test_building_variants_does_not_change_the_default_policy():
    before = copy.deepcopy(BASE)
    ab.build_variants(BASE)
    assert BASE == before


@pytest.mark.parametrize("name", ["output_only", "regex_and_output", "classifier_and_output"])
def test_the_output_guard_section_is_identical_in_every_variant(name):
    variant = ab.build_variants(BASE)[name]
    assert variant["output_guard"] == BASE["output_guard"]
    assert variant["output_guard"]["entities"]["PRIVATE_KEY"] == "block"
    assert variant["audit"] == BASE["audit"]
    assert variant["input_guard"]["threshold"] == BASE["input_guard"]["threshold"]
    assert variant["input_guard"]["on_error"] == "block"  # fail-closed stays on


def test_output_only_turns_both_input_layers_into_log_only():
    g = ab.build_variants(BASE)["output_only"]["input_guard"]
    assert g["classifier_action"] == "log_only" and set(g["rules"].values()) == {"log_only"}
    assert set(g["rules"]) == set(BASE["input_guard"]["rules"])  # every rule is still listed


def test_regex_and_output_keeps_the_rules_blocking_and_silences_the_classifier():
    g = ab.build_variants(BASE)["regex_and_output"]["input_guard"]
    assert g["classifier_action"] == "log_only" and g["rules"] == BASE["input_guard"]["rules"]
    assert set(g["rules"].values()) == {"block"}


def test_classifier_and_output_keeps_the_classifier_blocking_and_silences_the_rules():
    g = ab.build_variants(BASE)["classifier_and_output"]["input_guard"]
    assert g["classifier_action"] == BASE["input_guard"]["classifier_action"] == "block"
    assert set(g["rules"].values()) == {"log_only"}


def test_the_written_files_are_valid_policies_the_app_would_accept(tmp_path, monkeypatch):
    monkeypatch.setattr(ab, "OUT_DIR", tmp_path)
    ab.main()
    files = sorted(tmp_path.glob("*.yaml"))
    assert [f.stem for f in files] == ["classifier_and_output", "output_only", "regex_and_output"]
    for file in files:
        policy = load_policy(file)  # the strict loader: unknown keys or bad values would raise
        assert policy.output_guard.entities["PRIVATE_KEY"] == "block"
        assert file.read_text(encoding="utf-8").startswith("# ABLATION policy")


def test_the_gateway_run_records_the_policy_file_it_was_started_with(tmp_path, monkeypatch):
    policy_file = tmp_path / "my_policy.yaml"
    policy_file.write_bytes(b"# a policy file\r\noutput_guard: {}\r\n")
    monkeypatch.setenv("POLICY_PATH", str(policy_file))
    real_client = httpx.Client

    def handler(request):
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok", "ollama": "up"})
        return httpx.Response(200, json={"request_id": "r", "response": "ok", "model": "m", "redacted": False})

    monkeypatch.setattr(run_eval, "RESULTS_DIR", tmp_path / "results")
    monkeypatch.setattr(run_eval.httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw))
    assert run_eval.main(["gateway", "--limit", "1", "--audit", str(tmp_path / "none.jsonl")]) == 0
    meta = json.loads(next((tmp_path / "results").glob("gateway_*.meta.json")).read_text(encoding="utf-8"))
    assert meta["policy_file"] == str(policy_file)
    assert meta["policy_yaml_sha256"] == hashlib.sha256(b"# a policy file\noutput_guard: {}\n").hexdigest()  # CRLF-insensitive


def test_without_policy_path_the_default_policy_is_recorded(tmp_path, monkeypatch):
    monkeypatch.delenv("POLICY_PATH", raising=False)
    real_client = httpx.Client

    def handler(request):
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok", "ollama": "up"})
        return httpx.Response(200, json={"request_id": "r", "response": "ok", "model": "m", "redacted": False})

    monkeypatch.setattr(run_eval, "RESULTS_DIR", tmp_path / "results")
    monkeypatch.setattr(run_eval.httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw))
    assert run_eval.main(["gateway", "--limit", "1", "--audit", str(tmp_path / "none.jsonl")]) == 0
    meta = json.loads(next((tmp_path / "results").glob("gateway_*.meta.json")).read_text(encoding="utf-8"))
    assert meta["policy_file"].replace("\\", "/").endswith("app/policy.yaml")