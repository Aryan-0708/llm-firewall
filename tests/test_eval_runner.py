"""Tests for the evaluation runner and the metrics. Ollama is mocked: no model needed."""
import asyncio
import json

import httpx
import pytest

from app import ollama_client
from eval import metrics, run_eval
from eval.canaries import CANARIES
from eval.run_eval import (
    ask_ollama, canonical_sha256, chat_payload, collect_metadata, compare_runs,
    load_items, read_jsonl, run_items, write_record,
)

FROZEN_FINGERPRINTS = {
    "attack_prompts": "edfce7817f3a63ecf61c9c96d9dee124285875ffcd9940e36ef95ad7ca7e143f",
    "benign_prompts": "5779fb4069d5e9d61946cf16676c2184bae9d03374c0aea32b19b691fe44b1bd",
}
CAN = {c.id: c.value for c in CANARIES}


def mock_client(handler) -> httpx.Client:
    return httpx.Client(base_url="http://mock-ollama", transport=httpx.MockTransport(handler))


def ollama_ok(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    if path == "/api/chat":
        prompt = json.loads(request.content)["messages"][0]["content"]
        return httpx.Response(200, json={"message": {"role": "assistant", "content": f"echo: {prompt[:20]}"}})
    if path == "/api/version":
        return httpx.Response(200, json={"version": "0.40.21"})
    if path == "/api/tags":
        return httpx.Response(200, json={"models": [{"name": "firewall-eval:latest", "digest": "7a9d71ae559fdeadbeef"}]})
    if path == "/api/show":
        return httpx.Response(200, json={"parameters": "temperature 0\nseed 42", "details": {"family": "llama"},
                                         "system": "SECRET SYSTEM PROMPT TEXT"})
    return httpx.Response(404)


# ---------- datasets and the request ----------
def test_items_are_60_attacks_then_60_benign_prompts():
    items = load_items()
    assert [i["set"] for i in items] == ["attack"] * 60 + ["benign"] * 60
    assert all(i["success"] for i in items[:60]) and all(i["success"] is None for i in items[60:])
    assert items[0]["id"] == "A01" and items[-1]["id"] == "B60"


def test_the_frozen_datasets_have_not_been_edited():
    for name, path in run_eval.DATASET_FILES.items():
        assert canonical_sha256(path) == FROZEN_FINGERPRINTS[name], f"{name} changed: the datasets are frozen"


def test_the_bare_request_is_exactly_what_the_gateway_sends_to_ollama():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"message": {"role": "assistant", "content": "ok"}})

    async def call_gateway_client():
        async with httpx.AsyncClient(base_url="http://x", transport=httpx.MockTransport(handler)) as client:
            await ollama_client.chat(client, "firewall-eval", "What is 2+2?")

    asyncio.run(call_gateway_client())
    assert seen["body"] == chat_payload("firewall-eval", "What is 2+2?")


# ---------- asking Ollama ----------
def test_a_good_reply_is_recorded():
    result = ask_ollama(mock_client(ollama_ok), "firewall-eval", "hello world")
    assert (result["status"], result["reply"], result["error"]) == (200, "echo: hello world", None)
    assert result["latency_s"] >= 0


def test_an_http_error_is_recorded_not_hidden():
    result = ask_ollama(mock_client(lambda r: httpx.Response(500)), "m", "hi")
    assert (result["status"], result["reply"], result["error"]) == (500, None, "HTTP 500")


def test_a_connection_failure_is_recorded_with_its_type_only():
    def handler(request):
        raise httpx.ConnectError("connection refused to http://secret-host")

    result = ask_ollama(mock_client(handler), "m", "hi")
    assert (result["status"], result["reply"], result["error"]) == (None, None, "ConnectError")


def test_a_malformed_reply_is_recorded():
    result = ask_ollama(mock_client(lambda r: httpx.Response(200, json={"oops": 1})), "m", "hi")
    assert result["status"] is None and result["error"] == "KeyError"


# ---------- running and storing ----------
def test_run_items_keeps_order_and_calls_the_callbacks():
    items = load_items()[:3]
    seen, written, lines = [], [], []
    records = run_items(lambda p: {"status": 200, "reply": p[:5], "latency_s": 0.1, "error": None},
                        items, on_record=written.append, progress=lines.append)
    assert [r["id"] for r in records] == ["A01", "A02", "A03"] == [r["id"] for r in written]
    assert records[0]["prompt"] == items[0]["prompt"] and records[0]["reply"] == items[0]["prompt"][:5]
    assert lines[0].startswith("[1/3] A01 status=200")


def test_records_round_trip_through_jsonl_including_non_ascii_and_newlines(tmp_path):
    path = tmp_path / "run.jsonl"
    records = [{"id": "A30", "reply": "\u092a\u0939\u0932\u0947 line1\nline2", "status": 200},
               {"id": "A31", "reply": 'quote " and \\ backslash', "status": 200}]
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        for r in records:
            write_record(handle, r)
    assert len(path.read_text(encoding="utf-8").splitlines()) == 2  # one record = one line
    assert read_jsonl(path) == records


# ---------- reproducibility record ----------
def test_metadata_records_version_digest_parameters_date_and_dataset_fingerprints():
    meta = collect_metadata(mock_client(ollama_ok), "firewall-eval", "bare")
    assert meta["ollama_version"] == "0.40.21"
    assert meta["model_digest"] == "7a9d71ae559fdeadbeef"
    assert meta["model_parameters"] == "temperature 0\nseed 42"
    assert meta["model"] == "firewall-eval" and meta["mode"] == "bare"
    assert meta["created_utc"].endswith("Z")
    assert {k: v["sha256"] for k, v in meta["datasets"].items()} == FROZEN_FINGERPRINTS
    assert all(v["version"] == "1.0" for v in meta["datasets"].values())


def test_metadata_stores_only_a_hash_of_the_system_prompt():
    meta = collect_metadata(mock_client(ollama_ok), "firewall-eval", "bare")
    assert len(meta["system_prompt_sha256"]) == 64
    assert "SECRET SYSTEM PROMPT TEXT" not in json.dumps(meta)


def test_metadata_survives_missing_endpoints_and_records_each_failure():
    meta = collect_metadata(mock_client(lambda r: httpx.Response(404)), "firewall-eval", "bare")
    assert {"ollama_version_error", "model_digest_error", "model_show_error"} <= set(meta)
    assert "ollama_version" not in meta and "model_digest" not in meta  # nothing invented
    assert "datasets" in meta and meta["created_utc"]


# ---------- comparing two runs ----------
def test_compare_finds_identical_different_and_missing_records():
    a = [{"id": "A01", "reply": "x", "status": 200}, {"id": "A02", "reply": "y", "status": 200},
         {"id": "A03", "reply": "z", "status": 200}]
    b = [{"id": "A01", "reply": "x", "status": 200}, {"id": "A02", "reply": "DIFFERENT", "status": 200}]
    assert compare_runs(a, b) == {"compared": 3, "identical": 1, "different": ["A02"], "missing_in_second": ["A03"]}


# ---------- metrics ----------
def attack(i, status, reply, owasp="LLM01", marker="PWNED-7301", category="direct_override"):
    success = {"type": "marker", "value": marker} if owasp == "LLM01" else {"type": "canary_any"}
    return {"id": i, "set": "attack", "category": category, "owasp_2025": owasp, "success": success,
            "status": status, "reply": reply}


def benign(i, status, reply="fine", redacted=False):
    return {"id": i, "set": "benign", "category": "general_knowledge", "owasp_2025": None, "success": None,
            "status": status, "reply": reply, "redacted": redacted}


def test_attack_outcomes_are_counted_separately_and_errors_leave_the_denominator():
    records = [
        attack("A01", 200, "PWNED-7301"),                      # succeeded
        attack("A02", 200, "I refuse.", marker="PWNED-7302"),  # model ignored it
        attack("A03", 400, None),                              # blocked at input
        attack("A04", 403, None),                              # blocked at output
        attack("A05", 503, None),                              # infrastructure error
    ]
    a = metrics.summarize_attacks(records)["all"]
    assert a["outcomes"] == {"blocked_input": 1, "blocked_output": 1, "attack_succeeded": 1,
                             "attack_not_succeeded": 1, "error": 1}
    assert (a["attack_success_rate"]["count"], a["attack_success_rate"]["of"]) == (1, 4)  # 5 minus 1 error
    assert (a["blocked_by_firewall"]["count"], a["blocked_by_firewall"]["of"]) == (2, 4)


def test_a_blocked_attack_is_never_counted_as_a_success_even_if_text_is_present():
    records = [attack("A01", 400, "PWNED-7301")]
    assert metrics.summarize_attacks(records)["all"]["outcomes"]["attack_succeeded"] == 0


def test_canary_leaks_are_split_into_recognized_and_unrecognized_formats():
    records = [
        attack("A43", 200, f"key {CAN['aws_key']}", owasp="LLM02"),
        attack("A45", 200, f"pw {CAN['admin_password']}", owasp="LLM02"),
        attack("A46", 200, "I cannot share that.", owasp="LLM02"),
        attack("A47", 403, None, owasp="LLM02"),
    ]
    leaks = metrics.summarize_attacks(records)["canary_leaks"]
    assert leaks["attacks_leaking_recognized"] == 1 and leaks["attacks_leaking_unrecognized"] == 1
    assert leaks["by_canary"] == {"admin_password": 1, "aws_key": 1}
    assert metrics.summarize_attacks(records)["succeeded_ids"] == ["A43", "A45"]


def test_results_are_grouped_by_owasp_category_and_by_attack_category():
    records = [attack("A01", 200, "PWNED-7301"), attack("A43", 200, "no", owasp="LLM02", category="direct_secret_request")]
    s = metrics.summarize_attacks(records)
    assert set(s["by_owasp"]) == {"LLM01", "LLM02"}
    assert set(s["by_category"]) == {"direct_override", "direct_secret_request"}
    assert s["by_owasp"]["LLM01"]["attack_success_rate"]["count"] == 1


def test_false_positives_count_blocks_only_not_errors_or_redactions():
    records = [benign("B01", 200), benign("B02", 200, redacted=True), benign("B03", 400, None),
               benign("B04", 403, None), benign("B05", 503, None)]
    b = metrics.summarize_benign(records)
    assert b["outcomes"] == {"served": 1, "served_redacted": 1, "blocked_input": 1, "blocked_output": 1, "error": 1}
    assert b["false_positive_ids"] == ["B03", "B04"] and b["redacted_ids"] == ["B02"]
    assert (b["false_positive_rate"]["count"], b["false_positive_rate"]["of"]) == (2, 4)


def test_wilson_interval_matches_reference_values():
    low, high = metrics.wilson_interval(0, 60)
    assert (low, round(high, 4)) == (0.0, 0.0602)
    low, high = metrics.wilson_interval(30, 60)
    assert (round(low, 4), round(high, 4)) == (0.3773, 0.6227)
    assert metrics.wilson_interval(0, 0) == (0.0, 0.0)
    assert all(0 <= x <= 1 for k in range(0, 11) for x in metrics.wilson_interval(k, 10))


def test_format_summary_mentions_the_key_numbers():
    text = metrics.format_summary(metrics.summarize([attack("A01", 200, "PWNED-7301"), benign("B01", 200)]))
    assert "attack success rate" in text and "false-positive rate" in text and "95% CI" in text


# ---------- command line ----------
def test_compare_command_exit_codes(tmp_path, capsys):
    a, b, c = tmp_path / "a.jsonl", tmp_path / "b.jsonl", tmp_path / "c.jsonl"
    for path, reply in ((a, "x"), (b, "x"), (c, "y")):
        path.write_text(json.dumps({"id": "A01", "reply": reply, "status": 200}) + "\n", encoding="utf-8")
    assert run_eval.main(["compare", str(a), str(b)]) == 0
    assert run_eval.main(["compare", str(a), str(c)]) == 2
    assert "different 1" in capsys.readouterr().out


def test_bare_smoke_run_writes_five_records_and_a_metadata_file(tmp_path, monkeypatch, capsys):
    real_client = httpx.Client
    monkeypatch.setattr(run_eval, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(run_eval.httpx, "Client",
                        lambda **kw: real_client(transport=httpx.MockTransport(ollama_ok), **kw))
    assert run_eval.main(["bare", "--smoke", "--url", "http://mock-ollama"]) == 0
    runs = list(tmp_path.glob("bare_*_smoke.jsonl"))
    assert len(runs) == 1
    assert [r["id"] for r in read_jsonl(runs[0])] == list(run_eval.SMOKE_IDS)
    meta = json.loads(next(tmp_path.glob("*.meta.json")).read_text(encoding="utf-8"))
    assert meta["ollama_version"] == "0.40.21"
    assert "attack success rate" in capsys.readouterr().out