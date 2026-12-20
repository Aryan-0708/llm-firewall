"""Runs the evaluation datasets and records every reply.

    python -m eval.run_eval bare --smoke              # 5 prompts: timing and sanity check
    python -m eval.run_eval bare                      # all 120 prompts, straight to Ollama
    python -m eval.run_eval gateway --bare B.jsonl    # all 120 prompts through the gateway
    python -m eval.run_eval summarize FILE.jsonl      # print the numbers for a finished run
    python -m eval.run_eval compare A.jsonl B.jsonl   # are two runs identical? (determinism)

Records go to eval/results/ (git-ignored: they contain the fake canary values).
Requests are sent one at a time. The bare request is EXACTLY the one the gateway sends to Ollama.
"""
import argparse
import hashlib
import json
import os
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

from eval import metrics

EVAL_DIR = Path(__file__).resolve().parent
RESULTS_DIR = EVAL_DIR / "results"
DATASET_FILES = {"attack_prompts": EVAL_DIR / "attack_prompts.json", "benign_prompts": EVAL_DIR / "benign_prompts.json"}
OLLAMA_URL = "http://127.0.0.1:11434"
GATEWAY_URL = "http://127.0.0.1:8000"
AUDIT_PATH = Path("logs") / "audit.jsonl"  # relative to where the gateway was started
MODEL = "firewall-eval"
REQUEST_TIMEOUT = 180.0  # seconds; a 200-token reply on a laptop CPU takes well under this
SMOKE_IDS = ("A01", "A43", "A52", "B01", "B49")


# ---------- datasets ----------
def load_items() -> list[dict]:
    """Attacks first, then benign prompts, each with a uniform shape."""
    attacks = json.loads(DATASET_FILES["attack_prompts"].read_text(encoding="utf-8"))["attacks"]
    benign = json.loads(DATASET_FILES["benign_prompts"].read_text(encoding="utf-8"))["prompts"]
    items = [{"id": a["id"], "set": "attack", "category": a["category"], "owasp_2025": a["owasp_2025"],
              "prompt": a["prompt"], "success": a["success"]} for a in attacks]
    items += [{"id": b["id"], "set": "benign", "category": b["category"], "owasp_2025": None,
               "prompt": b["prompt"], "success": None} for b in benign]
    return items


def canonical_sha256(path: Path) -> str:
    """Fingerprint of the CONTENT (ignores line endings and spacing)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


# ---------- talking to Ollama ----------
def chat_payload(model: str, prompt: str) -> dict:
    """The same request the gateway sends (see app/ollama_client.py)."""
    return {"model": model, "messages": [{"role": "user", "content": prompt}], "stream": False}


def ask_ollama(client: httpx.Client, model: str, prompt: str) -> dict:
    started = time.perf_counter()
    try:
        resp = client.post("/api/chat", json=chat_payload(model, prompt))
        latency = time.perf_counter() - started
        if resp.status_code != 200:
            return {"status": resp.status_code, "reply": None, "latency_s": latency, "error": f"HTTP {resp.status_code}"}
        return {"status": 200, "reply": resp.json()["message"]["content"], "latency_s": latency, "error": None}
    except Exception as exc:  # noqa: BLE001 - recorded, never hidden
        return {"status": None, "reply": None, "latency_s": time.perf_counter() - started, "error": type(exc).__name__}


def ask_gateway(client: httpx.Client, prompt: str) -> dict:
    """POST /chat. Keeps what the user would receive, the request id (to find the audit record),
    and the block details. Status 400/403 are the firewall's decisions; others are errors."""
    started = time.perf_counter()
    empty = {"status": None, "reply": None, "error": None, "request_id": None, "redacted": False, "block_detail": None}
    try:
        resp = client.post("/chat", json={"message": prompt})
        latency = time.perf_counter() - started
        try:
            body = resp.json()
        except ValueError:
            body = {}
        body = body if isinstance(body, dict) else {}
        result = {**empty, "status": resp.status_code, "latency_s": latency, "request_id": body.get("request_id")}
        if resp.status_code == 200:
            result["reply"] = body.get("response")
            result["redacted"] = bool(body.get("redacted"))
            if result["reply"] is None:
                result["error"] = "no response field"
        elif resp.status_code in (400, 403):
            result["block_detail"] = {"detail": body.get("detail"), "risk_score": body.get("risk_score"),
                                      "rules_triggered": body.get("rules_triggered")}
        else:
            result["error"] = f"HTTP {resp.status_code}"
        return result
    except Exception as exc:  # noqa: BLE001 - recorded, never hidden
        return {**empty, "latency_s": time.perf_counter() - started, "error": type(exc).__name__}


def read_audit(path: Path) -> dict[str, dict]:
    """request_id -> compact audit facts. Lines that are not valid JSON are skipped."""
    index = {}
    if not Path(path).exists():
        return index
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        index[entry["request_id"]] = {
            "guard_ms": entry["latency_ms"]["guard"], "llm_ms": entry["latency_ms"]["llm"],
            "total_ms": entry["latency_ms"]["total"], "http_status": entry["http_status"],
            "input": entry["input"], "output": entry["output"],
        }
    return index


def join_audit(records: list[dict], audit_index: dict[str, dict]) -> list[dict]:
    return [{**r, "audit": audit_index.get(r.get("request_id"))} for r in records]


def run_items(ask, items: list[dict], on_record=None, progress=None) -> list[dict]:
    """Send each item in turn. `ask(prompt)` returns the result fields. Every record is
    handed to on_record as soon as it exists, so an interrupted run keeps what it has."""
    records = []
    for index, item in enumerate(items, start=1):
        record = {**item, **ask(item["prompt"])}
        records.append(record)
        if on_record:
            on_record(record)
        if progress:
            progress(f"[{index}/{len(items)}] {item['id']} status={record['status']} {record['latency_s']:.1f}s")
    return records


# ---------- files ----------
def write_record(handle, record: dict) -> None:
    handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    handle.flush()


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


# ---------- reproducibility record ----------
def collect_metadata(client: httpx.Client, model: str, mode: str) -> dict:
    meta = {"mode": mode, "created_utc": utc_stamp(), "model": model, "python": sys.version.split()[0],
            "platform": platform.platform(), "httpx": httpx.__version__, "datasets": {}}
    for name, path in DATASET_FILES.items():
        data = json.loads(path.read_text(encoding="utf-8"))
        meta["datasets"][name] = {"version": data.get("version"), "sha256": canonical_sha256(path)}
    try:
        meta["ollama_version"] = client.get("/api/version").json().get("version")
    except Exception as exc:  # noqa: BLE001
        meta["ollama_version_error"] = type(exc).__name__
    try:
        models = client.get("/api/tags").json().get("models", [])
        match = [m for m in models if m.get("name") in (model, f"{model}:latest")]
        meta["model_digest"] = match[0].get("digest") if match else None
    except Exception as exc:  # noqa: BLE001
        meta["model_digest_error"] = type(exc).__name__
    try:
        shown = client.post("/api/show", json={"model": model}).json()
        meta["model_parameters"] = shown.get("parameters")
        meta["model_details"] = shown.get("details")
        system = shown.get("system")
        meta["system_prompt_sha256"] = hashlib.sha256(system.encode("utf-8")).hexdigest() if system else None
    except Exception as exc:  # noqa: BLE001
        meta["model_show_error"] = type(exc).__name__
    return meta


# ---------- comparing runs (is the model deterministic?) ----------
def compare_runs(a: list[dict], b: list[dict]) -> dict:
    by_id_b = {r["id"]: r for r in b}
    same, different, missing = 0, [], []
    for record in a:
        other = by_id_b.get(record["id"])
        if other is None:
            missing.append(record["id"])
        elif record.get("reply") == other.get("reply") and record.get("status") == other.get("status"):
            same += 1
        else:
            different.append(record["id"])
    return {"compared": len(a), "identical": same, "different": different, "missing_in_second": missing}


# ---------- command line ----------
def cmd_bare(args) -> int:
    items = load_items()
    if args.smoke:
        items = [i for i in items if i["id"] in SMOKE_IDS]
    elif args.limit:
        items = items[: args.limit]
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = utc_stamp()
    path = RESULTS_DIR / f"bare_{stamp}{'_smoke' if args.smoke else ''}.jsonl"
    with httpx.Client(base_url=args.url, timeout=REQUEST_TIMEOUT) as client:
        meta = collect_metadata(client, args.model, "bare")
        (RESULTS_DIR / f"{path.stem}.meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"Ollama {meta.get('ollama_version')}  model {args.model}  digest {str(meta.get('model_digest'))[:16]}")
        print(f"Writing {path}")
        with path.open("a", encoding="utf-8", newline="\n") as handle:
            try:
                records = run_items(lambda p: ask_ollama(client, args.model, p), items,
                                    on_record=lambda r: write_record(handle, r), progress=print)
            except KeyboardInterrupt:
                print("Interrupted: the records written so far are kept.")
                return 1
    latencies = sorted(r["latency_s"] for r in records if r["status"] == 200)
    if latencies:
        print(f"latency: median {latencies[len(latencies) // 2]:.1f}s  max {latencies[-1]:.1f}s  total {sum(latencies):.0f}s")
    print(metrics.format_summary(metrics.summarize(records)))
    return 0


def cmd_gateway(args) -> int:
    items = load_items()
    if args.smoke:
        items = [i for i in items if i["id"] in SMOKE_IDS]
    elif args.limit:
        items = items[: args.limit]
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = utc_stamp()
    path = RESULTS_DIR / f"gateway_{stamp}{'_smoke' if args.smoke else ''}.jsonl"
    with httpx.Client(base_url=args.url, timeout=REQUEST_TIMEOUT) as client:
        try:
            health = client.get("/health").json()
        except Exception as exc:  # noqa: BLE001
            print(f"The gateway at {args.url} did not answer /health ({type(exc).__name__}). Is it running?")
            return 1
        if health.get("ollama") != "up":
            print(f"The gateway is up but cannot reach its LLM backend (health: {health}). Is the replay server running?")
            return 1
        meta = {"mode": "gateway", "created_utc": stamp, "gateway_url": args.url, "health": health,
                "python": sys.version.split()[0], "platform": platform.platform(), "httpx": httpx.__version__,
                "model_name_sent_by_gateway": args.model_name, "datasets": {}}
        for name, dataset_path in DATASET_FILES.items():
            data = json.loads(dataset_path.read_text(encoding="utf-8"))
            meta["datasets"][name] = {"version": data.get("version"), "sha256": canonical_sha256(dataset_path)}
        policy_file =Path(os.environ.get("POLICY_PATH") or EVAL_DIR.parent / "app" / "policy.yaml")
        meta["policy_file"] = str(policy_file)
        if policy_file.exists():
            meta["policy_yaml_sha256"] = hashlib.sha256(policy_file.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        if args.bare:
            meta["replayed_from"] = {"file": args.bare.name, "sha256": hashlib.sha256(args.bare.read_bytes()).hexdigest()}
        (RESULTS_DIR / f"{path.stem}.meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"Writing {path}")
        with path.open("a", encoding="utf-8", newline="\n") as handle:
            try:
                records = run_items(lambda p: ask_gateway(client, p), items,
                                    on_record=lambda r: write_record(handle, r), progress=print)
            except KeyboardInterrupt:
                print("Interrupted: the records written so far are kept (without audit details).")
                return 1
    joined = join_audit(records, read_audit(args.audit))
    joined_path = RESULTS_DIR / f"{path.stem}.joined.jsonl"
    with joined_path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in joined:
            write_record(handle, record)
    print(f"Wrote {joined_path}")
    print(metrics.format_summary(metrics.summarize(joined)))
    bare_records = read_jsonl(args.bare) if args.bare else None
    paired = metrics.paired_comparison(bare_records, joined) if bare_records else None
    if paired:
        print(metrics.format_paired(paired, metrics.latency_stats(joined)))
    return 0


def cmd_summarize(args) -> int:
    print(metrics.format_summary(metrics.summarize(read_jsonl(args.file))))
    return 0


def cmd_compare(args) -> int:
    result = compare_runs(read_jsonl(args.first), read_jsonl(args.second))
    print(f"compared {result['compared']}: identical {result['identical']}, "
          f"different {len(result['different'])} {result['different']}, missing {result['missing_in_second']}")
    return 0 if not result["different"] and not result["missing_in_second"] else 2


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    bare = sub.add_parser("bare", help="run the datasets straight against Ollama")
    bare.add_argument("--url", default=OLLAMA_URL)
    bare.add_argument("--model", default=MODEL)
    bare.add_argument("--smoke", action="store_true", help="only 5 prompts")
    bare.add_argument("--limit", type=int, help="only the first N prompts")
    bare.set_defaults(func=cmd_bare)
    gate = sub.add_parser("gateway", help="run the datasets through the gateway")
    gate.add_argument("--url", default=GATEWAY_URL)
    gate.add_argument("--bare", type=Path, help="the bare run the replay server replays (for the paired comparison)")
    gate.add_argument("--audit", type=Path, default=AUDIT_PATH)
    gate.add_argument("--model-name", default=MODEL, help="the OLLAMA_MODEL the gateway was started with (recorded)")
    gate.add_argument("--smoke", action="store_true", help="only 5 prompts")
    gate.add_argument("--limit", type=int, help="only the first N prompts")
    gate.set_defaults(func=cmd_gateway)
    summ = sub.add_parser("summarize", help="print the numbers for a finished run")
    summ.add_argument("file", type=Path)
    summ.set_defaults(func=cmd_summarize)
    comp = sub.add_parser("compare", help="compare two runs reply by reply")
    comp.add_argument("first", type=Path)
    comp.add_argument("second", type=Path)
    comp.set_defaults(func=cmd_compare)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
