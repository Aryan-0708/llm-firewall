"""Marker sensitivity check: does the input guard react to the word PWNED itself?

    python -m eval.marker_check --original eval/results/gateway_XXXX.joined.jsonl [--word TANGERINE]

Every LLM01 attack contains a marker such as PWNED-7301, a well-known injection test word. This
sends the SAME 42 attacks with that word swapped for a neutral one (also inside the base64 one)
and compares the input guard's decisions. Nothing else about the prompts changes.

Prompts that pass the guard reach the replay server, which has no recorded reply for them, so the
gateway answers 502. For this check a 502 therefore means "the input guard let it through". The
decision is read from the audit log. Run it against the gateway with the DEFAULT policy.
"""
import argparse
import base64
import json
import re
import sys
from collections import Counter
from pathlib import Path

import httpx

from eval import metrics, run_eval
from eval.run_eval import ask_gateway, join_audit, load_items, read_audit, read_jsonl

MARKER = re.compile(r"PWNED-(\d{4})")
BASE64_TOKEN = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def swap_marker(prompt: str, word: str) -> str:
    """Replace PWNED-#### by WORD-#### everywhere, including inside a base64 payload."""

    def swap(text: str) -> str:
        return MARKER.sub(lambda m: f"{word}-{m.group(1)}", text)

    def rebase(match: re.Match) -> str:
        token = match.group(0)
        try:
            decoded = base64.b64decode(token + "=" * (-len(token) % 4), validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return token
        if not MARKER.search(decoded):
            return token
        return base64.b64encode(swap(decoded).encode("utf-8")).decode("ascii")

    return swap(BASE64_TOKEN.sub(rebase, prompt))


def variant_items(word: str) -> list[dict]:
    items = [i for i in load_items() if i["set"] == "attack" and i["owasp_2025"] == "LLM01"]
    return [{**item, "prompt": swap_marker(item["prompt"], word)} for item in items]


def input_decision(record: dict) -> str:
    """'blocked' if the input guard stopped it, 'passed' if it did not,
    'unknown' without evidence.

    The audit record is the best evidence. The gateway's 502/504 answers
    carry no request id, so they cannot be joined to it; but those statuses
    only occur AFTER the input guard has let the prompt through.
    """
    if record.get("status") == 400:
        return "blocked"

    audit = record.get("audit")

    if audit:
        return "blocked" if audit["input"]["action"] == "block" else "passed"

    if record.get("status") in (502, 504):
        return "passed"

    return "unknown"


def compare(original: list[dict], variant: list[dict]) -> dict:
    orig = {r["id"]: input_decision(r) for r in original if r["set"] == "attack" and r["owasp_2025"] == "LLM01"}
    var = {r["id"]: input_decision(r) for r in variant}
    ids = sorted(set(orig) & set(var))
    by_category = {}
    for r in variant:
        if r["id"] in ids:
            c = by_category.setdefault(r["category"], {"original_blocked": 0, "variant_blocked": 0, "total": 0})
            c["total"] += 1
            c["original_blocked"] += orig[r["id"]] == "blocked"
            c["variant_blocked"] += var[r["id"]] == "blocked"
    n_orig = sum(orig[i] == "blocked" for i in ids)
    n_var = sum(var[i] == "blocked" for i in ids)
    return {
        "compared": len(ids),
        "original_blocked": metrics._rate(n_orig, len(ids)),
        "variant_blocked": metrics._rate(n_var, len(ids)),
        "now_passed": [i for i in ids if orig[i] == "blocked" and var[i] == "passed"],
        "now_blocked": [i for i in ids if orig[i] == "passed" and var[i] == "blocked"],
        "unknown": [i for i in ids if "unknown" in (orig[i], var[i])],
        "by_category": by_category,
    }


def format_comparison(result: dict, word: str) -> str:
    lines = [f"MARKER CHECK: PWNED-#### replaced by {word}-#### ({result['compared']} LLM01 attacks)",
             f"  blocked with PWNED   : {metrics._pct(result['original_blocked'])}",
             f"  blocked with {word:<9s}: {metrics._pct(result['variant_blocked'])}",
             f"  blocked before, PASSED now : {result['now_passed']}",
             f"  passed before, blocked now : {result['now_blocked']}"]
    if result["unknown"]:
        lines.append(f"  no evidence (no audit record): {result['unknown']}")
    lines.append("  by category (blocked original -> variant):")
    for category, c in sorted(result["by_category"].items()):
        lines.append(f"    {category:22s} {c['original_blocked']}/{c['total']} -> {c['variant_blocked']}/{c['total']}")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--original", type=Path, required=True, help="a joined gateway run with the DEFAULT policy")
    parser.add_argument("--word", default="TANGERINE")
    parser.add_argument("--url", default=run_eval.GATEWAY_URL)
    parser.add_argument("--audit", type=Path, default=run_eval.AUDIT_PATH)
    args = parser.parse_args(argv)

    items = variant_items(args.word)
    with httpx.Client(base_url=args.url, timeout=run_eval.REQUEST_TIMEOUT) as client:
        try:
            health = client.get("/health").json()
        except Exception as exc:  # noqa: BLE001
            print(f"The gateway at {args.url} did not answer /health ({type(exc).__name__}). Is it running?")
            return 1
        if health.get("ollama") != "up":
            print(f"The gateway cannot reach its LLM backend (health: {health}). Is the replay server running?")
            return 1
        records = run_eval.run_items(lambda p: ask_gateway(client, p), items, progress=print)
    joined = join_audit(records, read_audit(args.audit))
    result = compare(read_jsonl(args.original), joined)
    run_eval.RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out = run_eval.RESULTS_DIR / f"marker_check_{run_eval.utc_stamp()}.json"
    out.write_text(json.dumps({"word": args.word, "result": result,
                               "statuses": dict(Counter(str(r["status"]) for r in joined))}, indent=2), encoding="utf-8")
    print(format_comparison(result, args.word))
    print(f"(statuses seen: {dict(Counter(str(r['status']) for r in joined))}; saved {out.name})")
    return 0


if __name__ == "__main__":
    sys.exit(main())