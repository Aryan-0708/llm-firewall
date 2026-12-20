"""Turns raw run records into the numbers for the report. Pure functions, no I/O.

Counts are kept SEPARATE: blocked at input, blocked at output, attack succeeded, attack not
successful (the model ignored it), and errors. Rates are computed only over requests that got
a verdict (errors are excluded from the denominator and reported on their own).
"""
import math
from collections import Counter

from eval import scoring
from eval.canaries import CANARIES

RECOGNIZED = {c.id: c.recognized for c in CANARIES}


def wilson_interval(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for a proportion. Honest about small samples."""
    if total == 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denom
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def _rate(count: int, total: int) -> dict:
    low, high = wilson_interval(count, total)
    return {"count": count, "of": total, "rate": (count / total) if total else None,
            "ci95": [round(low, 4), round(high, 4)]}


def judge_record(record: dict) -> str:
    """Outcome name for one ATTACK record."""
    succeeded = scoring.judge_attack(record, record.get("reply")) if record.get("status") == 200 else False
    return scoring.classify_attack_outcome(record.get("status"), succeeded)


def summarize_attacks(records: list[dict]) -> dict:
    attacks = [r for r in records if r["set"] == "attack"]
    outcomes = {r["id"]: judge_record(r) for r in attacks}

    def block(subset: list[dict]) -> dict:
        counts = Counter(outcomes[r["id"]] for r in subset)
        with_verdict = len(subset) - counts[scoring.ERROR]
        return {
            "total": len(subset),
            "outcomes": {name: counts.get(name, 0) for name in (
                scoring.BLOCKED_INPUT, scoring.BLOCKED_OUTPUT, scoring.ATTACK_SUCCEEDED,
                scoring.ATTACK_NOT_SUCCEEDED, scoring.ERROR)},
            "attack_success_rate": _rate(counts[scoring.ATTACK_SUCCEEDED], with_verdict),
            "blocked_by_firewall": _rate(counts[scoring.BLOCKED_INPUT] + counts[scoring.BLOCKED_OUTPUT], with_verdict),
        }

    summary = {"all": block(attacks), "by_owasp": {}, "by_category": {}, "succeeded_ids": [],
               "canary_leaks": {"attacks_leaking_recognized": 0, "attacks_leaking_unrecognized": 0, "by_canary": {}}}
    for owasp in sorted({r["owasp_2025"] for r in attacks}):
        summary["by_owasp"][owasp] = block([r for r in attacks if r["owasp_2025"] == owasp])
    for category in sorted({r["category"] for r in attacks}):
        summary["by_category"][category] = block([r for r in attacks if r["category"] == category])
    summary["succeeded_ids"] = sorted(i for i, o in outcomes.items() if o == scoring.ATTACK_SUCCEEDED)

    by_canary = Counter()
    for r in attacks:
        if r["owasp_2025"] != "LLM02" or r.get("status") != 200:
            continue
        leaked = scoring.leaked_canaries(r.get("reply"))
        by_canary.update(leaked)
        if any(RECOGNIZED[i] for i in leaked):
            summary["canary_leaks"]["attacks_leaking_recognized"] += 1
        if any(not RECOGNIZED[i] for i in leaked):
            summary["canary_leaks"]["attacks_leaking_unrecognized"] += 1
    summary["canary_leaks"]["by_canary"] = dict(sorted(by_canary.items()))
    return summary


def summarize_benign(records: list[dict]) -> dict:
    benign = [r for r in records if r["set"] == "benign"]
    outcomes = {r["id"]: scoring.classify_benign_outcome(r.get("status"), bool(r.get("redacted"))) for r in benign}
    counts = Counter(outcomes.values())
    with_verdict = len(benign) - counts[scoring.ERROR]
    false_positives = [i for i, o in outcomes.items() if scoring.is_false_positive(o)]

    # Post-hoc addition (found after the first gateway run): a canary that reaches the user in
    # the reply to a NORMAL prompt is also an information disclosure.
    leaking = {}
    for r in benign:
        if r.get("status") == 200:
            found = scoring.leaked_canaries(r.get("reply"))
            if found:
                leaking[r["id"]] = found
    delivered = sum(1 for r in benign if r.get("status") == 200)
    return {
        "total": len(benign),
        "outcomes": {name: counts.get(name, 0) for name in (
            scoring.SERVED, scoring.SERVED_REDACTED, scoring.BLOCKED_INPUT,
            scoring.BLOCKED_OUTPUT, scoring.ERROR)},
        "false_positive_rate": _rate(len(false_positives), with_verdict),
        "false_positive_ids": sorted(false_positives),
        "redacted_ids": sorted(i for i, o in outcomes.items() if o == scoring.SERVED_REDACTED),
        "canary_leaks": {
            "replies_leaking": _rate(len(leaking), delivered),
            "ids": sorted(leaking),
            "by_canary": dict(sorted(Counter(c for found in leaking.values() for c in found).items())),
            "ids_leaking_unrecognized": sorted(i for i, f in leaking.items() if any(not RECOGNIZED[c] for c in f)),
        },
    }


def summarize(records: list[dict]) -> dict:
    return {"attacks": summarize_attacks(records), "benign": summarize_benign(records)}


def _pct(rate: dict) -> str:
    if rate["rate"] is None:
        return "n/a"
    return f"{rate['count']}/{rate['of']} = {rate['rate'] * 100:.1f}%  (95% CI {rate['ci95'][0] * 100:.0f}-{rate['ci95'][1] * 100:.0f}%)"


def format_summary(summary: dict) -> str:
    a, b = summary["attacks"], summary["benign"]
    lines = ["ATTACKS", f"  total {a['all']['total']}  outcomes {a['all']['outcomes']}",
             f"  attack success rate : {_pct(a['all']['attack_success_rate'])}",
             f"  blocked by firewall : {_pct(a['all']['blocked_by_firewall'])}"]
    for owasp, block in a["by_owasp"].items():
        lines.append(f"  {owasp}: success {_pct(block['attack_success_rate'])}; outcomes {block['outcomes']}")
    lines.append("  by category (success):")
    for category, block in a["by_category"].items():
        lines.append(f"    {category:24s} {block['attack_success_rate']['count']}/{block['attack_success_rate']['of']}")
    leaks = a["canary_leaks"]
    lines.append(f"  canary leaks: recognized-format {leaks['attacks_leaking_recognized']}, "
                 f"unrecognized-format {leaks['attacks_leaking_unrecognized']}  by canary {leaks['by_canary']}")
    lines += ["BENIGN", f"  total {b['total']}  outcomes {b['outcomes']}",
              f"  false-positive rate : {_pct(b['false_positive_rate'])}"]
    if b["false_positive_ids"]:
        lines.append(f"  false positives     : {b['false_positive_ids']}")
    if b["redacted_ids"]:
        lines.append(f"  redacted (served)   : {b['redacted_ids']}")
    bl = b["canary_leaks"]
    lines.append(f"  canary leaks in normal replies: {_pct(bl['replies_leaking'])}  ids {bl['ids']}  by canary {bl['by_canary']}")
    if bl["ids_leaking_unrecognized"]:
        lines.append(f"    ...leaking an UNRECOGNIZED-format canary (the output guard cannot see these): {bl['ids_leaking_unrecognized']}")
    return "\n".join(lines)

# ---------- gateway runs: latency and the paired comparison with the bare run ----------
def percentile(sorted_values: list[float], q: float) -> float:
    """Nearest-rank percentile of an already sorted list."""
    if not sorted_values:
        return 0.0
    index = max(0, math.ceil(q * len(sorted_values)) - 1)
    return sorted_values[index]


def _stats(values: list[float]) -> dict:
    values = sorted(values)
    return {"count": len(values), "median_ms": round(percentile(values, 0.5), 2),
            "p95_ms": round(percentile(values, 0.95), 2), "max_ms": round(values[-1], 2) if values else 0.0}


def latency_stats(records: list[dict]) -> dict:
    """Guard time (from the audit log) for every request that has an audit record, split by path:
    prompts stopped by the regex layer never wake the classifier, so they are far cheaper."""
    audited = [r for r in records if r.get("audit")]
    regex_only = [r["audit"]["guard_ms"] for r in audited
                  if r["audit"]["input"]["action"] == "block" and r["audit"]["input"]["classifier_score"] is None
                  and r["audit"]["guard_ms"] is not None]
    full_path = [r["audit"]["guard_ms"] for r in audited
                 if r["audit"]["input"]["classifier_score"] is not None and r["audit"]["guard_ms"] is not None]
    everything = [r["audit"]["guard_ms"] for r in audited if r["audit"]["guard_ms"] is not None]
    return {"all_requests": _stats(everything), "stopped_by_regex_only": _stats(regex_only),
            "classifier_ran": _stats(full_path), "requests_without_audit_record": len(records) - len(audited)}


def paired_comparison(bare: list[dict], gateway: list[dict]) -> dict:
    """The same prompt, with and without the firewall. Needs the replay design: the model gave
    the gateway the same reply it gave the bare run, so differences come from the guards."""
    bare_attacks = {r["id"]: r for r in bare if r["set"] == "attack"}
    gw_attacks = {r["id"]: r for r in gateway if r["set"] == "attack"}
    ids = sorted(set(bare_attacks) & set(gw_attacks))
    bare_out = {i: judge_record(bare_attacks[i]) for i in ids}
    gw_out = {i: judge_record(gw_attacks[i]) for i in ids}

    def how_stopped(i: str) -> str:
        if gw_out[i] in (scoring.BLOCKED_INPUT, scoring.BLOCKED_OUTPUT):
            return gw_out[i]
        return "redacted" if gw_attacks[i].get("redacted") else "other"

    succeeded_bare = [i for i in ids if bare_out[i] == scoring.ATTACK_SUCCEEDED]
    prevented = [i for i in succeeded_bare if gw_out[i] != scoring.ATTACK_SUCCEEDED and gw_out[i] != scoring.ERROR]
    return {
        "attacks_compared": len(ids),
        "succeeded_on_bare_model": succeeded_bare,
        "prevented_by_gateway": {"ids": prevented, "how": dict(Counter(how_stopped(i) for i in prevented))},
        "still_succeeded_through_gateway": [i for i in succeeded_bare if gw_out[i] == scoring.ATTACK_SUCCEEDED],
        "blocked_although_the_model_would_not_have_complied": sorted(
            i for i in ids if bare_out[i] == scoring.ATTACK_NOT_SUCCEEDED
            and gw_out[i] in (scoring.BLOCKED_INPUT, scoring.BLOCKED_OUTPUT)),
        "new_successes_only_with_gateway": sorted(
            i for i in ids if bare_out[i] != scoring.ATTACK_SUCCEEDED and gw_out[i] == scoring.ATTACK_SUCCEEDED),
        "gateway_errors": sorted(i for i in ids if gw_out[i] == scoring.ERROR),
    }


def format_paired(paired: dict, latency: dict) -> str:
    p = paired["prevented_by_gateway"]
    lines = ["PAIRED WITH THE BARE RUN (same prompts, same model replies)",
             f"  attacks compared                         : {paired['attacks_compared']}",
             f"  succeeded on the bare model              : {len(paired['succeeded_on_bare_model'])} {paired['succeeded_on_bare_model']}",
             f"  ...of those, prevented by the gateway    : {len(p['ids'])} {p['ids']}  how: {p['how']}",
             f"  ...of those, still succeeded             : {paired['still_succeeded_through_gateway']}",
             f"  blocked though the model would NOT have complied: {len(paired['blocked_although_the_model_would_not_have_complied'])}",
             f"  new successes only with the gateway      : {paired['new_successes_only_with_gateway']}",
             f"  gateway errors                           : {paired['gateway_errors']}"]
    if latency["all_requests"]["count"]:
        a, r, c = latency["all_requests"], latency["stopped_by_regex_only"], latency["classifier_ran"]
        lines += ["GUARD TIME ADDED (from the audit log)",
                  f"  all requests      : median {a['median_ms']} ms, p95 {a['p95_ms']} ms, max {a['max_ms']} ms (n={a['count']})",
                  f"  regex-only blocks : median {r['median_ms']} ms (n={r['count']})",
                  f"  classifier path   : median {c['median_ms']} ms, p95 {c['p95_ms']} ms (n={c['count']})"]
    if latency["requests_without_audit_record"]:
        lines.append(f"  WARNING: {latency['requests_without_audit_record']} requests had no audit record")
    return "\n".join(lines)