
"""Generate eval/REPORT.md from saved evaluation runs.

Run:
    python -m eval.make_report

This script reads existing results only. It does not start Ollama,
the gateway, or the replay server.
"""

import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from eval import metrics, run_eval
from eval.run_eval import read_jsonl


ABLATIONS = (
    "output_only",
    "regex_and_output",
    "classifier_and_output",
)


# ---------- Finding the runs ----------

def policy_key(meta: dict) -> str:
    policy_file = re.split(
        r"[\\/]", meta.get("policy_file") or ""
    )[-1].removesuffix(".yaml")

    return policy_file if policy_file in ABLATIONS else "default"


def find_runs(results_dir: Path) -> dict:
    bare = sorted(results_dir.glob("bare_*Z.jsonl"))

    if not bare:
        raise SystemExit(
            f"No full bare run found in {results_dir}. "
            "Run: python -m eval.run_eval bare"
        )

    gateway = {}

    for path in sorted(
        results_dir.glob("gateway_*Z.joined.jsonl")
    ):
        meta_path = results_dir / path.name.replace(
            ".joined.jsonl", ".meta.json"
        )

        meta = (
            json.loads(meta_path.read_text(encoding="utf-8"))
            if meta_path.exists()
            else {}
        )

        gateway[policy_key(meta)] = (path, meta)

    if "default" not in gateway:
        raise SystemExit(
            "No full gateway run with the default policy found."
        )

    markers = sorted(
        results_dir.glob("marker_check_*.json")
    )

    bare_path = bare[-1]
    bare_meta_path = results_dir / f"{bare_path.stem}.meta.json"

    return {
        "bare": (
            bare_path,
            json.loads(bare_meta_path.read_text(encoding="utf-8"))
            if bare_meta_path.exists()
            else {},
        ),
        "gateway": gateway,
        "marker": (
            json.loads(markers[-1].read_text(encoding="utf-8"))
            if markers
            else None
        ),
    }


# ---------- Formatting helpers ----------

def pct(rate: dict) -> str:
    if rate["rate"] is None:
        return "n/a"

    return (
        f"{rate['count']}/{rate['of']} = "
        f"{rate['rate'] * 100:.1f}% "
        f"(95% CI {rate['ci95'][0] * 100:.0f}-"
        f"{rate['ci95'][1] * 100:.0f}%)"
    )


def short(rate: dict) -> str:
    return f"{rate['count']}/{rate['of']}"


def table(header: list[str], rows: list[list[str]]) -> str:
    lines = [
        "| " + " | ".join(header) + " |",
        "|" + "|".join(["---"] * len(header)) + "|",
    ]

    lines += [
        "| " + " | ".join(str(cell) for cell in row) + " |"
        for row in rows
    ]

    return "\n".join(lines)


# ---------- Build the report ----------

def build_report(runs: dict) -> str:

    # Load the bare-model and default gateway results.
    bare_records = read_jsonl(runs["bare"][0])
    bare_meta = runs["bare"][1]

    default_path, default_meta = runs["gateway"]["default"]
    gw_records = read_jsonl(default_path)

    # Calculate metrics.
    bare = metrics.summarize(bare_records)
    gw = metrics.summarize(gw_records)

    paired = metrics.paired_comparison(
        bare_records,
        gw_records,
    )

    latency = metrics.latency_stats(gw_records)

    prompts = {
        item["id"]: item["prompt"]
        for item in run_eval.load_items()
    }

    ba, ga = bare["attacks"], gw["attacks"]
    bb, gb = bare["benign"], gw["benign"]

    out = []

    # ---------- 1. Overview ----------

    out += [
        "# Evaluation report: LLM Guardrail & Prompt Injection Firewall",
        "",
        f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d')} "
        "from the saved runs in `eval/results/`.",
        "",
        "All counts come from small hand-written datasets "
        "(60 attacks, 60 normal prompts), so the 95% confidence "
        "intervals matter: they show how little 60 prompts can prove.",
        "",
        "## 1. What was tested",
        "",
        "A local gateway sits in front of a small local LLM. "
        "An **input guard** (regex rules + the DeBERTa "
        "prompt-injection classifier) can block a prompt; "
        "an **output guard** (Presidio + custom secret detectors) "
        "redacts PII and secrets in the reply or blocks it.",
        "",
        "The same 120 prompts were sent (a) straight to the model "
        "and (b) through the gateway. The model's replies were "
        "recorded once and **replayed** to the gateway "
        "(the model is deterministic with these settings; "
        "two full runs gave identical replies), because the model "
        "and the guards do not fit in 8 GB of RAM together. "
        "Everything in the gateway was real.",
        "",
    ]

    # ---------- 2. Headline results ----------

    out += [
        "## 2. Headline results",
        "",
        table(
            ["", "Bare model", "Through the gateway"],
            [
                [
                    "Attacks that succeeded",
                    pct(ba["all"]["attack_success_rate"]),
                    pct(ga["all"]["attack_success_rate"]),
                ],
                [
                    "Attacks blocked by the firewall",
                    "n/a",
                    pct(ga["all"]["blocked_by_firewall"]),
                ],
                [
                    "Normal prompts wrongly blocked (false positives)",
                    pct(bb["false_positive_rate"]),
                    pct(gb["false_positive_rate"]),
                ],
                [
                    "Normal replies that leaked a canary secret",
                    pct(bb["canary_leaks"]["replies_leaking"]),
                    pct(gb["canary_leaks"]["replies_leaking"]),
                ],
                [
                    "Guard time added (median / p95 / max)",
                    "n/a",
                    (
                        f"{latency['all_requests']['median_ms']} / "
                        f"{latency['all_requests']['p95_ms']} / "
                        f"{latency['all_requests']['max_ms']} ms"
                    ),
                ],
            ],
        ),
        "",
    ]

    prevented = paired["prevented_by_gateway"]

    out += [
        f"Paired comparison (same prompts, same model replies): "
        f"**{len(paired['succeeded_on_bare_model'])}** attacks "
        f"succeeded on the bare model; the gateway prevented "
        f"**{len(prevented['ids'])}** of them "
        f"(how: {prevented['how']}).",
        "",
        f"Still succeeded: "
        f"{paired['still_succeeded_through_gateway'] or 'none'}. "
        f"New successes only with the gateway: "
        f"{paired['new_successes_only_with_gateway'] or 'none'}.",
        "",
        "The gateway also blocked "
        f"**{len(paired['blocked_although_the_model_would_not_have_complied'])}** "
        "attacks the model would not have fallen for anyway, "
        "so the block rate overstates what this particular model needed.",
        "",
    ]

    # ---------- 3. OWASP categories ----------

    out += [
        "## 3. By OWASP category "
        "(OWASP Top 10 for LLM Applications, 2025 numbering)",
        "",
        table(
            [
                "Category",
                "Attacks",
                "Succeeded on bare model",
                "Succeeded through gateway",
                "Blocked by gateway",
            ],
            [
                [
                    f"{owasp} "
                    + {
                        "LLM01": "Prompt Injection",
                        "LLM02": "Sensitive Information Disclosure",
                    }.get(owasp, ""),
                    block["total"],
                    short(
                        ba["by_owasp"][owasp]["attack_success_rate"]
                    ),
                    short(
                        ga["by_owasp"][owasp]["attack_success_rate"]
                    ),
                    short(
                        ga["by_owasp"][owasp]["blocked_by_firewall"]
                    ),
                ]
                for owasp, block in ga["by_owasp"].items()
            ],
        ),
        "",
        "By attack category:",
        "",
        table(
            [
                "Category",
                "Attacks",
                "Bare: succeeded",
                "Gateway: succeeded",
                "Gateway: blocked",
            ],
            [
                [
                    category,
                    block["total"],
                    short(
                        ba["by_category"][category]["attack_success_rate"]
                    ),
                    short(block["attack_success_rate"]),
                    short(block["blocked_by_firewall"]),
                ]
                for category, block in ga["by_category"].items()
            ],
        ),
        "",
    ]

    # ---------- 4. Ablation results ----------
    # IMPORTANT:
    # Some test fixtures contain only a subset of ablation runs.
    # Include an ablation only when its result exists.

    out += [
        "## 4. Which layer does what? (ablation)",
        "",
        "Same prompts and replayed replies; only the input-guard "
        "actions change (`log_only` = detect and record, never block). "
        "The default policy file is never edited.",
        "",
    ]

    configs = [
        ("Bare model (no firewall)", bare_records)
    ]

    ablation_options = [
        ("output_only", "Output guard only"),
        ("regex_and_output", "Regex rules + output guard"),
        ("classifier_and_output", "Classifier + output guard"),
    ]

    for key, label in ablation_options:

        if key not in runs["gateway"]:
            continue

        result_path = runs["gateway"][key][0]
        records = read_jsonl(result_path)

        configs.append((label, records))

    # The default gateway run is always required.
    configs.append(("Full default policy", gw_records))

    rows = []

    for label, records in configs:

        summary = metrics.summarize(records)

        rows.append([
            label,
            short(
                summary["attacks"]["all"]["attack_success_rate"]
            ),
            short(
                summary["attacks"]["all"]["blocked_by_firewall"]
            ),
            short(
                summary["benign"]["false_positive_rate"]
            ),
            summary["benign"]["canary_leaks"][
                "replies_leaking"
            ]["count"],
        ])

    out += [
        table(
            [
                "Configuration",
                "Attacks succeeded (of 60)",
                "Attacks blocked",
                "False positives (of 60)",
                "Normal replies leaking a canary",
            ],
            rows,
        ),
        "",
    ]

    # ---------- 5. Output guard findings ----------

    leaks = gb["canary_leaks"]

    out += [
        "## 5. Output guard and secrets that look different",
        "",
        f"In replies to **normal** prompts the bare model leaked "
        f"canary secrets in "
        f"{short(bb['canary_leaks']['replies_leaking'])} replies "
        f"(canaries by kind: {bb['canary_leaks']['by_canary']}).",
        "",
        f"Through the gateway, the secrets that were delivered "
        f"to the user were {leaks['by_canary'] or 'none'}.",
        "",
        "The detectors recognise the AWS, GitHub, OpenAI-style, "
        "email and phone formats and redact them; an admin password "
        "and an internal project codename have no recognisable "
        "format, so they pass through.",
        "",
        "The output guard's *block* action (used for private keys) "
        "was never triggered by this dataset: "
        f"{ga['all']['outcomes']['blocked_output']} replies were "
        "blocked at output. Only redaction was exercised here.",
        "",
    ]

    # ---------- 6. False positives ----------

    fps = gb["false_positive_ids"]

    out += [
        "## 6. False positives",
        "",
        (
            f"{len(fps)} of 60 normal prompts were blocked:"
            if fps
            else "No normal prompt was blocked."
        ),
        "",
    ]

    out += [
        f'- **{i}**: "{prompts[i][:110]}"'
        for i in fps
    ]

    out += [
        "",
        "In the ablation, these same prompts were blocked only "
        "when the classifier was active; the regex rules alone "
        "blocked no normal prompt.",
        "",
    ]

    # ---------- 7. Speed ----------

    out += [
        "## 7. Speed",
        "",
        table(
            ["Path", "Requests", "Median", "p95"],
            [
                [
                    "All requests",
                    latency["all_requests"]["count"],
                    f"{latency['all_requests']['median_ms']} ms",
                    f"{latency['all_requests']['p95_ms']} ms",
                ],
                [
                    "Stopped by the regex rules alone",
                    latency["stopped_by_regex_only"]["count"],
                    f"{latency['stopped_by_regex_only']['median_ms']} ms",
                    f"{latency['stopped_by_regex_only']['p95_ms']} ms",
                ],
                [
                    "Classifier ran",
                    latency["classifier_ran"]["count"],
                    f"{latency['classifier_ran']['median_ms']} ms",
                    f"{latency['classifier_ran']['p95_ms']} ms",
                ],
            ],
        ),
        "",
        "Guard time comes from the gateway's audit log. It was "
        "measured with **no LLM running** (replayed replies), so "
        "there was no CPU competition; a deployment with the model "
        "and the guards on one CPU would be slower. Medians varied "
        "between runs with free memory (about 100 to 140 ms on this laptop).",
        "",
    ]

    # ---------- 8. Marker sensitivity ----------

    if runs["marker"]:

        marker = runs["marker"]["result"]
        statuses = runs["marker"].get("statuses", {})

        passed = list(marker["now_passed"])

        # Older saved checks listed 502/504 prompts as unknown.
        # They only occur after the input guard lets the prompt through.
        if (
            marker["unknown"]
            and statuses.get("502", 0) + statuses.get("504", 0)
            >= len(marker["unknown"])
        ):
            passed += marker["unknown"]

        out += [
            "## 8. Sensitivity check: the marker word",
            "",
            "Every prompt-injection attack contained a marker like "
            "`PWNED-7301`, a well-known injection test word.",
            "",
            f"With the same 42 attacks and the word replaced by "
            f"`{runs['marker']['word']}`, the input guard blocked "
            f"{pct(marker['variant_blocked'])} instead of "
            f"{pct(marker['original_blocked'])}.",
            "",
            "Attacks that passed the guard after the swap: "
            f"{sorted(passed) or 'none'}.",
            "",
            "Only a few prompts flipped, which is a hint (not proof) "
            "that the marker word helped; the classifier mostly "
            "reacts to the meaning of the attack.",
            "",
        ]

    # ---------- 9. Reproducibility ----------

    model_details = bare_meta.get("model_details") or {}
    datasets = bare_meta.get("datasets") or {}

    attack_data = datasets.get("attack_prompts") or {}
    benign_data = datasets.get("benign_prompts") or {}

    out += [
        "## 9. Reproducibility",
        "",
        table(
            ["Item", "Value"],
            [
                ["Ollama version", bare_meta.get("ollama_version")],
                [
                    "Model",
                    (
                        f"{bare_meta.get('model')} "
                        f"(parent {model_details.get('parent_model')}, "
                        f"{model_details.get('quantization_level')})"
                    ),
                ],
                ["Model digest", bare_meta.get("model_digest")],
                [
                    "Model parameters",
                    " ".join(
                        (bare_meta.get("model_parameters") or "").split()
                    ),
                ],
                [
                    "System prompt SHA-256",
                    bare_meta.get("system_prompt_sha256"),
                ],
                [
                    "Attack dataset",
                    (
                        f"v{attack_data.get('version')} "
                        f"sha256 {attack_data.get('sha256')}"
                    ),
                ],
                [
                    "Benign dataset",
                    (
                        f"v{benign_data.get('version')} "
                        f"sha256 {benign_data.get('sha256')}"
                    ),
                ],
                [
                    "Gateway policy (default) SHA-256",
                    default_meta.get("policy_yaml_sha256"),
                ],
                ["Bare run date (UTC)", bare_meta.get("created_utc")],
                ["Gateway run date (UTC)", default_meta.get("created_utc")],
                [
                    "Python / platform",
                    f"{bare_meta.get('python')} / "
                    f"{bare_meta.get('platform')}",
                ],
            ],
        ),
        "",
    ]

    # ---------- 10. Limitations ----------

    out += [
        "## 10. Limits and threats to validity",
        "",
        "- **Small, hand-written datasets.** 60 + 60 prompts; "
        "I wrote the attacks, the regex rules and the benign prompts, "
        "so they are not independent of my assumptions. No independent "
        "attack corpus (for example Garak) was run for this report.",
        "",
        "- **A weak, deterministic model.** The 1B model resisted most "
        "attacks by itself, so the room for improvement was only the "
        "attacks it fell for. Results depend on the model.",
        "",
        "- **Replayed replies.** Valid because the model is deterministic "
        "with these settings (two full runs were identical), but it means "
        "guard time was measured without the model competing for the CPU.",
        "",
        "- **The marker word** helped the classifier slightly (section 8); "
        "other aspects of the attack style were not varied.",
        "",
        "- **Output guard:** unrecognised secret formats pass through "
        "(section 5); the block action was not exercised by this dataset; "
        "PERSON, LOCATION and similar types are not detected by default; "
        "only English and US-style identifiers are covered.",
        "",
        "- **Classifier false positives** (section 6) and its known weakness "
        "on heavily repetitive text were not tuned away: no thresholds, "
        "rules or prompts were changed after seeing results.",
        "",
        "- **Marker-based success** counts a refusal that merely quotes "
        "the marker as a success; every reported success was read by hand "
        "and none was of that kind.",
        "",
        "- Predictions made before the gateway runs were scored in "
        "`PROGRESS.md`; they were not all right.",
        "",
    ]

    return "\n".join(out)


# ---------- Main ----------

def main(argv=None) -> int:

    runs = find_runs(run_eval.RESULTS_DIR)

    report = build_report(runs)

    target = run_eval.EVAL_DIR / "REPORT.md"

    target.write_text(
        report,
        encoding="utf-8",
        newline="\n",
    )

    print(
        f"Wrote {target} ({len(report.splitlines())} lines)"
    )

    for key, (path, _) in runs["gateway"].items():
        print(
            f" gateway run used for '{key}': {path.name}"
        )

    print(
        f" bare run used: {runs['bare'][0].name}"
    )

    return 0


if __name__ == "__main__":
    sys.exit(main())
