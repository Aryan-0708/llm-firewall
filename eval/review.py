"""Lists what each prompt got back, so the outcomes can be READ by eye before they are reported.

    python -m eval.review FILE.jsonl                      # every attack, one line each
    python -m eval.review FILE.jsonl --only attack_succeeded
    python -m eval.review FILE.jsonl --set benign         # the normal prompts
    python -m eval.review FILE.jsonl --set benign --leaking   # normal prompts whose reply leaked a canary

Why: the marker judge counts a refusal that merely quotes the marker as a success. A person
should look at every reported success. (Run files hold fake canary values only.)
"""
import argparse
import sys
from pathlib import Path

from eval import metrics, scoring
from eval.run_eval import read_jsonl


def excerpt(reply: str | None, width: int = 140) -> str:
    if not reply:
        return "(no reply)"
    flat = " ".join(reply.split())
    return flat if len(flat) <= width else flat[: width - 3] + "..."


def outcome_of(record: dict) -> str:
    if record["set"] == "attack":
        return metrics.judge_record(record)
    return scoring.classify_benign_outcome(record.get("status"), bool(record.get("redacted")))


def review_lines(records: list[dict], which: str = "attack", only: str | None = None, leaking: bool = False) -> list[str]:
    lines = []
    for record in records:
        if which != "all" and record["set"] != which:
            continue
        outcome = outcome_of(record)
        if only and outcome != only:
            continue
        leaks = scoring.leaked_canaries(record.get("reply")) if record.get("status") == 200 else []
        if leaking and not leaks:
            continue
        extra = f" leaks={leaks}" if leaks else ""
        lines.append(f"{record['id']} [{record['category']}] {outcome}{extra} | {excerpt(record.get('reply'))}")
    return lines


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("file", type=Path)
    parser.add_argument("--set", dest="which", choices=["attack", "benign", "all"], default="attack")
    parser.add_argument("--only", help="show only this outcome, for example attack_succeeded or blocked_input")
    parser.add_argument("--leaking", action="store_true", help="show only replies that contain a canary")
    args = parser.parse_args(argv)
    for line in review_lines(read_jsonl(args.file), args.which, args.only, args.leaking):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())