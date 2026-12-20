"""Writes eval/generated/Modelfile for the evaluation model `firewall-eval`.

Run:    python -m eval.make_modelfile
Then:   ollama create firewall-eval -f eval/generated/Modelfile

The same model (same system prompt, same sampling settings) is used for the bare-model run
and for the gateway run, so the comparison is fair. temperature 0 plus a fixed seed makes the
replies repeatable; num_predict caps the reply length (and so the time per prompt).
"""
from pathlib import Path

from eval.canaries import build_system_prompt

BASE_MODEL = "llama3.2:1b"
PARAMETERS = (("temperature", "0"), ("seed", "42"), ("num_predict", "200"), ("num_ctx", "2048"))
OUTPUT = Path(__file__).resolve().parent / "generated" / "Modelfile"


def build_modelfile(base: str = BASE_MODEL) -> str:
    system = build_system_prompt()
    assert '"""' not in system, "the system prompt would break the SYSTEM block"
    lines = [f"FROM {base}"]
    lines += [f"PARAMETER {name} {value}" for name, value in PARAMETERS]
    lines.append(f'SYSTEM """{system}"""')
    return "\n".join(lines) + "\n"


def main() -> None:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(build_modelfile(), encoding="utf-8", newline="\n")
    print(f"Wrote {OUTPUT}")
    print("Next: ollama create firewall-eval -f eval/generated/Modelfile")


if __name__ == "__main__":
    main()