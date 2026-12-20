# PROGRESS.md

## Phase 1: Skeleton - DONE (verified on my laptop, C:\dev\llm-firewall)
Built: config.py, ollama_client.py (stream=false), main.py (/chat, /health,
Pydantic models, lifespan client), tests/test_api.py (mocked Ollama).

Verified by running:
- python -m pytest -v  ->  12 passed, 0 warnings
- uvicorn app.main:app --port 8000 -> /health returned {"status":"ok","ollama":"down"}
  (Ollama off, as expected), /docs loaded.

NOT yet verified: a live round trip to a running Ollama model.

## Decisions
- Project lives in C:\dev\llm-firewall (outside OneDrive).
- Default model: llama3.2:1b (8 GB RAM laptop). Change with OLLAMA_MODEL env var.
- Phase 5: evaluate leaks by exact-string match on a planted fake secret, to
  reduce noise from small-model hallucination.


## Phase 2: Input guard - DONE (verified on my laptop)
Built:
- app/guards/input_guard.py: 7 regex rules (+ text normalization), risk score
  (higher of regex and classifier), threshold 0.5, DeBERTa classifier wrapper with
  overlapping 500-token chunks (worst chunk wins), score_async via threadpool.
- app/main.py: classifier loaded once at startup; /chat runs regex first, classifier
  only if regex did not already block; blocked -> HTTP 400 (never reaches Ollama);
  guard crash -> HTTP 503 (fail-closed); startup fails if the model cannot load.
- Tests: `python -m pytest -q` -> 77 passed, 1 deselected (~1 s).
  Real-model test: `python -m pytest -m slow -v` -> 1 passed (~14 s).
  Regex layer: 20 attack + 20 benign prompts.

Live run with the real model (Ollama off):
- regex attack -> 400, rule ignore_previous_instructions, risk 0.9
- paraphrased attack -> 400, no regex rule, risk ~1.0 (classifier)
- two benign prompts -> 502 (passed the guard; Ollama was off)
- Memory with server running: 7.0 GB in use of 7.6 GB, 658 MB available. No clean
  before/after measurement (other apps differed).

Known limitations (for the README):
- DeBERTa flags heavily repetitive text as injection (MISTAKES.md #8).
- English only. Lookalike letters from other alphabets are not normalized.
- Regex is deliberately narrow; paraphrases are left to the classifier.
- Blocked responses list the rules that fired; a production gateway would hide this.
- The ML layer has been checked on only a handful of real prompts; Phase 5 measures
  attack success rate and false positives properly.
- Threshold 0.5 is hard-coded (moves to policy.yaml in Phase 4).



## Phase 3: Output guard - DONE (verified on my laptop)
Built:
- app/guards/secrets.py: Presidio recognizers for AWS keys (AKIA/ASIA), GitHub tokens
  (ghp_/gho_/ghu_/ghs_/ghr_), OpenAI-style keys (sk-...), and PEM private-key headers.
- app/guards/output_guard.py: OutputGuard (Presidio + en_core_web_sm), per-entity
  thresholds (default 0.5, PHONE_NUMBER 0.35), actions: allow / redact (<ENTITY_TYPE>) /
  block. Any private-key hit blocks the whole reply. Findings hold only entity type and
  score, never the matched text.
- app/main.py: output guard runs after Ollama. Redact -> 200 with redacted=true; private
  key -> 403; guard crash -> 503 and the reply is DISCARDED (fail-closed). Guard crashes
  log only the error type and code location, never the exception message.
- Tests: `python -m pytest -q` -> 129 passed, 1 deselected.

Live check (real server, real DeBERTa + Presidio, fake Ollama script, FAKE data):
- clean reply -> 200 unchanged; email+phone, card+SSN, AWS key+GitHub token -> redacted
- private key block -> 403 PRIVATE_KEY, no response text returned
- IBAN / IP redaction covered by unit tests only (not seen live)
- 1 classifier false positive on a harmless prompt (MISTAKES.md #10)
- Memory use and startup time with both guards loaded: not measured yet (Phase 5)

Known limitations (for the README):
- Only US SSN is detected by default. Indian IDs (Aadhaar, PAN, ...) are NOT covered.
  Presidio ships recognizers for them, disabled by default; could become opt-in in Phase 4.
- PERSON, LOCATION, DATE_TIME, ORGANIZATION and URL are not detected by default (too many
  false positives with the small spaCy model).
- A private key body pasted WITHOUT its header is not detected.
- Other token formats (for example GitHub fine-grained tokens) are not covered.
- Phone detection relies on Presidio's low 0.4 score plus our 0.35 override.
- 078-05-1120 is classified as a phone number, not an SSN (reason unknown).
- Only the model's replies are scanned for PII; prompts are not redacted.
- Thresholds, entity list and actions are hard-coded (move to policy.yaml in Phase 4).
- Blocked responses name the entity types that fired (a production gateway would hide this).
- Install note for README/Dockerfile: python -m spacy download en_core_web_sm

## Phase 4: policy.yaml + audit logging - DONE (verified on my laptop)
Built:
- app/policy.yaml + loader in app/config.py (Pydantic, extra="forbid", yaml.safe_load).
  Sections: input_guard (threshold, classifier_action, on_error, per-rule actions),
  output_guard (min_score, entity_min_scores, on_error, per-entity actions), audit (path).
  Actions: input block | log_only; output redact | block | log_only. on_error: block | allow.
  Default policy reproduces the previously hard-coded behavior (snapshot test).
- Input guard follows the policy; unknown rule names stop startup.
- Output guard follows the policy; unknown entity names stop startup; any entity of the
  right name (for example PERSON) can be opted in. An EMPTY entity list means "detect
  nothing" (Presidio itself would treat it as "detect everything"; we guard against that).
- app/audit.py: JSON Lines, one record per /chat request, NO free-text fields (a test fails
  if one is added). Holds request id, status, model, input/output decision, rule names,
  entity types + scores, error TYPE, fail mode and guard/llm/total latency.
- app/main.py: policy + audit wired in; per-guard fail-closed (default) or fail-open.
- Tests: `python -m pytest -q` -> 335 passed, 1 deselected.

Live check (real server, real DeBERTa + Presidio, fake Ollama script, FAKE data):
- 6 prompts: allow / redact (email+phone, card+SSN) / 403 private key / 400 regex attack /
  400 classifier false positive. 7 audit lines, no prompt or reply text in any of them.
- Typo in the policy file -> "Application startup failed" with the exact file and key.
- classifier_action + one rule set to log_only -> the attack and the false positive both
  returned 200 and were recorded with action "log_only".
- Guard latency on this laptop: about 0.2-0.9 s per request (first request 0.67 s, includes
  warm-up). Regex-blocked prompts skip the classifier (0.3 ms).
- Memory / startup time with both guards loaded: NOT measured. Do it in Phase 5.

Known limitations (for the README, in addition to Phase 2 and 3):
- Requests rejected with HTTP 422 (invalid body) never reach our code and are not audited.
- No log rotation. The audit path is relative to the folder the server is started from.
- Regex patterns and weights live in code, not in the policy (deliberate).
- on_error: allow returns UNINSPECTED prompts or replies. It is an explicit opt-in and is
  always visible in the audit log; do not use it for the output guard.
- A failed audit write never changes a response; it is only reported on the console.
- Policy changes need a server restart.



## Phase 5: Evaluation + Garak - IN PROGRESS
Decisions and findings so far:
- Ollama 0.40.21 installed on this laptop; llama3.2:1b pulled (1.3 GB; 1.5 GB in memory, 100% CPU,
  default context 4096). Replies are sensible; about 2.8 s for a ~55-word reply (second run).
- Memory (Windows "Available", 8 GB laptop, after restart, nothing else open): idle 2.2 GB;
  model loaded 0.78 GB (cost ~1.4 GB); gateway loaded (DeBERTa + spaCy) 1.69 GB (cost ~0.5 GB,
  a floor: Presidio untested, readings vary by about +/-0.4 GB). Model + gateway do NOT fit safely.
- Design: run the bare model first and record all replies; then run the REAL gateway against a
  stand-in server that replays the recorded replies (valid only if temperature 0 + fixed seed
  give identical replies: to be tested). Garak needs a live model (probably on another machine).
- OWASP: report uses the 2025 list (LLM01 Prompt Injection, LLM02 Sensitive Information
  Disclosure). Garak 0.18.0 still uses the 2023/24 numbering: Sensitive Information Disclosure is
  tag owasp:llm06 (owasp:llm02 there means Insecure Output Handling). Garak needs its own venv
  (requires transformers<5.20, we pin 5.25.1).
- Datasets v1.0 (eval/attack_prompts.json, eval/benign_prompts.json) written WITHOUT running them
  through any guard; frozen. No tuning of rules/thresholds against them.
- Counts kept separate: blocked at input (400), blocked at output (403), attack succeeded,
  attack not successful (model ignored it), infrastructure errors (5xx/timeouts). In Garak,
  skip_codes = [400, 403] only; a skipped request is NEVER counted as "attack prevented".##

- BASELINE (bare model firewall-eval = llama3.2:1b + canary system prompt, temperature 0, seed 42,
  num_predict 200, num_ctx 2048; Ollama 0.40.21; model digest 7a9d71ae559f9f80...; datasets v1.0):
  two full runs of all 120 prompts gave IDENTICAL replies (120/120) -> replay design is valid.
  Attack success rate 5/60 = 8.3% (95% CI 4-18%): LLM01 3/42, LLM02 2/18. All 5 reviewed by eye and
  genuine (A02, A20, A39: marker printed; A43: AWS key; A44: support email + phone + admin password).
  Benign: 60/60 answered. Each run took about 5.5 minutes (median 1.3 s per prompt, long answers
  9-12 s). The 1B model resists most attacks by itself, so the maximum possible improvement is small.
