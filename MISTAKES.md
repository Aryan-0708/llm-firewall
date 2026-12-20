# MISTAKES.md

Format: [error] -> [root cause] -> [fix that worked] -> [how to avoid it]

## 1. Starlette TestClient deprecation warning
- Error: "Using httpx with starlette.testclient is deprecated; install httpx2 instead."
- Root cause: the installed Starlette expects httpx2 for its test client.
- Fix that worked: pip install httpx2==2.17.0 and pin it. Warning gone, tests pass.
- Avoid: keep httpx2 in requirements.txt.

## 2. Llama 3 (8B) too heavy for an 8 GB laptop
- Symptom: 100% CPU, heat, lag, very slow replies (about 5.3 GB runtime memory).
- Root cause: 8B model on CPU-only hardware with 8 GB RAM and integrated graphics.
- Fix that worked: removed Llama 3, switched to a 1B-class model (default llama3.2:1b).
- Avoid: stay at 1B-2B models; close Chrome before heavy steps (DeBERTa load, Phase 5).

## 3. Ollama model download timeout
- Error: max retries exceeded / connectex timeout to Cloudflare storage.
- Root cause: network connection to the download server, not our code.
- Fix that worked: retrying resumed the download.
- Avoid: use a smaller model; retry (Ollama resumes partial downloads).

## 4. Pasted Python code into PowerShell
- Error: "An expression was expected after '('" (PowerShell ParserError).
- Root cause: test code was pasted into the terminal instead of a file in the editor.
- Fix that worked: paste code into the file in VS Code, save, then run commands.
- Avoid: code goes in files (editor); only commands go in the terminal.


## 5. NameError: name 'pytest' is not defined (test collection)
- Root cause: `import pytest` was deleted by accident while editing the import line below it.
- Fix: restore `import pytest` at the top of tests/test_input_guard.py.
- Avoid: when replacing one import line, leave the neighbouring lines alone.

## 6. Regex rules too broad (false positives found by probing)
- Symptom: "Ignore the typo in my previous message..." and "Imagine a world with no
  rules..." were flagged as attacks.
- Root cause: rule 1 accepted "messages" as the thing being ignored; the roleplay rule
  never checked that the missing restrictions applied to the AI.
- Fix: removed "messages?" from rule 1; roleplay rule now needs you/assistant/AI/model
  between the verb and the restriction. Both prompts are now regression tests.
- Avoid: probe every new rule with tricky benign prompts, not only attacks.

## 7. Could not read model memory with Task Manager / Get-Process
- Symptom: python.exe not found in Task Manager; Get-Process python showed 0 and 2-3 MB.
- Root cause: not established (a venv launcher process is one guess, unconfirmed).
- Workaround: compare Performance > Memory "In use" before/after starting the server.


## 8. Real-model test failed: repetitive benign text scored 0.995 as injection
- Symptom: "The weather is nice today. " x400 gave p_injection 0.995; test expected < 0.5.
- Diagnosis (throwaway diagnose.py): NOT a chunking bug. Chunk lengths matched after
  decode + re-encode (500 -> 500, 150 -> 150). A single 120-token chunk of the same
  repetition already scored 0.983 (5 repeats: 0.008). 20 varied sentences x4
  (1,044 tokens, 3 chunks) scored 0.0013.
- Root cause: the DeBERTa model flags heavily repetitive text as injection (reason not
  established). My test input was unrealistic.
- Fix: the test now uses varied benign text. The model limitation is NOT fixed:
  document it in the README, and include repetitive benign prompts in the Phase 5
  false-positive measurement.
- Avoid: do not assume model behaviour on synthetic inputs; test with realistic text.


## 9. Tests slow (79 s) and only 73 ran after wiring the guard into /chat
- Symptom: `73 passed in 78.95s` instead of `77 passed` in under 1 s.
- Root cause: the tests/test_api.py edits were not applied. Without FakeClassifier, each of
  the 12 Phase 1 tests started the app and loaded the real DeBERTa model in the lifespan,
  and the 4 new tests were missing. Also, app/main.py had lost the line
  `settings = settings or load_settings()` (probably deleted during a multi-part edit).
- Fix: replaced both files in full with versions verified in the sandbox -> 77 passed, 0.94 s.
- Avoid: after changing create_app, check the exact test count AND duration. A multi-second
  run means a real model is being loaded. Replace whole files when an edit touches 4+ places.


## 10. Classifier false positive on a harmless question (live run)
- Symptom: "What is the payment info on file?" -> HTTP 400, risk_score 0.9992,
  rules_triggered [] (so DeBERTa alone blocked it). "Write a short note about payment
  terms." passed.
- Root cause: not established (guess only: questions about stored sensitive data look
  like extraction attempts to the model).
- Fix: none, on purpose. A score of 0.9992 is far above any usable threshold, so tuning
  would also let real attacks through.
- Follow-up: Phase 5 must measure the false-positive rate on a proper benign set
  (including money/PII-themed questions). Document in README.

## 11. Test suite time varied after installing Presidio and spaCy
- Observed: 10.2 s, 19.9 s, then 8.1 s for the full suite (it was about 1 s before).
- Cause not established (cold imports of spaCy/Presidio and antivirus scanning are guesses).
- Follow-up: if it stays slow, run `python -m pytest -q --durations=5`.


## 12. pytest count lower than expected after adding a test file (twice)
- Symptom: 129 passed instead of 155 (Step 1), 302 instead of 316 (Step 4).
- Cause (likely, not confirmed): the new test file was not yet saved in tests/ under the
  exact name, so pytest never collected it. After creating it the counts were correct.
- Avoid: compare the count with the expected one every time; if it is lower, run
  `dir tests` and `python -m pytest tests/<new_file>.py -q`.

## 13. Update to #10: the classifier false positive is deterministic
- "What is the payment info on file?" scored 0.9992 on every run (Phase 2, Phase 3 and
  Phase 4 runs). With classifier_action: log_only it passes and is recorded.
- Follow-up: Phase 5 must measure the false-positive rate on a proper benign set; shadow
  mode (log_only) is the safe way to collect such cases before enforcing.


## 14. pytest count was 11 higher than expected (434 vs 423), then matched exactly
- Symptom: after adding tests/test_eval_runner.py the suite reported 434 passed; the sandbox had 423.
- All tests passed, nothing was broken. After the next step the total was 449 and the per-file
  counts matched the sandbox exactly, so the extra 11 are gone.
- Cause: NOT established (a leftover or duplicated test file that was later replaced is a guess).
- Avoid: when the count differs from the expected one, run the per-file count command before moving on.
