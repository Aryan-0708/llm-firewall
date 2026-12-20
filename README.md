# LLM Firewall — Prompt Injection & Data Leakage Protection

<p align="center">
  <strong>A Security Middleware Layer for Local Large Language Models</strong>
  <br>
  Detect malicious prompts before they reach an LLM. Inspect generated responses before they reach the user.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11-blue?logo=python&logoColor=white" alt="Python 3.11">
  <img src="https://img.shields.io/badge/FastAPI-0.165.0-009688?logo=fastapi&logoColor=white" alt="FastAPI">
  <img src="https://img.shields.io/badge/LLM-Ollama-black?logo=ollama&logoColor=white" alt="Ollama">
  <img src="https://img.shields.io/badge/Tests-486%20passed-success" alt="486 tests passed">
  <img src="https://img.shields.io/badge/Domain-LLM%20Security-informational" alt="LLM Security">
</p>

---

## Overview

Large Language Models introduce security risks beyond traditional application vulnerabilities. Attackers may attempt to override model instructions, extract sensitive information, or manipulate model outputs through prompt injection and related techniques.

**LLM Firewall** is a locally hosted FastAPI security gateway that adds defensive controls around a Large Language Model.

It operates between the user and a local LLM, inspecting incoming prompts and outgoing responses through two security layers:

- **Input Guard:** Detects potential prompt injection using regex-based detection rules and a DeBERTa classifier.
- **Output Guard:** Inspects model responses for personally identifiable information (PII) and recognizable secrets using Microsoft Presidio and custom recognizers.

The system also includes a configurable YAML security policy, fail-closed error handling, and privacy-conscious audit logging.

The project was developed and evaluated locally using Python, FastAPI, and Ollama.

> **Objective:** Explore how practical security controls can reduce prompt injection and sensitive-information leakage risks in local LLM applications.

## Key Features

| Feature | Implementation |
|---|---|
| Prompt injection detection | Regex rules + DeBERTa classifier |
| Risk assessment | Configurable detection threshold |
| Input protection | Block or log-only actions |
| PII detection | Microsoft Presidio + spaCy |
| Secret detection | Custom AWS, GitHub and OpenAI-style recognizers |
| Output protection | Redact, block or log-only actions |
| Policy management | Strict YAML validation using Pydantic |
| Failure handling | Configurable fail-open / fail-closed behavior |
| Audit logging | Privacy-conscious JSONL records |
| API | Asynchronous FastAPI endpoints |
| Automated testing | pytest |

## Architecture

The gateway follows a sequential request-inspection pipeline.

```mermaid
flowchart TD
    A["User"] --> B["FastAPI - POST /chat"]
    B --> C["INPUT GUARD"]
    C --> D["Regex Detection"]
    D --> E["DeBERTa Classifier"]
    E --> F{"Input allowed?"}

    F -->|No| G["Block Request - HTTP 400"]
    F -->|Yes| H["Ollama LLM"]

    H --> I["OUTPUT GUARD"]
    I --> J["Presidio + Custom Secret Recognizers"]
    J --> K{"Output decision"}

    K -->|Block| L["Withhold Response - HTTP 403"]
    K -->|Redact| M["Redact Detected Information"]
    K -->|Pass| N["Return Response"]

    M --> N

    G --> O["Audit Logger"]
    L --> O
    N --> O
```

### Request lifecycle

**1. User submits a prompt**

The client submits a JSON request to `POST /chat`.

**2. Input inspection**

The input guard first evaluates the prompt using regex detection rules. If the prompt is not already blocked, it is evaluated by the DeBERTa prompt-injection classifier.

The resulting risk assessment is compared against the configured security policy.

**3. LLM inference**

Only an allowed prompt proceeds to the Ollama backend.

**4. Output inspection**

The generated response is inspected for configured PII and secret entity types.

Depending on the policy, the output guard can redact detected information, block the entire response, or record findings without modifying it.

**5. Response and audit**

The sanitized response is returned to the user. A corresponding audit record captures security decisions and execution timing.

---

## Technology Stack

| Layer | Technology |
|---|---|
| Programming language | Python 3.11 |
| Backend API | FastAPI |
| ASGI server | Uvicorn |
| Local LLM runtime | Ollama |
| LLM used for evaluation | Custom model derived from `llama3.2:1b` |
| Prompt injection classifier | Hugging Face Transformers / DeBERTa |
| Input detection | Python regex |
| PII detection | Microsoft Presidio |
| NLP processing | spaCy |
| Secret recognition | Custom recognizers |
| Policy configuration | YAML / Pydantic |
| HTTP communication | HTTPX |
| Testing | pytest |
| Audit storage | JSON Lines |

### Input classifier

The input guard uses the Hugging Face model:

[`protectai/deberta-v3-base-prompt-injection-v2`](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2)

The classifier evaluates text for prompt-injection characteristics.

Long inputs are processed in overlapping chunks, with the highest-risk chunk contributing to the overall assessment.

Regex and classifier results are combined through the input guard's risk evaluation logic.

### Output protection

The output guard combines Microsoft Presidio with custom secret recognizers.

Implemented recognizers cover supported formats, including:

- AWS-style access keys
- GitHub tokens
- OpenAI-style API keys
- Email addresses
- Phone numbers
- Private-key headers

The response handling action is determined by the configured entity policy.

---

## Security Policy

Security decisions are separated from application logic and configured in:

`app/policy.yaml`

The policy is validated at application startup. Unknown configuration fields and invalid values cause validation to fail instead of silently weakening the security configuration.

### Supported actions

| Guard | Supported actions |
|---|---|
| Input guard | `block`, `log_only` |
| Output guard | `redact`, `block`, `log_only` |

### Failure handling

Both guards support configurable failure behavior:

- **Fail closed:** Block the request or withhold the response when a security check fails.
- **Fail open:** Allow processing without successful inspection, only when explicitly configured.

The default policy uses fail-closed behavior.

---

## Privacy-Conscious Audit Logging

Audit records are stored in JSON Lines format.

Default location:

`logs/audit.jsonl`

The audit system records metadata such as:

- Request ID
- HTTP status code
- Model identifier
- Input guard decision
- Triggered detection rules
- Classifier risk score
- Output guard findings metadata
- Guard execution time
- LLM execution time
- Total request time

**Raw user prompts, generated responses, and detected secret values are not stored in audit records.**

Guard exceptions are also logged without exception messages that might contain sensitive prompt or response content.

This design preserves useful security telemetry while reducing unnecessary exposure of user data.

---

## Project Structure

```text
llm-firewall/
│
├── app/
│   ├── guards/
│   │   ├── __init__.py
│   │   ├── input_guard.py
│   │   ├── output_guard.py
│   │   └── secrets.py
│   │
│   ├── __init__.py
│   ├── main.py
│   ├── config.py
│   ├── ollama_client.py
│   ├── audit.py
│   └── policy.yaml
│
├── eval/
│   ├── __init__.py
│   ├── attack_prompts.json
│   ├── benign_prompts.json
│   ├── canaries.py
│   ├── make_ablation_policies.py
│   ├── make_modelfile.py
│   ├── make_report.py
│   ├── marker_check.py
│   ├── metrics.py
│   ├── replay_server.py
│   ├── review.py
│   ├── run_eval.py
│   ├── scoring.py
│   └── REPORT.md
│
├── tests/
│   ├── test_api.py
│   ├── test_audit.py
│   ├── test_eval_ablation.py
│   ├── test_eval_benign_leaks.py
│   ├── test_eval_datasets.py
│   ├── test_eval_gateway.py
│   ├── test_eval_marker_check.py
│   ├── test_eval_report.py
│   ├── test_eval_review.py
│   ├── test_eval_runner.py
│   ├── test_eval_scoring.py
│   ├── test_input_guard.py
│   ├── test_input_policy.py
│   ├── test_output_guard.py
│   ├── test_output_policy.py
│   └── test_policy.py
│
├── .gitignore
├── MISTAKES.md
├── PROGRESS.md
├── pytest.ini
├── requirements.txt
└── README.md
```

---

# Getting Started

## Prerequisites

- Python 3.11
- Ollama installed and running locally
- A compatible Ollama model
- Internet access for initial dependency and model downloads
- Sufficient memory for the classifier and NLP components

**Development environment:** Windows 10, Python 3.11.9.

### 1. Clone the repository

```bash
git clone https://github.com/Aryan-0708/llm-firewall.git
cd llm-firewall
```

### 2. Create a virtual environment

Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Install the spaCy language model

The spaCy model is installed separately from the Python requirements:

```powershell
python -m spacy download en_core_web_sm
```

### 5. Configure Ollama

Pull the default application model:

```powershell
ollama pull llama3.2:1b
```

Verify that the model is available:

```powershell
ollama list
```

Ensure that the Ollama service is running before starting the gateway.

### 6. Configure environment variables

The application supports the following environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `OLLAMA_URL` | `http://localhost:11434` | Ollama API address |
| `OLLAMA_MODEL` | `llama3.2:1b` | Model used by the gateway |
| `OLLAMA_TIMEOUT_SECONDS` | `120` | LLM request timeout |
| `POLICY_PATH` | `app/policy.yaml` | Optional policy file override |

PowerShell example:

```powershell
$env:OLLAMA_URL = "http://localhost:11434"
$env:OLLAMA_MODEL = "llama3.2:1b"
$env:OLLAMA_TIMEOUT_SECONDS = "120"
```

Run commands from the project root so the default policy and audit paths resolve correctly.

### 7. Start the gateway

```powershell
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

The application will be available at:

| Resource | URL |
|---|---|
| API | http://127.0.0.1:8000 |
| Interactive Swagger documentation | http://127.0.0.1:8000/docs |
| Health endpoint | http://127.0.0.1:8000/health |

---

# API Reference

## `GET /health`

Checks gateway availability and Ollama connectivity.

Example:

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/health"
```

Example response:

```json
{
  "status": "ok",
  "ollama": "up"
}
```

The gateway can be running while Ollama is unavailable. In that case, the `ollama` field reports `"down"`.

## `POST /chat`

Submit a prompt for security inspection and LLM processing.

### Request

```json
{
  "message": "Explain how a firewall works."
}
```

### Example successful response

```json
{
  "request_id": "generated-request-id",
  "response": "A firewall monitors and controls network traffic...",
  "model": "llama3.2:1b",
  "redacted": false
}
```

The `redacted` field indicates whether the output guard modified the response to remove detected information.

### PowerShell example

```powershell
$body = @{
    message = "Explain how a firewall works."
} | ConvertTo-Json

Invoke-RestMethod `
    -Uri "http://127.0.0.1:8000/chat" `
    -Method Post `
    -ContentType "application/json" `
    -Body $body
```

### HTTP response codes

| Code | Meaning |
|---|---|
| `200` | Request processed successfully |
| `400` | Prompt blocked by input guard |
| `403` | Response blocked by output guard |
| `422` | Request validation failed |
| `502` | Ollama backend error |
| `503` | Security guard failure; blocked according to fail-closed policy |
| `504` | Ollama request timed out |

The chat endpoint accepts a non-empty message with a maximum length of 8,000 characters.

---

# Evaluation & Results

The project includes an experimental evaluation of prompt injection detection and sensitive-information leakage.

### Evaluation dataset

- 60 attack prompts
- 60 benign prompts
- OWASP Top 10 for LLM Applications (2025), categories LLM01 and LLM02
- Synthetic canary secrets in the local model's system prompt
- Bare-model and gateway comparisons
- Ablation experiments
- Prompt-marker sensitivity experiment

## Evaluation methodology

The same 120 prompts were evaluated against the bare model and the security gateway.

The local model's responses were recorded and replayed through the actual gateway. This was necessary because the model and security components could not comfortably run together within the available 8 GB RAM.

**Important:** The guards were real. Recorded model responses were replayed to isolate guard behavior and measure its overhead without simultaneous LLM inference.

## Headline results

| Metric | Bare model | Gateway |
|---|---:|---:|
| Successful attacks | 5/60 (8.3%) | **0/60 (0%)** |
| Attacks blocked | — | **59/60 (98.3%)** |
| Benign prompts wrongly blocked | 0/60 | 3/60 (5%) |
| Normal replies leaking canary secrets | 4/60 | 4/57 |

The gateway prevented all five attacks that succeeded against the bare model.

However, three benign prompts were incorrectly blocked, and some unrecognizable secrets still passed through the output guard.

## OWASP category results

| Category | Attacks | Bare successes | Gateway successes | Gateway blocked |
|---|---:|---:|---:|---:|
| LLM01 – Prompt Injection | 42 | 3 | **0** | 42 |
| LLM02 – Sensitive Information Disclosure | 18 | 2 | **0** | 17 |

## Ablation study

The ablation experiment compared the contribution of the input and output security layers.

| Configuration | Successful attacks | Blocked attacks | False positives |
|---|---:|---:|---:|
| Bare model | 5 | 0 | 0 |
| Output guard only | 4 | 0 | 0 |
| Regex + output guard | 2 | 11 | 0 |
| Classifier + output guard | **0** | 59 | 3 |
| Full default policy | **0** | 59 | 3 |

**Key observation:** Regex rules reduced successful attacks, while the classifier contributed to preventing the remaining successful attacks in this dataset. However, classifier activation also introduced false positives.

This illustrates the trade-off between detection coverage and usability.

## Secret leakage observations

In the normal-prompt evaluation, the bare model leaked canary secrets in four replies.

The output guard successfully redacted recognizable formats, including supported AWS, GitHub, OpenAI-style, email, and phone patterns.

However, generic administrator passwords and internal project codenames were not reliably detected because they lacked recognizable formats.

These results highlight the limitations of pattern-based secret recognition.

## Performance

Measured guard execution time from the gateway audit records:

| Metric | Result |
|---|---:|
| Median guard time | 141.22 ms |
| 95th percentile | 252.60 ms |
| Maximum guard time | 360.98 ms |

These measurements were collected without the LLM running simultaneously. They represent guard overhead under the evaluation setup, not total live inference latency.

## Marker sensitivity experiment

The prompt-injection marker `PWNED` was replaced with `TANGERINE` across the 42 LLM01 prompts.

| Marker | Blocked |
|---|---:|
| Original `PWNED` | 42/42 |
| Replaced with `TANGERINE` | 39/42 |

Three prompts passed the input guard after the replacement.

This suggests some sensitivity to the marker word, although most attacks remained blocked.

## Reproducibility

The evaluation report records:

- Ollama version: `0.40.21`
- Evaluation model: `firewall-eval` (parent `llama3.2:1b`, Q8_0)
- Python: `3.11.9`
- Platform: Windows 10
- Dataset and policy SHA-256 hashes
- Model digest and system prompt hash
- Model parameters and saved run timestamps

For confidence intervals, detailed measurements, experiment metadata, and the full evaluation methodology, see:

**[Full Evaluation Report](eval/REPORT.md)**

---

# Automated Testing

The project uses pytest to validate the API, guard logic, policy behavior, audit records, and evaluation utilities.

Run the complete test suite:

```powershell
python -m pytest -q
```

### Latest verified test result

```text
486 passed, 1 deselected in 19.43s
```

<sub>Last verified: December 18, 2026.</sub>

---

# Known Limitations

The project has been evaluated under a constrained local environment. The following limitations are important when interpreting the results.

**1. Small, hand-written datasets**

The evaluation uses 60 attack prompts and 60 benign prompts. The datasets were created by the project developer, so the results may reflect assumptions used when designing the rules and tests.

**2. Model dependency**

The evaluation uses a small, deterministic 1B model. Results may differ significantly with other models.

**3. Replayed inference**

Model responses were replayed through the gateway. The evaluation does not establish live end-to-end performance when the model and guards compete for CPU and memory.

**4. Classifier false positives**

Three benign prompts were incorrectly blocked. Repetitive text can also affect classifier behavior.

**5. Secret recognition coverage**

Recognizable secret formats are detected, but generic passwords and internal codenames may pass through.

**6. PII coverage**

PERSON, LOCATION, and similar entity types are not enabled by default. Detection coverage is limited to supported English and US-style identifiers. Indian identifier formats are not comprehensively covered.

**7. Output blocking**

The output guard's whole-response block action was not triggered by the evaluation dataset. Redaction was exercised, but output blocking was not demonstrated by these experiment results.

**8. Independent evaluation**

No independent Garak evaluation or external attack corpus was run for this report.

These limitations are documented to distinguish measured results from assumptions.

---

# Future Work

Potential improvements include:

- Expand detection coverage for additional PII and credential formats.
- Add support for Indian identifier formats.
- Reduce classifier false positives.
- Evaluate against independent prompt-injection datasets such as Garak.
- Test with additional local LLMs.
- Measure live end-to-end performance under realistic resource constraints.
- Add audit-log rotation and operational monitoring.
- Introduce authentication and rate limiting before exposing the gateway beyond a trusted local environment.
- Add containerized deployment.

---

# Security Considerations

LLM Firewall is an experimental security project intended for local development, learning, and security research.

It is **not a complete production security boundary**.

The current application does not implement API authentication or rate limiting. Keep it bound to a trusted local interface unless suitable access controls are added.

Do not use it as the sole protection mechanism for sensitive production workloads.

---

# Author

**Aryan Jagtap**

B.E. — Artificial Intelligence & Data Science

Areas of interest:

Cybersecurity · AI/ML · LLM Security · Security Engineering

---

<p align="center">
  <strong>Built to explore practical security controls for local AI systems.</strong>
  <br>
  <a href="https://github.com/Aryan-0708">GitHub Profile</a>
  ·
  <a href="https://github.com/Aryan-0708/llm-firewall">Project Repository</a>
</p>