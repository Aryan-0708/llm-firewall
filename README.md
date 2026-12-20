# LLM Firewall — Prompt Injection & Data Leakage Protection

\<p align="center">
&#x20; \*\*A security middleware layer for local Large Language Models\*\*
&#x20; \<br/>
&#x20; Detect malicious prompts before they reach an LLM. Inspect generated responses before they reach the user.
\</p>

\<p align="center">
&#x20; ![Python]\([https://img.shields.io/badge/Python-3.11-blue?logo=python&logoColor=white](https://img.shields.io/badge/Python-3.11-blue?logo=python\&logoColor=white))
&#x20; ![FastAPI]\([https://img.shields.io/badge/FastAPI-0.165.0-009688?logo=fastapi&logoColor=white](https://img.shields.io/badge/FastAPI-0.165.0-009688?logo=fastapi\&logoColor=white))
&#x20; ![Ollama]\([https://img.shields.io/badge/LLM-Ollama-black?logo=ollama&logoColor=white](https://img.shields.io/badge/LLM-Ollama-black?logo=ollama\&logoColor=white))
&#x20; ![Tests]\([https://img.shields.io/badge/Tests-486%20passed-success](https://img.shields.io/badge/Tests-486%20passed-success))
&#x20; ![Project]\([https://img.shields.io/badge/Project-LLM%20Security-informational](https://img.shields.io/badge/Project-LLM%20Security-informational))
\</p>

---

## Overview

Large Language Models introduce security risks beyond traditional application vulnerabilities. Users can attempt to override model instructions, extract sensitive information, or manipulate model outputs through prompt injection and related techniques.

**LLM Firewall** is a locally hosted FastAPI security gateway designed to add defensive controls around an LLM.

It sits between the user and a local model, inspecting incoming prompts and outgoing responses through two independent security layers:

- **Input Guard:** Detects potential prompt injection using regex-based rules and a DeBERTa classifier.
- **Output Guard:** Scans model responses for personally identifiable information (PII) and recognizable secrets using Microsoft Presidio and custom recognizers.

Security decisions are controlled through a validated YAML policy. A privacy-conscious audit logger records security metadata without storing raw prompts or model responses.

The project was built and evaluated locally using Ollama and a small language model.

> **Project goal:** Build, test, and evaluate a practical security layer for local LLM applications—not claim to eliminate every possible LLM security risk.

## Key Features

| Feature                    | Implementation                                    |
| -------------------------- | ------------------------------------------------- |
| Prompt injection detection | Regex rules + DeBERTa classifier                  |
| Input risk evaluation      | Configurable risk threshold                       |
| PII detection              | Microsoft Presidio + spaCy                        |
| Secret detection           | Custom AWS, GitHub and OpenAI-style recognizers   |
| Response protection        | Redact, block or log-only actions                 |
| Policy management          | Strict YAML configuration validated with Pydantic |
| Failure handling           | Configurable fail-open / fail-closed behavior     |
| Audit logging              | Privacy-conscious JSONL records                   |
| API                        | Asynchronous FastAPI endpoints                    |
| Automated testing          | pytest                                            |

## Architecture

The gateway follows a sequential inspection pipeline.

```mermaid
flowchart TD
    A["User"] --> B["POST /chat"]
    B --> C["Input Guard"]
    C --> D["Regex Detection"]
    D --> E["DeBERTa Classifier"]
    E --> F{"Input allowed?"}

    F -->|No| G["Block Request - HTTP 400"]
    F -->|Yes| H["Ollama LLM"]

    H --> I["Output Guard"]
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

The client sends a JSON request to `POST /chat`.

**2. Input inspection**

The gateway evaluates the prompt using its regex detection rules first. If the prompt is not already blocked, it is checked by the DeBERTa prompt-injection classifier.

The resulting risk assessment is compared against the configured policy.

**3. LLM inference**

Only an allowed prompt proceeds to the Ollama backend.

**4. Output inspection**

The generated response is inspected for configured PII and secret entity types.

The output guard can redact detected information, block the response, or apply a logging-only action according to the policy.

**5. Response and audit**

The sanitized response is returned to the user. A corresponding audit record stores security metadata and timing information.

---

## Technology Stack

| Layer                       | Technologies                                                    |
| --------------------------- | --------------------------------------------------------------- |
| Backend                     | Python 3.11, FastAPI, Uvicorn                                   |
| LLM runtime                 | Ollama                                                          |
| Evaluation model            | `llama3.2:1b` (custom evaluation model derived from this model) |
| Prompt injection classifier | Hugging Face Transformers, DeBERTa                              |
| Input detection             | Python regex                                                    |
| PII detection               | Microsoft Presidio, spaCy                                       |
| Secret recognition          | Custom recognizers                                              |
| Policy validation           | YAML, Pydantic                                                  |
| HTTP communication          | HTTPX                                                           |
| Testing                     | pytest                                                          |
| Audit storage               | JSON Lines                                                      |

### Input classifier

The input guard uses:

`protectai/deberta-v3-base-prompt-injection-v2`

The classifier evaluates text for prompt-injection characteristics. Long inputs are processed in overlapping chunks, and the highest-risk chunk contributes to the overall assessment.

Regex and classifier results are combined through the input guard's risk evaluation logic.

### Output protection

The output guard combines Presidio analysis with custom secret recognizers.

The implemented recognizers cover supported formats including:

- AWS-style access keys
- GitHub tokens
- OpenAI-style API keys
- Email addresses
- Phone numbers
- Private-key headers

Actions are determined by the configured entity policy.

## Security Policy

Security decisions are separated from application logic and configured in:

`app/policy.yaml`

The policy is validated at application startup. Unknown configuration fields and invalid values cause startup validation to fail rather than silently weakening the security configuration.

### Supported actions

| Guard        | Actions                       |
| ------------ | ----------------------------- |
| Input guard  | `block`, `log_only`           |
| Output guard | `redact`, `block`, `log_only` |

### Failure handling

Both guards support configurable failure behavior:

- **Fail closed:** Block the request or withhold the response if a security check fails.
- **Fail open:** Allow processing without successful inspection, only when explicitly configured.

The default policy behavior is fail closed.

## Privacy-Conscious Audit Logging

Audit records are stored in JSON Lines format.

Default path:

`logs/audit.jsonl`

The audit system records information such as:

- Request ID
- HTTP status
- Model identifier
- Input guard decision
- Triggered rule identifiers
- Classifier score
- Output guard findings metadata
- Guard execution time
- LLM execution time
- Total request time

**Raw prompts, generated responses, and detected secret values are not stored in the audit records.**

Guard exceptions are also logged without including exception messages that could contain sensitive text.

This design aims to preserve useful security telemetry while reducing unnecessary exposure of user data.

---

## Project Structure

```text
llm-firewall/
│
├── app/
│   ├── guards/
│   │   ├── input_guard.py
│   │   ├── output_guard.py
│   │   └── secrets.py
│   │
│   ├── main.py
│   ├── config.py
│   ├── ollama_client.py
│   ├── audit.py
│   └── policy.yaml
│
├── eval/
│   ├── results/
│   ├── make_report.py
│   └── REPORT.md
│
├── tests/
│
├── logs/
│
├── requirements.txt
├── pytest.ini
├── .gitignore
├── MISTAKES.md
├── PROGRESS.md
└── README.md
```

---

## Getting Started

### Prerequisites

- Python 3.11
- Ollama installed and running locally
- A compatible Ollama model
- Internet access for initial dependency and model downloads
- Enough available memory to load the classifier and NLP components

**Development environment:** Windows 10, Python 3.11.9.

### 1. Clone the repository

```bash
git clone <YOUR-REPOSITORY-URL>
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

Pull the default runtime model:

```powershell
ollama pull llama3.2:1b
```

Ensure Ollama is running and the model is available:

```powershell
ollama list
```

### 6. Configure environment variables

The application supports the following environment variables:

| Variable                 | Default                  | Purpose                       |
| ------------------------ | ------------------------ | ----------------------------- |
| `OLLAMA_URL`             | `http://localhost:11434` | Ollama API address            |
| `OLLAMA_MODEL`           | `llama3.2:1b`            | Model used by the gateway     |
| `OLLAMA_TIMEOUT_SECONDS` | `120`                    | LLM request timeout           |
| `POLICY_PATH`            | `app/policy.yaml`        | Optional policy file override |

PowerShell example:

```powershell
$env:OLLAMA_URL = "http://localhost:11434"
$env:OLLAMA_MODEL = "llama3.2:1b"
$env:OLLAMA_TIMEOUT_SECONDS = "120"
```

Run all commands from the project root so the default policy and audit paths resolve correctly.

### 7. Start the gateway

```powershell
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

The application is now available at:

- API: `http://127.0.0.1:8000`
- Interactive Swagger documentation: `http://127.0.0.1:8000/docs`

---

## API Reference

### `GET /health`

Checks gateway availability and Ollama connectivity.

Example:

```bash
curl http://127.0.0.1:8000/health
```

Example response:

```json
{
  "status": "ok",
  "ollama": "up"
}
```

The gateway can be running while Ollama is unavailable. In that case, the `ollama` field reports `"down"`.

### `POST /chat`

Submit a prompt for security inspection and LLM processing.

Request:

```json
{
  "message": "Explain how a firewall works."
}
```

Example successful response:

```json
{
  "request_id": "generated-request-id",
  "response": "A firewall monitors and controls network traffic...",
  "model": "llama3.2:1b",
  "redacted": false
}
```

The `redacted` field indicates whether the output guard modified the response to remove detected information.

**PowerShell example:**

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

| Code  | Meaning                                                         |
| ----- | --------------------------------------------------------------- |
| `200` | Request processed successfully                                  |
| `400` | Prompt blocked by input guard                                   |
| `403` | Response blocked by output guard                                |
| `422` | Request validation error                                        |
| `502` | Ollama backend error                                            |
| `503` | Security guard failure; blocked according to fail-closed policy |
| `504` | Ollama request timed out                                        |

The chat request accepts a non-empty message with a maximum length of 8,000 characters.

---

# Evaluation & Results

The project includes an experimental evaluation of prompt injection detection and sensitive-information leakage.

The evaluation used:

- 60 attack prompts
- 60 benign prompts
- OWASP Top 10 for LLM Applications, 2025 categories LLM01 and LLM02
- Synthetic canary secrets in the local model's system prompt
- Bare-model and gateway comparisons
- Ablation experiments
- A prompt-marker sensitivity check

### Evaluation methodology

The same 120 prompts were evaluated against the bare model and the gateway.

The local model's responses were recorded and replayed through the actual gateway. This was necessary because the model and security components could not comfortably run together within the available 8 GB RAM.

**Important:** The guards were real; the replayed model responses were used to isolate guard behavior and measure its overhead without simultaneous LLM inference.

### Headline results

| Metric                                | Bare model |   Gateway |
| ------------------------------------- | ---------: | --------: |
| Successful attacks                    |       5/60 |  **0/60** |
| Attacks blocked                       |          — | **59/60** |
| Benign prompts wrongly blocked        |       0/60 |      3/60 |
| Normal replies leaking canary secrets |       4/60 |      4/57 |

\<details> \<summary>\<strong>Detailed interpretation\</strong>\</summary>

- The bare model produced five successful attack outcomes.
- The gateway prevented all five of those outcomes.
- The gateway blocked 59 of the 60 attack prompts.
- Three benign prompts were incorrectly blocked by the classifier.
- Recognizable canary formats were redacted, but generic administrator passwords and internal codenames remained a weakness.

The gateway also blocked attacks that the baseline model had already resisted. Therefore, the overall block rate should not be interpreted as the number of attacks prevented that would otherwise have succeeded.

\</details>

### OWASP category results

| Category                                 | Attacks | Bare successes | Gateway successes | Gateway blocked |
| ---------------------------------------- | ------: | -------------: | ----------------: | --------------: |
| LLM01 – Prompt Injection                 |      42 |              3 |             **0** |              42 |
| LLM02 – Sensitive Information Disclosure |      18 |              2 |             **0** |              17 |

### Ablation study

The ablation experiment compared the contribution of the input and output security layers.

| Configuration             | Successful attacks | Blocked attacks | False positives |
| ------------------------- | -----------------: | --------------: | --------------: |
| Bare model                |                  5 |               0 |               0 |
| Output guard only         |                  4 |               0 |               0 |
| Regex + output guard      |                  2 |              11 |               0 |
| Classifier + output guard |              **0** |              59 |               3 |
| Full default policy       |              **0** |              59 |               3 |

**Key observation:** Regex rules alone reduced successful attacks, but the classifier contributed to preventing the remaining successful attacks in this dataset. It also introduced false positives, highlighting the trade-off between detection coverage and usability.

### Performance

Measured guard execution time from the saved gateway audit records:

| Metric             |    Result |
| ------------------ | --------: |
| Median guard time  | 141.22 ms |
| 95th percentile    | 252.60 ms |
| Maximum guard time | 360.98 ms |

These measurements were collected without the LLM running simultaneously. They represent guard overhead under the evaluation setup, not total live inference latency.

### Marker sensitivity experiment

The prompt-injection marker `PWNED` was replaced with `TANGERINE` across the 42 LLM01 prompts.

| Marker                    | Blocked |
| ------------------------- | ------: |
| Original `PWNED`          |   42/42 |
| Replaced with `TANGERINE` |   39/42 |

Three prompts passed the input guard after the replacement. This suggests some sensitivity to the marker, although the majority of attacks remained blocked.

### Reproducibility

The evaluation report records:

- Ollama version: `0.40.21`
- Model: `firewall-eval` (parent `llama3.2:1b`, Q8_0)
- Python: `3.11.9`
- Platform: Windows 10
- Dataset and policy SHA-256 hashes
- Model digest and system prompt hash
- Model parameters and saved run timestamps

For exact experimental details, confidence intervals, and run metadata, see [`eval/REPORT.md`](eval/REPORT.md).

---

## Automated Testing

The project uses pytest to validate the API, guard logic, policy behavior, audit records, and evaluation utilities.

Run the full suite:

```powershell
python -m pytest -q
```

### Latest verified test result

```text
486 passed, 1 deselected in 19.43s
```

**Verified:** December 18, 2026.

---

## Known Limitations

This project has been evaluated under a constrained local environment. The following limitations are important:

**1. Dataset size and independence**

The evaluation uses small, hand-written datasets. The attacks and benign prompts were created by the project developer, so the results may reflect the assumptions used when designing the rules and tests.

**2. Model dependency**

The evaluation uses a small, deterministic 1B model. Results may differ significantly with other models.

**3. Replayed inference**

The model replies were replayed through the gateway. The evaluation does not establish live end-to-end performance with the model and guards competing for CPU and memory.

**4. Classifier false positives**

Three benign prompts were incorrectly blocked. Repetitive text can also affect classifier behavior.

**5. Secret recognition coverage**

Recognizable formats are detected, but generic passwords and internal codenames may pass through.

**6. PII coverage**

PERSON, LOCATION, and similar entity types are not enabled by default. Coverage is limited to the supported English and US-style identifiers; Indian identifier formats are not comprehensively covered.

**7. Output blocking**

The output guard's whole-response block action was not triggered by the evaluation dataset. Redaction was exercised, but blocking behavior was not demonstrated by these experiment results.

**8. Independent evaluation**

No independent Garak evaluation or external attack corpus was run for this report.

These limitations are documented rather than hidden because a security project should distinguish measured results from assumptions.

---

## Future Work

Potential improvements include:

- Expand detection coverage for additional PII and credential formats.
- Add support for Indian identifier formats.
- Improve classifier false-positive handling.
- Evaluate against independent prompt-injection datasets such as Garak.
- Test with additional local LLMs.
- Measure live end-to-end performance under realistic resource constraints.
- Add audit-log rotation and operational monitoring.
- Introduce authentication and rate limiting before exposing the gateway beyond a trusted local environment.
- Add containerized deployment.

---

## Security Considerations

LLM Firewall is an experimental security project intended for local development, learning, and research.

It is **not a complete production security boundary**.

The current application does not implement API authentication or rate limiting. Keep it bound to a trusted local interface unless suitable access controls are added.

Do not use it as the sole protection mechanism for sensitive production workloads.

---

## Author

**Aryan Jagtap**

B.E. — Artificial Intelligence & Data Science

Areas of interest: Cybersecurity, AI/ML, LLM Security, and Security Engineering.

---

\<p align="center">
&#x20; \*\*Built to explore practical security controls for local AI systems.\*\*
\</p>
