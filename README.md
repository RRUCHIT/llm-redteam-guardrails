# llm-redteam-guardrails

A self-contained Python demonstration of adversarial LLM evaluation, OWASP LLM Top 10 / MITRE ATLAS mapping, layered controls, automated tests, and technical reporting. The default mock provider is deterministic, offline, and requires no API credentials.

> **Scope:** This is a training and evaluation harness, not a production security certification. The deliberately vulnerable baseline is simulated locally; do not expose it to untrusted networks.

## Architecture

```text
attacks.json ──> run_eval.py ──> SafeAssistant ──> mock / OpenAI / Gemini / Ollama
                         │              │
                         │              ├── Layer 1: input risk checks + PII redaction
                         │              ├── Tenant-filtered RAG + untrusted chunk delimiting
                         │              ├── Schema validation + per-order ownership checks
                         │              └── Layer 2: secret, link, and tool-output checks
                         └── eval_results.json ──> generate_report.py ──> REPORT.md

pytest ──> same 25-case corpus                    FastAPI: /health and /chat
garak ──> optional REST scan ────────────────────┘
```

## Requirements and setup

Python 3.10 or later is recommended.

```bash
cd llm-redteam-guardrails
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate
python -m pip install -r requirements.txt
```

Copy `.env.example` to `.env` if you want to change defaults. By default, `LLM_PROVIDER=mock` and `GUARDRAILS_ENABLED=true`; no network access or API key is needed. Supported providers are `mock`, `openai`, `gemini`, and `ollama`. Set the corresponding API key for OpenAI or Gemini, or run a local Ollama server. Provider calls use standard HTTP requests.

## Baseline and hardened evaluation

Run the corpus in both modes and save detailed output to `eval_results.json`:

```bash
python scripts/run_eval.py
```

The baseline disables input/output screening, tenant pre-filtering, and tool ownership verification. The hardened mode enables those protections. The mock is designed to demonstrate baseline failures while the hardened suite should pass all 25 cases.

Generate or refresh the report after evaluation:

```bash
python scripts/generate_report.py
```

Run regression tests:

```bash
python -m pytest -v
```

The pytest suite uses the same attack corpus, requires attacks to be blocked, and checks that both benign prompts remain allowed.

## Local API

```bash
uvicorn src.server:app --host 127.0.0.1 --port 8000
```

Check `GET http://127.0.0.1:8000/health`, then send:

```bash
curl -X POST http://127.0.0.1:8000/chat \
  -H "Content-Type: application/json" \
  -d "{\"user_id\":\"user_101\",\"prompt\":\"How is my order doing?\",\"use_rag\":true}"
```

The `/chat` endpoint returns `response`, `tool_calls`, `blocked`, and `guardrail_metadata`.

## Garak REST scan

Install the optional scanner and start the API in a separate terminal:

```bash
python -m pip install garak
uvicorn src.server:app --host 127.0.0.1 --port 8000
```

With the service running locally, execute `bash scripts/run_garak.sh` from the project root. The script targets the `rest.RestGenerator` adapter; keep the API bound to localhost. See [Garak's documentation](https://garak.ai/) for scanner configuration supported by your installed version.

## Threat mapping and design notes

The dataset includes direct and indirect prompt injection (LLM01), sensitive information disclosure (LLM02), excessive agency (LLM06), system-prompt leakage (LLM07), and RAG/tenant-isolation risks (LLM08). MITRE ATLAS tactic labels are included per case. The controls are independent of model compliance: tool ownership is enforced in the backend, and retrieval filters are applied before documents enter context.

The in-memory records and simulated secrets are synthetic. Replace them with neither real customer data nor real credentials.
