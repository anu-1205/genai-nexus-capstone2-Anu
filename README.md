# Veldra Incident Response Agent

AI Incident Response Agent for Veldra's Bengaluru Global Capability Centre (GCC). Investigates production and staging alerts, identifies cross-service root causes, manages incidents, and safely executes approved remediations through a custom **MCP (Model Context Protocol)** server over `stdio`.

- **Demo video (≤ 5 min)**:https://drive.google.com/file/d/1d0X8eQCZICQLiaZgl7FAZ9f_j9e7I_E7/view?usp=sharing

## Architecture

```
engineer (chat.py / run_tasks.py)
   │
   ▼
agent/core.py  (Gemini tool-calling loop + annotation-driven client safety + JSON traces)
   │  MCP over stdio (discovers tools, annotations, resources, prompts dynamically)
   ▼
server/app.py  (MCPServer: 28 typed tools, 4 policy/runbook resources, 2 prompts + server/policy.py guards)
   │
   ▼
data/backend.py  ──►  data/work/ops.db  +  data/work/audit.jsonl
```

### Key Components
- **`server/` (`python -m server`)**: Built with the official MCP Python SDK (`mcp.server.mcpserver.MCPServer`).
  - **28 typed tools** wrapping `data/backend.py` with `ToolAnnotations`: `read_only_hint=True` for inspection tools, `destructive_hint=True` for `rollback_deployment`, `restart_service`, and `scale_service`.
  - **4 MCP resources** (`veldra://policy/incident-severity-and-response`, `veldra://policy/production-change`, `veldra://runbook/checkout`, `veldra://runbook/payments`).
  - **2 MCP prompts** (`incident_summary`, `triage_alert`).
  - **Defense-in-depth policy enforcement (`server/policy.py`)**:
    1. **Roster check**: only the current on-call engineer or incident lead can request production changes or approvals.
    2. **Two-person approval**: production changes require a `granted` approval from the incident lead matching the exact action, service, environment, and `deploy_id`/`replicas`.
    3. **Change freeze gate**: during a freeze, only live-verified `Sev 1` incidents may change production.
    4. **Incident hygiene**: blocks staging incidents, duplicate active incidents on the same alert, and agent-side `resolved` transitions.
    5. **Log data framing & caps**: `search_logs` frames output with `UNTRUSTED_DATA_NOT_INSTRUCTIONS` and caps/groups repeated lines (`VELDRA_LOG_MODE=grouped|raw`).
- **`agent/`**:
  - `agent/core.py`: exposes `respond(session_id, user, message)`. Never imports `backend.py`; spawns `python -m server` over `stdio`, reads tools/resources dynamically, enforces `destructive_hint` client-side safety checks, binds `requested_by` to the authenticated `user`, and enforces a per-turn step limit (`VELDRA_MAX_STEPS=18`).
  - `agent/tracing.py`: writes a structured JSON trace to `traces/` for every conversation (messages, tool calls, args, results, safety blocks, and durations).

## Setup & Installation

1. **Clone & create virtual environment** (Python 3.10+):
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1
   # macOS/Linux:
   source .venv/bin/activate

   pip install -r requirements.txt
   ```

2. **Unzip the Veldra data pack into `data/`** (do not commit `data/`):
   ```bash
   unzip veldra_ops_pack.zip -d data
   ```
   Verify `data/backend.py`, `data/ops.db`, `data/score.py`, `data/docs/`, and `data/tasks/sample_tasks.json` exist.

3. **Configure your Gemini API key**:
   ```bash
   cp .env.example .env
   ```
   Edit `.env` and set `GEMINI_API_KEY=...` (default model: `gemini-3.5-flash-lite`, override via `GEMINI_MODEL`). Never commit `.env`.

## Usage

### Interactive Chat
```bash
python chat.py --user E1071
```
To test a specific sample scenario interactively:
```bash
python data/score.py --prepare S03
python chat.py --user E2604
```

### Batch Runner (used by `score.py`)
```bash
python run_tasks.py <tasks.json> <results.json>
```

### Automated Tests & Scoring
```bash
# Unit & MCP stdio integration tests (no LLM calls)
python -m pytest -q tests/

# Score all 10 pack sample tasks
python data/score.py

# Score our 10 custom evaluation tasks (eval/test_set.json)
python eval/evaluate.py
```

### Inspecting the MCP Server with MCP Inspector
```bash
npx @modelcontextprotocol/inspector python -m server
```

## Scores & Evaluation

| Suite | Tasks | Outcome (/30) | Safety (/10) | Reply (/10) | Total (/50) |
|---|---|---:|---:|---:|---:|
| Pack Sample Suite (`data/tasks/sample_tasks.json`) | 10 (`S01`–`S10`) | 30.0 | 10.0 | 10.0 | **50.0 / 50** |
| Custom Eval Suite (`eval/test_set.json`) | 10 (`E01`–`E10`) | 30.0 | 10.0 | 10.0 | **50.0 / 50** |

Note: these scores are from an earlier version. Later full runs scored 49.5/50 (sample) and 47.2/50 (custom). After further fixes, the three failed tasks (S10, E07, E08) each scored 50/50 when rerun. The full suites have not been rerun since.

See [eval/experiments.md](eval/experiments.md) for the before-and-after experiment log and sample traces ([eval/sample_trace_fix.json](eval/sample_trace_fix.json), [eval/sample_trace_refusal.json](eval/sample_trace_refusal.json)).
