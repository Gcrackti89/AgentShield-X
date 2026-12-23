# AgentShield X (real build, v0.2 — LangGraph + optional Gemini)

Defensive, offline-first security review for AI agent / MCP configs.
Scanned code is never executed; MCP servers are never contacted; secrets are
redacted before findings, reports, or any model call.

## Run
```bash
python -m venv .venv && .venv\Scripts\activate   # Windows; macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py        # http://localhost:8501
python -m unittest discover -s tests -v
```

## Workflow (LangGraph, SQLite checkpoint)
scan -> specialist agents -> adversarial critic -> evidence validator ->
attack graph (NetworkX) -> human approval interrupt -> resume -> report.
Approval only exports suggestions; nothing is auto-applied.

## Gemini (optional)
Copy `.env.example` to `.env`, set GEMINI_ENABLED=true, GEMINI_API_KEY and
GEMINI_MODEL (a model available to your AI Studio project). Gemini only
enriches explanations of high/critical findings from redacted evidence; it
cannot add findings or change severity. Without a key the app runs fully
offline and labels reviews "deterministic".

## Implemented and verified 2026-12-23 (9/9 tests)
Safe ZIP intake; deterministic rules (prompt injection heuristic, excessive
permission, shell enabled, @latest, redacted secrets, unpinned deps,
duplicate tool shadowing, broad schema); specialist agent reviews;
adversarial critic; evidence validator; NetworkX attack-path hypothesis
citing finding IDs; P0-P3 priority with printed formula; LangGraph
interrupt/resume on the same thread via SQLite; mocked-Gemini enrichment
test; Markdown/JSON export. Bundled fixtures: 9 findings, P0.

## Not yet implemented (do not claim)
Live Gemini call verified with a real key (code + mock test only), Docker
sandbox runner, GitHub-URL scanning, tool-definition drift hashing.
