"""AgentShield X dashboard. Run: streamlit run app.py  (http://localhost:8501)

LangGraph multi-agent workflow: scan -> specialists -> adversarial critic ->
evidence validator -> attack graph -> human approval (interrupt/resume,
SQLite checkpoint) -> report. Gemini enrichment is optional and off unless
GEMINI_ENABLED=true + GEMINI_API_KEY + GEMINI_MODEL are set; offline mode is
complete and labelled deterministic (never shows "Gemini unavailable" errors).
"""
import io
import json
import uuid
import zipfile
from pathlib import Path

import streamlit as st

from agentshield.agents import GeminiEnricher
from agentshield.scanner import TEXT_SUFFIXES
from agentshield.workflow import resume, run_until_human

ROOT = Path(__file__).parent
st.set_page_config(page_title="AgentShield X", layout="wide")
st.title("AgentShield X — AI Agent & MCP Security Review")
enricher = GeminiEnricher()
st.caption("Mode: " + ("Gemini-assisted (high/critical findings only)" if enricher.available
                      else "Offline deterministic — full workflow, no API key needed")
           + ". Scanned code is never executed; approval only exports suggestions.")

mode = st.radio("Input", ["Bundled risky fixture (demo)", "Upload project ZIP"], horizontal=True)
initial = None
if mode.startswith("Bundled"):
    if st.button("Run multi-agent scan"):
        initial = {"fixture_dir": str(ROOT / "fixtures")}
else:
    up = st.file_uploader("Project ZIP", type="zip")
    if up and st.button("Run multi-agent scan"):
        files = {}
        with zipfile.ZipFile(io.BytesIO(up.read())) as z:
            for info in z.infolist():
                if not info.is_dir() and ".." not in Path(info.filename).parts \
                        and Path(info.filename).suffix in TEXT_SUFFIXES:
                    files[info.filename] = z.read(info).decode("utf-8", "replace")
        initial = {"files": files}

if initial:
    thread = uuid.uuid4().hex[:8]
    out = run_until_human(initial, thread, str(ROOT / "agentshield.db"), enricher)
    st.session_state.update(state=out["state"], thread=thread, final=None)

state = st.session_state.get("state")
if state:
    c1, c2, c3 = st.columns(3)
    c1.metric("Files scanned", state["files_seen"])
    c2.metric("Findings", len(state["findings"]))
    c3.metric("Priority", state["priority"])
    st.subheader("Agent timeline")
    for step in state["timeline"]:
        st.write("•", step)

    tab1, tab2, tab3 = st.tabs(["Findings & agent reviews", "Attack path", "Human approval & report"])
    reviews = {r["finding_id"]: r for r in state["reviews"]}
    critic = {r["finding_id"]: r for r in state["critic"]}
    with tab1:
        for f in state["findings"]:
            with st.expander(f"{f['finding_id']} [{f['severity'].upper()}] {f['title']}"):
                st.code(f"{f['path']}:{f['line'] or '-'}  {f['evidence_redacted']}")
                r = reviews.get(f["finding_id"], {})
                st.write(f"**{r.get('agent_name','')}** ({r.get('source','')}):", r.get("assessment", ""))
                for ch in critic.get(f["finding_id"], {}).get("challenges", []):
                    st.warning("Adversarial Critic: " + ch)
    with tab2:
        if state["attack_path"]:
            st.graphviz_chart("digraph { rankdir=LR; " + " -> ".join(
                f'"{s["node"]}\\n({s["evidence_finding_id"]})"' for s in state["attack_path"]) + " }")
            st.caption("Hypothesis — NetworkX edges each cite a finding ID.")
        else:
            st.info("No multi-step attack path found.")
    with tab3:
        decisions = {}
        for f in state["findings"]:
            decisions[f["finding_id"]] = "approve" if st.checkbox(
                f"Approve {f['finding_id']}: {f['remediation']}", key=f["finding_id"]) else "reject"
        if st.button("Submit decisions (resume workflow)"):
            st.session_state["final"] = resume(decisions, st.session_state["thread"],
                                               str(ROOT / "agentshield.db"), enricher)
        final = st.session_state.get("final")
        if final:
            st.success("Workflow resumed from SQLite checkpoint and completed.")
            st.download_button("Download report (Markdown)", final["report"], "agentshield-report.md")
            st.download_button("Download findings (JSON)",
                               json.dumps(final["findings"], indent=2), "agentshield-findings.json")
