"""LangGraph multi-agent workflow with SQLite checkpoint + human interrupt.

START -> scan -> specialists -> critic -> validator -> attack_graph
      -> human_review (interrupt) -> report -> END
Resume with the same thread_id via Command(resume={finding_id: 'approve'|...}).
Approval only exports suggestions; nothing is auto-applied.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import TypedDict

import networkx as nx
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from .agents import GeminiEnricher, adversarial_critic, evidence_validator, specialist_reviews
from .scanner import Scanner, ScanResult, report_markdown


class State(TypedDict, total=False):
    files: dict
    fixture_dir: str
    findings: list
    reviews: list
    critic: list
    rejected: list
    attack_path: list
    graph_edges: list
    priority: str
    files_seen: int
    files_skipped: int
    human_decisions: dict
    report: str
    telemetry: dict
    timeline: list


def build_graph(checkpointer, enricher: GeminiEnricher | None = None):
    enricher = enricher or GeminiEnricher()

    def scan(state: State):
        t0 = time.time()
        scanner = Scanner()
        if state.get("fixture_dir"):
            result = scanner.scan_directory(state["fixture_dir"])
        else:
            result = scanner.scan_files(state.get("files", {}))
        return {"findings": [vars(f) for f in result.findings],
                "priority": result.priority, "files_seen": result.files_seen,
                "files_skipped": result.files_skipped,
                "telemetry": {"scan_seconds": round(time.time() - t0, 3),
                              "gemini_available": enricher.available},
                "timeline": ["Repository Scanner: deterministic scan complete"]}

    def specialists(state: State):
        reviews = specialist_reviews(state["findings"], enricher)
        agents = sorted({r["agent_name"] for r in reviews})
        return {"reviews": reviews,
                "timeline": state["timeline"] + [f"Specialists reviewed: {', '.join(agents) or 'none'}"
                                                  f" (gemini calls: {enricher.calls})"]}

    def critic(state: State):
        return {"critic": adversarial_critic(state["findings"]),
                "timeline": state["timeline"] + ["Adversarial Critic: challenge pass complete"]}

    def validator(state: State):
        kept, rejected = evidence_validator(state["findings"])
        return {"findings": kept, "rejected": rejected,
                "timeline": state["timeline"] + [f"Evidence Validator: kept {len(kept)}, rejected {len(rejected)}"]}

    def attack_graph(state: State):
        # Reuse scanner chain logic, materialise as a NetworkX DiGraph.
        from .scanner import Finding
        s = Scanner()
        s.result.findings = [Finding(**f) for f in state["findings"]]
        s._finish()
        chain = s.result.attack_path
        g = nx.DiGraph()
        for a, b in zip(chain, chain[1:]):
            g.add_edge(a["node"], b["node"], evidence=b["evidence_finding_id"],
                       relation=b["relation_from_previous"], status="hypothesis")
        edges = [{"from": u, "to": v, **d} for u, v, d in g.edges(data=True)]
        return {"attack_path": chain, "graph_edges": edges,
                "timeline": state["timeline"] + [f"Attack Graph Agent: {len(edges)} evidence-cited edges (hypothesis)"]}

    def human_review(state: State):
        decisions = interrupt({
            "prompt": "Approve remediation suggestions for export (never auto-applied)",
            "finding_ids": [f["finding_id"] for f in state["findings"]]})
        return {"human_decisions": decisions or {},
                "timeline": state["timeline"] + ["Human Approval: decisions recorded"]}

    def report(state: State):
        from .scanner import Finding
        result = ScanResult(files_seen=state["files_seen"], files_skipped=state["files_skipped"],
                            findings=[Finding(**f) for f in state["findings"]],
                            attack_path=state["attack_path"], priority=state["priority"])
        approved = {fid for fid, d in state.get("human_decisions", {}).items() if d == "approve"}
        return {"report": report_markdown(result, approved),
                "timeline": state["timeline"] + ["Remediation Planner: report exported"]}

    g = StateGraph(State)
    for name, fn in [("scan", scan), ("specialists", specialists), ("critic", critic),
                     ("validator", validator), ("attack_graph", attack_graph),
                     ("human_review", human_review), ("report", report)]:
        g.add_node(name, fn)
    g.add_edge(START, "scan")
    for a, b in [("scan", "specialists"), ("specialists", "critic"), ("critic", "validator"),
                 ("validator", "attack_graph"), ("attack_graph", "human_review"),
                 ("human_review", "report"), ("report", END)]:
        g.add_edge(a, b)
    return g.compile(checkpointer=checkpointer)


def run_until_human(initial: State, thread_id: str, db_path: str = "agentshield.db",
                    enricher: GeminiEnricher | None = None) -> dict:
    with SqliteSaver.from_conn_string(db_path) as cp:
        graph = build_graph(cp, enricher)
        cfg = {"configurable": {"thread_id": thread_id}}
        out = graph.invoke(initial, cfg)
        return {"interrupted": "__interrupt__" in out, "state": out}


def resume(decisions: dict, thread_id: str, db_path: str = "agentshield.db",
           enricher: GeminiEnricher | None = None) -> dict:
    with SqliteSaver.from_conn_string(db_path) as cp:
        graph = build_graph(cp, enricher)
        cfg = {"configurable": {"thread_id": thread_id}}
        return graph.invoke(Command(resume=decisions), cfg)
