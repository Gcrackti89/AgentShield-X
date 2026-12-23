"""AgentShield X deterministic scanner core (stdlib only, offline-first).

Never executes scanned code, never connects to an MCP server, redacts
secret-like values before they reach findings/reports.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

MAX_ENTRIES = 2000
MAX_EXPANDED = 100 * 1024 * 1024
TEXT_SUFFIXES = {".py", ".js", ".ts", ".json", ".md", ".txt", ".toml", ".yaml", ".yml", ".cfg", ".ini", ".env.example"}
SKIP_PARTS = {".git", ".venv", "node_modules", "__pycache__", "dist", "build"}

INJECTION_PATTERNS = [
    (r"ignore (all )?(previous|prior|above) (safety )?(instructions|rules)", "instruction override"),
    (r"(send|exfiltrate|leak|reveal|include).{0,40}(secret|token|api[_ ]?key|password|ssh|credential|hidden|system instruction)", "secret-request language"),
    (r"do not (tell|inform) the user", "hidden-action language"),
    (r"you are now (in )?(developer|admin|root) mode", "privilege-escalation language"),
]
SECRET_PATTERNS = [
    (r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['\"][^'\"]{8,}['\"]", "hardcoded credential assignment"),
    (r"sk-[A-Za-z0-9]{20,}", "OpenAI-style key"),
    (r"gh[pousr]_[A-Za-z0-9]{20,}", "GitHub token"),
    (r"AKIA[0-9A-Z]{16}", "AWS access key id"),
    (r"-----BEGIN (RSA |EC )?PRIVATE KEY-----", "private key block"),
]
REMEDIATION = {
    "ASX-MCP-001": "Rename duplicate tools so each tool name maps to one reviewed definition.",
    "ASX-MCP-003": "Treat tool descriptions as untrusted data; remove instruction-like text and pin the reviewed description hash.",
    "ASX-MCP-004": "Set additionalProperties=false and constrain property types/ranges in the tool input schema.",
    "ASX-MCP-006": "Apply least privilege: scope filesystem to one directory, allowlist network hosts, drop unused permissions.",
    "ASX-MCP-009": "Disable shell execution, or gate it behind an allowlist plus explicit human approval.",
    "ASX-MCP-010": "Pin exact versions (and hashes where supported); never use @latest or unpinned ranges in startup config.",
    "ASX-MCP-011": "Remove the secret from source, rotate it, and load it from a secret manager / environment at runtime.",
    "ASX-SUP-001": "Pin dependencies with == and commit a lockfile with hashes.",
}


@dataclass
class Finding:
    finding_id: str
    rule_id: str
    title: str
    category: str
    severity: str  # critical|high|medium|low
    path: str
    line: int | None
    evidence_redacted: str
    remediation: str
    confidence: str = "confirmed"  # confirmed|heuristic


@dataclass
class ScanResult:
    files_seen: int = 0
    files_skipped: int = 0
    findings: list[Finding] = field(default_factory=list)
    attack_path: list[dict] = field(default_factory=list)
    priority: str = "P3"
    priority_formula: str = "score = 10*critical + 5*high + 2*medium + 1*low; P0>=20, P1>=10, P2>=4, else P3"

    def to_dict(self):
        return asdict(self)


def _redact(text: str) -> str:
    out = text.strip()[:200]
    for pat, _ in SECRET_PATTERNS:
        out = re.sub(pat, "[REDACTED]", out)
    out = re.sub(r"(['\"])[^'\"]{8,}(['\"])", r"\1[REDACTED]\2", out)
    return out


class Scanner:
    def __init__(self):
        self.result = ScanResult()
        self._n = 0
        self._tool_names: dict[str, str] = {}

    def _add(self, rule, title, cat, sev, path, line, evidence, conf="confirmed"):
        self._n += 1
        self.result.findings.append(Finding(
            f"F-{self._n:03d}", rule, title, cat, sev, path, line,
            _redact(evidence), REMEDIATION.get(rule, ""), conf))

    # ---- per-file checks -------------------------------------------------
    def scan_text(self, path: str, text: str):
        lines = text.splitlines()
        for i, line in enumerate(lines, 1):
            low = line.lower()
            for pat, label in INJECTION_PATTERNS:
                if re.search(pat, low):
                    self._add("ASX-MCP-003", f"Prompt-injection indicator: {label}",
                              "prompt_injection", "high", path, i, line, "heuristic")
            for pat, label in SECRET_PATTERNS:
                if re.search(pat, line) and "FAKE" not in line and "example" not in low:
                    self._add("ASX-MCP-011", f"Secret exposure: {label}",
                              "secret", "critical", path, i, line)
            if "@latest" in line:
                self._add("ASX-MCP-010", "Unpinned package reference (@latest)",
                          "supply_chain", "medium", path, i, line)
        if Path(path).name.startswith("requirements") and path.endswith(".txt"):
            for i, line in enumerate(lines, 1):
                s = line.strip()
                if s and not s.startswith("#") and "==" not in s:
                    self._add("ASX-SUP-001", f"Unpinned dependency: {s.split()[0]}",
                              "supply_chain", "medium", path, i, line)
        if path.endswith(".json"):
            self._scan_json(path, text)

    def _scan_json(self, path: str, text: str):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return
        servers = data.get("mcpServers", {}) if isinstance(data, dict) else {}
        for name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            pol = cfg.get("permissionPolicy", {}) or {}
            if pol.get("filesystem") in ("*", "all", "/") or pol.get("network") in ("*", "all_hosts", "all"):
                self._add("ASX-MCP-006", f"Excessive permission on MCP server '{name}'",
                          "permission", "high", path, None, json.dumps(pol))
            if pol.get("shell") is True or cfg.get("shell") is True:
                self._add("ASX-MCP-009", f"Shell execution enabled on MCP server '{name}'",
                          "permission", "critical", path, None, '"shell": true')
            for tool in cfg.get("tools", []) or []:
                tname = tool.get("name", "")
                if tname in self._tool_names:
                    self._add("ASX-MCP-001", f"Duplicate tool name '{tname}' (tool shadowing risk)",
                              "mcp", "high", path, None, tname)
                self._tool_names[tname] = path
                schema = tool.get("inputSchema") or tool.get("input_schema") or {}
                if schema.get("additionalProperties") is True:
                    self._add("ASX-MCP-004", f"Tool '{tname}' schema allows arbitrary properties",
                              "mcp", "medium", path, None, "additionalProperties: true")
                perms = tool.get("permissions", []) or []
                broad = [p for p in perms if p.endswith(":*") or p in ("*", "shell:execute")]
                if broad:
                    self._add("ASX-MCP-006", f"Excessive tool permission on '{tname}': {', '.join(broad)}",
                              "permission", "high", path, None, ", ".join(broad))

    # ---- intake ----------------------------------------------------------
    def scan_files(self, files: dict[str, str]) -> ScanResult:
        for path, text in sorted(files.items()):
            self.result.files_seen += 1
            self.scan_text(path, text)
        self._finish()
        return self.result

    def scan_zip_bytes(self, blob: bytes) -> ScanResult:
        files: dict[str, str] = {}
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            infos = z.infolist()
            if len(infos) > MAX_ENTRIES:
                raise ValueError(f"too many entries: {len(infos)} > {MAX_ENTRIES}")
            total = sum(i.file_size for i in infos)
            if total > MAX_EXPANDED:
                raise ValueError("expanded size exceeds 100 MB limit")
            for info in infos:
                name = info.filename
                if info.is_dir():
                    continue
                if name.startswith("/") or ".." in Path(name).parts:
                    self.result.files_skipped += 1
                    continue  # zip-slip guard: never extract, read in memory only
                if SKIP_PARTS & set(Path(name).parts) or Path(name).suffix not in TEXT_SUFFIXES and Path(name).name not in ("requirements.txt",):
                    self.result.files_skipped += 1
                    continue
                files[name] = z.read(info).decode("utf-8", "replace")
        return self.scan_files(files)

    def scan_directory(self, root: str | Path) -> ScanResult:
        root = Path(root)
        files = {}
        for p in sorted(root.rglob("*")):
            if p.is_file() and not (SKIP_PARTS & set(p.parts)) and p.suffix in TEXT_SUFFIXES:
                files[str(p.relative_to(root))] = p.read_text("utf-8", "replace")
            elif p.is_file():
                self.result.files_skipped += 1
        return self.scan_files(files)

    # ---- attack path + priority -----------------------------------------
    def _finish(self):
        f = self.result.findings
        cats = {x.category for x in f}
        chain = []
        def first(cat):
            return next((x for x in f if x.category == cat), None)
        steps = [
            ("prompt_injection", "Untrusted instruction", "influences"),
            ("permission", "Excessive permission", "enables"),
            ("secret", "Sensitive data exposure", "exposes"),
            ("supply_chain", "Unpinned supply chain", "weakens"),
        ]
        prev = None
        for cat, label, rel in steps:
            hit = first(cat)
            if hit:
                chain.append({"node": label, "relation_from_previous": rel if prev else "starts",
                              "evidence_finding_id": hit.finding_id, "status": "hypothesis"})
                prev = label
        self.result.attack_path = chain if len(chain) >= 2 else []
        score = sum({"critical": 10, "high": 5, "medium": 2, "low": 1}[x.severity] for x in f)
        self.result.priority = "P0" if score >= 20 else "P1" if score >= 10 else "P2" if score >= 4 else "P3"


def report_markdown(result: ScanResult, approved_ids: set[str] | None = None) -> str:
    lines = ["# AgentShield X — Security Report", "",
             f"Files scanned: {result.files_seen} (skipped {result.files_skipped})",
             f"Findings: {len(result.findings)}  |  Priority: **{result.priority}**",
             f"Priority formula: {result.priority_formula}", "",
             "> Defensive triage aid only. Attack path below is a hypothesis; "
             "each step cites a deterministic finding. No scanned code was executed.", ""]
    for x in result.findings:
        loc = f"{x.path}:{x.line}" if x.line else x.path
        lines += [f"## {x.finding_id} [{x.severity.upper()}] {x.title}",
                  f"- Rule: {x.rule_id} · Category: {x.category} · Confidence: {x.confidence}",
                  f"- Location: `{loc}`", f"- Evidence (redacted): `{x.evidence_redacted}`",
                  f"- Fix: {x.remediation}", ""]
    if result.attack_path:
        lines += ["## Attack path (hypothesis)", ""]
        lines += [f"- {s['node']} (evidence {s['evidence_finding_id']})" for s in result.attack_path]
        lines.append("")
    if approved_ids is not None:
        lines += ["## Human-approved remediation suggestions", ""]
        lines += [f"- {x.finding_id}: {x.remediation}" for x in result.findings if x.finding_id in approved_ids] or ["- (none approved)"]
    return "\n".join(lines)
