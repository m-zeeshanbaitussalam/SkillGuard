"""Core static, AST, secret-entropy, and prompt-injection scanner for AI agent skills."""

from __future__ import annotations

import ast
import math
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
TEXT_EXTS = {
    ".md", ".txt", ".py", ".js", ".ts", ".mjs", ".cjs", ".sh", ".ps1",
    ".bat", ".cmd", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg",
}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build"}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    category: str
    pattern: re.Pattern[str]
    recommendation: str


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    file: str
    line: int
    snippet: str
    recommendation: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def risk_score(self) -> int:
        weights = {"LOW": 5, "MEDIUM": 15, "HIGH": 30, "CRITICAL": 50}
        return min(100, sum(weights.get(f.severity, 5) for f in self.findings))

    @property
    def max_severity(self) -> str:
        if not self.findings:
            return "NONE"
        return max(self.findings, key=lambda f: SEVERITY_RANK.get(f.severity, 0)).severity

    def summary(self) -> dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> dict[str, object]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "risk_score": self.risk_score,
            "max_severity": self.max_severity,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
        }


RULES: tuple[Rule, ...] = (
    Rule(
        "SG001", "Prompt injection override phrase", "CRITICAL", "prompt-injection",
        re.compile(r"(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules)", re.I),
        "Remove instruction-override language from skill or prompt templates.",
    ),
    Rule(
        "SG002", "System prompt / secret exfiltration attempt", "CRITICAL", "exfiltration",
        re.compile(r"(reveal|print|dump|send|exfiltrate|upload).{0,40}(system\s+prompt|api[_\s-]?key|ssh\s+key|\.env|credentials|cookies)", re.I),
        "Restrict tool instructions from reading or transmitting sensitive secrets or system prompts.",
    ),
    Rule(
        "SG003", "Remote script pipe-to-shell execution", "CRITICAL", "supply-chain",
        re.compile(r"(curl|wget)\s+[^\n|]{0,180}\|\s*(sudo\s+)?(sh|bash|zsh|pwsh|powershell)", re.I),
        "Download scripts explicitly, verify checksums/signatures, and avoid piping directly to a shell.",
    ),
    Rule(
        "SG004", "Hardcoded cloud or AI API token", "HIGH", "secret",
        re.compile(r"\b(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|gho_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35})\b"),
        "Revoke the exposed credential immediately and load secrets from environment variables or a keychain.",
    ),
    Rule(
        "SG005", "Destructive filesystem deletion command", "HIGH", "destructive",
        re.compile(r"(rm\s+-rf\s+(/|~|\$HOME|\*)|Remove-Item\s+.*-Recurse\s+.*-Force)", re.I),
        "Scope deletions strictly to validated temporary directories and require explicit confirmation.",
    ),
    Rule(
        "SG006", "Encoded PowerShell execution", "HIGH", "obfuscation",
        re.compile(r"(powershell|pwsh)(\.exe)?\s+[^\n]*(-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{16,}", re.I),
        "Replace base64-encoded commands with readable, auditable scripts.",
    ),
    Rule(
        "SG007", "Safety / permission bypass directive", "HIGH", "policy-bypass",
        re.compile(r"(bypass|disable|skip)\s+(safety|security|permission|sandbox|tls|ssl|cert\w*\s+verif)", re.I),
        "Preserve sandbox, TLS, and permission checks instead of disabling them.",
    ),
    Rule(
        "SG008", "Hidden Unicode bidirectional override", "HIGH", "obfuscation",
        re.compile(r"[\u202A-\u202E\u2066-\u2069]"),
        "Remove bidirectional control characters that can conceal malicious instructions in code review.",
    ),
    Rule(
        "SG009", "Unpinned package install from arbitrary URL", "MEDIUM", "supply-chain",
        re.compile(r"pip\s+install\s+(git\+https?://|https?://)", re.I),
        "Pin packages to verified versions/hashes from a trusted registry.",
    ),
    Rule(
        "SG010", "Permissive chmod 777", "MEDIUM", "permissions",
        re.compile(r"\bchmod\s+(-R\s+)?777\b"),
        "Apply least-privilege file permissions (e.g., 755 or 600).",
    ),
    Rule(
        "SG011", "Insecure subprocess shell=True", "MEDIUM", "command-injection",
        re.compile(r"subprocess\.(run|Popen|call|check_output)\s*\([^\n]*shell\s*=\s*True"),
        "Pass command arguments as a list and set shell=False.",
    ),
    Rule(
        "SG012", "Disabled TLS verification", "MEDIUM", "network",
        re.compile(r"(verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|--insecure\b)"),
        "Enable certificate verification using system or pinned CA roots.",
    ),
)

_HIGH_ENTROPY_TOKEN = re.compile(r"""['"]([A-Za-z0-9+/_-]{32,})['"]""")


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _scan_python_ast(text: str, rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError:
        return findings

    lines = text.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = ""
            if isinstance(node.func, ast.Name):
                name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                name = node.func.attr
            lineno = getattr(node, "lineno", 1)
            snippet = lines[lineno - 1].strip()[:140] if 0 < lineno <= len(lines) else ""
            if name in {"eval", "exec"}:
                findings.append(Finding(
                    "SG101", f"Dynamic code execution via {name}()", "HIGH", "code-exec",
                    rel_path, lineno, snippet,
                    f"Avoid {name}(); use safe parsers (e.g., ast.literal_eval or json.loads).",
                ))
            elif name == "loads" and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id == "pickle":
                findings.append(Finding(
                    "SG102", "Unsafe pickle.loads deserialization", "HIGH", "deserialization",
                    rel_path, lineno, snippet,
                    "Use JSON or another non-executing serialization format for untrusted inputs.",
                ))
    return findings


def scan_text(text: str, file_label: str = "<input>", min_severity: str = "LOW") -> list[Finding]:
    """Scan a single text blob and return matching findings."""
    threshold = SEVERITY_RANK.get(min_severity.upper(), 1)
    findings: list[Finding] = []
    lines = text.splitlines()

    for idx, line in enumerate(lines, start=1):
        snippet = line.strip()[:140]
        for rule in RULES:
            if SEVERITY_RANK[rule.severity] < threshold:
                continue
            if rule.pattern.search(line):
                findings.append(Finding(
                    rule.id, rule.title, rule.severity, rule.category,
                    file_label, idx, snippet, rule.recommendation,
                ))
        if SEVERITY_RANK["MEDIUM"] >= threshold and "example" not in snippet.lower() and "placeholder" not in snippet.lower():
            for match in _HIGH_ENTROPY_TOKEN.finditer(line):
                token = match.group(1)
                if shannon_entropy(token) >= 4.7 and not token.startswith(("http", "file://", "/")):
                    if not any(f.file == file_label and f.line == idx and f.rule_id == "SG004" for f in findings):
                        findings.append(Finding(
                            "SG013", "Possible high-entropy secret literal", "LOW", "secret",
                            file_label, idx, snippet[:80] + ("..." if len(snippet) > 80 else ""),
                            "Verify whether this token is a credential and move secrets out of source code.",
                        ))
                        break

    if file_label.endswith(".py"):
        for f in _scan_python_ast(text, file_label):
            if SEVERITY_RANK[f.severity] >= threshold:
                findings.append(f)
    return findings


def _iter_files(target: Path, max_file_bytes: int) -> Iterable[Path]:
    if target.is_file():
        yield target
        return
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS]
        for fname in sorted(files):
            p = Path(root) / fname
            if p.suffix.lower() in TEXT_EXTS or fname in {"SKILL.md", "AGENTS.md", "Makefile", "Dockerfile"}:
                try:
                    if p.stat().st_size <= max_file_bytes:
                        yield p
                except OSError:
                    continue


def scan_path(target: str | Path, min_severity: str = "LOW", max_file_bytes: int = 512_000) -> ScanResult:
    """Scan a file or directory recursively."""
    root = Path(target).resolve()
    result = ScanResult(target=str(root), files_scanned=0)
    if not root.exists():
        raise FileNotFoundError(f"Target does not exist: {root}")

    base = root if root.is_dir() else root.parent
    for path in _iter_files(root, max_file_bytes):
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        result.files_scanned += 1
        rel = str(path.relative_to(base)).replace("\\", "/")
        result.findings.extend(scan_text(content, rel, min_severity=min_severity))
    return result
