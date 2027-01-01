"""Report formatters for SkillGuard: text, JSON, Markdown, SARIF 2.1.0, and HTML."""

from __future__ import annotations

import html
import json

from . import __version__
from .scanner import ScanResult


def to_text(result: ScanResult) -> str:
    lines = [
        f"SkillGuard v{__version__} Report",
        f"Target: {result.target}",
        f"Files scanned: {result.files_scanned} | Risk score: {result.risk_score}/100 | Max severity: {result.max_severity}",
        f"Summary: {result.summary()}",
    ]
    if not result.findings:
        lines.append("PASS — No findings detected.")
        return "\n".join(lines)
    lines.append("")
    for f in result.findings:
        lines.append(f"[{f.severity}] {f.rule_id} {f.title} ({f.file}:{f.line})")
        lines.append(f"  Snippet: {f.snippet}")
        lines.append(f"  Fix:     {f.recommendation}")
    return "\n".join(lines)


def to_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2)


def to_markdown(result: ScanResult) -> str:
    s = result.summary()
    lines = [
        f"# SkillGuard Security Report",
        "",
        f"- **Target:** `{result.target}`",
        f"- **Files Scanned:** {result.files_scanned}",
        f"- **Risk Score:** **{result.risk_score}/100** (Max: `{result.max_severity}`)",
        f"- **Counts:** Critical `{s['CRITICAL']}` · High `{s['HIGH']}` · Medium `{s['MEDIUM']}` · Low `{s['LOW']}`",
        "",
    ]
    if not result.findings:
        lines.append("> **PASS** — No security findings detected.")
        return "\n".join(lines)
    lines += [
        "| Severity | Rule | Location | Title | Recommendation |",
        "|---|---|---|---|---|",
    ]
    for f in result.findings:
        lines.append(
            f"| `{f.severity}` | `{f.rule_id}` | `{f.file}:{f.line}` | {f.title} | {f.recommendation} |"
        )
    return "\n".join(lines)


def to_sarif(result: ScanResult) -> str:
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SkillGuard",
                        "version": __version__,
                        "informationUri": "https://github.com/m-zeeshanbaitussalam/SkillGuard",
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": level_map.get(f.severity, "note"),
                        "message": {"text": f"{f.title}. {f.recommendation}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file},
                                    "region": {"startLine": max(1, f.line)},
                                }
                            }
                        ],
                    }
                    for f in result.findings
                ],
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def to_html(result: ScanResult) -> str:
    rows = []
    for f in result.findings:
        sev = html.escape(f.severity)
        rows.append(
            f"<tr class='sev-{sev.lower()}'>"
            f"<td><span class='badge'>{sev}</span></td>"
            f"<td><code>{html.escape(f.rule_id)}</code></td>"
            f"<td><code>{html.escape(f.file)}:{f.line}</code></td>"
            f"<td>{html.escape(f.title)}<div class='snip'>{html.escape(f.snippet)}</div></td>"
            f"<td>{html.escape(f.recommendation)}</td>"
            f"</tr>"
        )
    body_rows = "\n".join(rows) if rows else "<tr><td colspan='5'>No security findings detected.</td></tr>"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><title>SkillGuard Report</title>
<style>
  body {{ font-family: system-ui, sans-serif; background: #0d1117; color: #e6edf3; margin: 24px; }}
  h1 {{ margin-top: 0; }} .meta {{ color: #8b949e; margin-bottom: 16px; }}
  table {{ border-collapse: collapse; width: 100%; background: #161b22; }}
  th, td {{ border: 1px solid #30363d; padding: 10px; text-align: left; vertical-align: top; }}
  th {{ background: #21262d; }} .snip {{ color: #8b949e; font-family: monospace; font-size: 12px; margin-top: 4px; }}
  .badge {{ padding: 2px 8px; border-radius: 12px; font-weight: 600; font-size: 12px; }}
  .sev-critical .badge {{ background: #da3633; color: #fff; }}
  .sev-high .badge {{ background: #d29922; color: #000; }}
  .sev-medium .badge {{ background: #1f6feb; color: #fff; }}
  .sev-low .badge {{ background: #30363d; color: #e6edf3; }}
</style>
</head>
<body>
  <h1>SkillGuard v{__version__} Report</h1>
  <div class="meta">Target: <code>{html.escape(result.target)}</code> · Files: {result.files_scanned} · Risk Score: <strong>{result.risk_score}/100</strong></div>
  <table>
    <thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Finding</th><th>Recommendation</th></tr></thead>
    <tbody>{body_rows}</tbody>
  </table>
</body>
</html>"""
