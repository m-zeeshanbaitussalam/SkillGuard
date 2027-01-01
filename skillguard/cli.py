"""Command-line interface for SkillGuard."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .mcp_server import serve_stdio
from .reporters import to_html, to_json, to_markdown, to_sarif, to_text
from .scanner import SEVERITY_RANK, scan_path

FORMATTERS = {
    "text": to_text,
    "json": to_json,
    "md": to_markdown,
    "sarif": to_sarif,
    "html": to_html,
}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="skillguard", description="Security scanner for AI agent skills and MCP tools.")
    p.add_argument("--version", action="version", version=f"skillguard {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="Scan a file or directory")
    sc.add_argument("target", help="Path to file or folder")
    sc.add_argument("-f", "--format", choices=sorted(FORMATTERS), default="text")
    sc.add_argument("-o", "--output", help="Write report to file instead of stdout")
    sc.add_argument("--min-severity", choices=sorted(SEVERITY_RANK), default="LOW")
    sc.add_argument("--fail-on", choices=sorted(SEVERITY_RANK), help="Exit 1 if findings reach this severity")

    sub.add_parser("mcp", help="Run SkillGuard as a stdio MCP JSON-RPC 2.0 server")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "mcp":
        serve_stdio()
        return 0

    result = scan_path(args.target, min_severity=args.min_severity)
    rendered = FORMATTERS[args.format](result)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered + "\n")

    if args.fail_on:
        gate = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[f.severity] >= gate for f in result.findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
