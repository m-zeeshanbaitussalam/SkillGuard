# SkillGuard

**Zero-dependency security scanner & stdio MCP server for AI agent skills, MCP tools, prompts, and automation scripts.**

Built 100% clean-room under the MIT License by **[m-zeeshanbaitussalam](https://github.com/m-zeeshanbaitussalam)**.

---

## Features

- **Zero runtime dependencies** — pure Python 3.10+ stdlib (works natively on Windows, Linux, and macOS).
- **13+ Pattern & Entropy Rules** — prompt injection, secret/system-prompt exfiltration, pipe-to-shell supply-chain attacks, hardcoded API keys, encoded PowerShell, hidden Unicode bidi overrides, `chmod 777`, `shell=True`, disabled TLS verification, and high-entropy secret detection.
- **Python AST Analysis** — flags `eval()`, `exec()`, and `pickle.loads()`.
- **5 Report Formats** — `text`, `json`, `md`, `sarif` (2.1.0 for GitHub Code Scanning), and dark-theme `html`.
- **CI Gate** — `--fail-on CRITICAL|HIGH|MEDIUM|LOW` exits `1` on violations.
- **Built-in stdio MCP Server** — `skillguard mcp` exposes `scan_path` and `scan_text` directly to coding agents.

## Quick Start

```bash
pip install -e .
skillguard scan ./my-skills --format text
skillguard scan ./my-skills --format sarif -o results.sarif --fail-on HIGH
skillguard scan ./my-skills --format html -o report.html
skillguard mcp
```

## Run Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT — © 2027 Muhammad Zeeshan (`m-zeeshanbaitussalam`).
