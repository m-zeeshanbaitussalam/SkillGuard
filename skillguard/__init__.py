"""SkillGuard — Zero-dependency AI Agent & MCP Skill Security Scanner."""

__version__ = "1.0.0"

from .scanner import Finding, ScanResult, scan_path, scan_text

__all__ = ["Finding", "ScanResult", "scan_path", "scan_text", "__version__"]
