"""Code track: scan a repository with local tools, map findings to CWE / OWASP / CVSS, optionally
triage them with a model through the privacy gate, and write JSON, SARIF and Markdown reports."""

from .report import write_reports
from .scan import ScanResult, scan

__all__ = ["ScanResult", "scan", "write_reports"]
