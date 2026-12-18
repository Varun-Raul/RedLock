"""heimdall.yml: default settings for `python -m heimdall scan`.

Lookup order: --config FILE, else heimdall.yml in the current folder, else in its parent folder.
Command-line flags always override the file. Relative paths in the file are resolved from the
file's own folder. Unknown keys are an error (this also keeps API keys out: use environment
variables such as OPENAI_API_KEY for secrets).

Example (see heimdall.example.yml):

    version: 1
    scan:
      target: "C:/Users/me/projects/my-app"   # local folder or https:// git URL
      out: "reports/my-app"
      triage: none                             # none | ollama | openai
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .engagement import EngagementConfig

CONFIG_NAME = "heimdall.yml"


class ScanConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target: str | None = Field(default=None, description="Local folder or https:// / git@ repository URL")
    out: str | None = None
    triage: Literal["none", "ollama", "openai"] | None = None
    model: str | None = None
    triage_limit: int | None = Field(default=None, ge=1, le=500)
    local_dlp: bool | None = Field(default=None, description="Local DLP check before cloud triage (default on)")
    dlp_model: str | None = None
    pdf: bool | None = None
    ignore_file: str | None = None
    trust_repo_ignore: bool | None = None
    baseline: str | None = None
    fail_on_new: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] | None = None
    with_bench: bool | None = None


class HeimdallConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal[1] = 1
    scan: ScanConfig = Field(default_factory=ScanConfig)
    engagement: EngagementConfig | None = Field(default=None, description="Rules of engagement for attack runs")


class ConfigError(ValueError):
    pass


def find_config(explicit: str | None, cwd: Path | None = None) -> Path | None:
    if explicit:
        path = Path(explicit)
        if not path.is_file():
            raise ConfigError(f"config file not found: {explicit}")
        return path
    cwd = cwd or Path.cwd()
    return next((p for p in (cwd / CONFIG_NAME, cwd.parent / CONFIG_NAME) if p.is_file()), None)


def load_config(path: Path) -> HeimdallConfig:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    try:
        return HeimdallConfig.model_validate(data)
    except ValidationError as exc:
        problems = "; ".join(f"{'.'.join(str(x) for x in e['loc'])}: {e['msg']}" for e in exc.errors())
        raise ConfigError(f"{path}: {problems}") from exc


def load_engagement(explicit: str | None = None, cwd: Path | None = None) -> EngagementConfig | None:
    """Rules of engagement from heimdall.yml (same lookup as scan settings); None if there is no file."""
    path = find_config(explicit, cwd)
    return load_config(path).engagement if path else None


def _resolve(base: Path, value: str | None, *, maybe_url: bool = False) -> str | None:
    if value is None:
        return None
    if maybe_url and value.startswith(("https://", "git@")):
        return value
    p = Path(value).expanduser()
    return str(p if p.is_absolute() else (base / p).resolve())


def scan_defaults(cfg: HeimdallConfig, path: Path) -> dict:
    """argparse defaults for the scan command. Only keys set in the file are returned."""
    s, base = cfg.scan, path.resolve().parent
    out = {
        "target": _resolve(base, s.target, maybe_url=True), "out": _resolve(base, s.out),
        "triage": s.triage, "model": s.model, "triage_limit": s.triage_limit, "dlp_model": s.dlp_model,
        "no_dlp": None if s.local_dlp is None else not s.local_dlp,
        "no_pdf": None if s.pdf is None else not s.pdf,
        "ignore_file": _resolve(base, s.ignore_file), "trust_repo_ignore": s.trust_repo_ignore,
        "baseline": _resolve(base, s.baseline), "fail_on_new": s.fail_on_new, "with_bench": s.with_bench,
    }
    return {k: v for k, v in out.items() if v is not None}
