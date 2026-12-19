"""Local scanners for the code track. Nothing here sends code anywhere; the target is only read.

  bandit            Python SAST (installed in the venv)
  semgrep           p/python + p/owasp-top-ten rules; local binary, else Docker image semgrep/semgrep
  gitleaks          secrets; local binary, else Docker image zricethezav/gitleaks
  heimdall_secrets  built-in secret patterns (always runs; values never leave memory)
  heimdall_ai_rules OWASP LLM Top 10 AST rules (always runs)

Docker runs mount the target read-only. Semgrep downloads its public rule packs but does not
upload code (metrics off). A tool that is unavailable is skipped and recorded, never faked.
"""

from __future__ import annotations

import functools
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from ..privacy.gate import DENY_DIRS, REDACTION_RULES
from .ai_rules import scan_source

INSTALLED_DIRS = {"node_modules", ".venv", "venv"}  # other people's code; OSV checks it through the manifests
SKIP_DIRS = DENY_DIRS | {"site-packages", "dist", "build", ".tox", ".mypy_cache", ".pytest_cache", "graphify-out"}
MAX_FILE_BYTES = 1_000_000
SECRET_RULES = {"private_key", "aws_key", "openai_key", "github_token", "slack_token", "jwt", "conn_string",
                "secret_assign"}
_URL = re.compile(r"^(https://|git@)[\w.@:/\-~]+$")


@dataclass
class RawHit:
    source: str
    rule_id: str
    file_path: str  # relative, posix
    line: int
    end_line: int
    cwe: str
    title: str
    detail: str
    confidence: int  # 0-10
    owasp_llm: str | None = None
    secret_value: str | None = field(default=None, repr=False)  # in memory only, for masking
    tool_severity: str | None = None  # the scanner's own rating (HIGH/MEDIUM/LOW), if it gives one
    advisory_score: float | None = None  # published severity score (dependency advisories)
    fix: str | None = None


@dataclass
class ToolRun:
    name: str
    status: str  # ran | skipped | failed
    via: str = ""  # local | docker | builtin
    note: str = ""
    hits: int = 0


# ------------------------------------------------------------------ target


@dataclass
class Target:
    root: Path
    display: str
    commit: str | None
    _tmp: tempfile.TemporaryDirectory | None = None

    def close(self) -> None:
        if self._tmp is not None:
            self._tmp.cleanup()


def scratch_dir() -> str | None:
    """Parent for temp folders that Docker tools must see; None means the system default.

    macOS puts temp files in /var/folders, which Colima does not share with its VM (only the home folder is).
    """
    if sys.platform != "darwin" or Path(tempfile.gettempdir()).resolve().is_relative_to(Path.home().resolve()):
        return None
    path = Path.home() / ".cache" / "heimdall"
    path.mkdir(parents=True, exist_ok=True)
    return str(path)


# Git without the user's settings, saved sign-in or prompts: a private repo fails instead of using someone's account.
ANONYMOUS_GIT = {"HOME": "/nonexistent", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
                 "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "", "SSH_ASKPASS": ""}


def open_target(target: str, anonymous: bool = False) -> Target:
    """A local directory, or a git URL cloned shallowly into a temp dir (hooks never run on clone)."""
    if _URL.match(target):
        tmp = tempfile.TemporaryDirectory(prefix="heimdall-scan-", dir=scratch_dir())
        dest = Path(tmp.name) / "repo"
        subprocess.run(["git", "clone", "--depth", "1", "--no-tags", "--quiet", target, str(dest)],
                       check=True, timeout=300, capture_output=True,
                       env={**os.environ, **ANONYMOUS_GIT} if anonymous else None)
        return Target(dest, target, _git_head(dest), tmp)
    root = Path(target).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"{target} is not a directory or a supported git URL (https:// or git@)")
    return Target(root, str(root), _git_head(root))


def _git_head(path: Path) -> str | None:
    try:
        out = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True, text=True, encoding="utf-8", errors="replace",
                             timeout=20)
        return out.stdout.strip() or None if out.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def iter_files(root: Path, suffixes: tuple[str, ...] | None = None):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            if suffixes and p.suffix not in suffixes:
                continue
            try:
                if p.is_symlink() or p.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield p


def rel(root: Path, p: str | Path) -> str:
    try:
        return Path(p).resolve().relative_to(root).as_posix()
    except ValueError:
        return Path(p).as_posix()


def inventory(root: Path) -> dict:
    py = list(iter_files(root, (".py",)))
    lines = 0
    for p in py:
        try:
            lines += p.read_text(encoding="utf-8", errors="replace").count("\n") + 1
        except OSError:
            pass
    return {"python_files": len(py), "python_lines": lines, "all_files": sum(1 for _ in iter_files(root))}


# ------------------------------------------------------------- tool runners


_DOCKER_FALLBACKS = (  # per-user and machine-wide Docker Desktop installs on Windows
    Path(os.environ.get("LOCALAPPDATA", "")) / "Programs/DockerDesktop/resources/bin/docker.exe",
    Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Docker/Docker/resources/bin/docker.exe",
)


def docker_binary() -> str | None:
    found = os.environ.get("HEIMDALL_DOCKER") or shutil.which("docker")
    if found:
        return found
    return next((str(p) for p in _DOCKER_FALLBACKS if p.is_file()), None)


@functools.lru_cache(maxsize=1)
def docker_status() -> tuple[str | None, str]:
    """(docker binary or None, human-readable reason). Checked once per process."""
    binary = docker_binary()
    if binary is None:
        return None, "Docker not installed"
    try:
        out = subprocess.run([binary, "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, encoding="utf-8", errors="replace",
                             timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None, "Docker engine not responding"
    if out.returncode != 0:
        return None, "Docker installed but the engine is not running (start Docker Desktop)"
    return binary, f"Docker engine {out.stdout.strip()}"


SCAN_LABEL = f"heimdall-scan={os.getpid()}"


def stop_containers() -> None:
    """Stop scanner containers of this process that outlived their timeout."""
    docker = docker_binary()
    if docker is None:
        return
    try:
        ids = subprocess.run([docker, "ps", "-q", "--filter", f"label={SCAN_LABEL}"], timeout=30,
                             capture_output=True, text=True, encoding="utf-8", errors="replace").stdout.split()
        if ids:
            subprocess.run([docker, "kill", *ids], capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        pass


def tool_env() -> dict[str, str]:
    """Environment for tool subprocesses: Docker's own folder on PATH so its credential helper resolves."""
    env = dict(os.environ)
    docker = docker_binary()
    if docker:
        env["PATH"] = str(Path(docker).parent) + os.pathsep + env.get("PATH", "")
    return env


def _tool_failed(name: str, via: str, out: subprocess.CompletedProcess) -> ToolRun:
    err = (out.stderr or out.stdout or "").strip().splitlines()
    if via == "docker" and any("bind source path does not exist" in line for line in err):
        return ToolRun(name, "failed", via, "Docker cannot see this folder: share it with the Docker VM or move it "
                                            "under your home folder")
    return ToolRun(name, "failed", via, f"exit {out.returncode}: {(err[-1] if err else 'no output')[:180]}")


def _bind(source: str | Path, target: str, readonly: bool = False) -> list[str]:
    """Bind mount that errors when Docker cannot see the source. `-v` would silently mount an empty folder,
    making an unscanned target look clean. The field is CSV-quoted because paths may contain commas."""
    src = f"src={source}".replace('"', '""')
    return ["--mount", f'type=bind,"{src}",dst={target}' + (",readonly" if readonly else "")]


def _runner(binary: str, image: str, mount: Path, mount_at: str) -> tuple[list[str], str] | str:
    """(command prefix, via) or a reason string when the tool cannot run."""
    if shutil.which(binary):
        return [binary], "local"
    docker, reason = docker_status()
    if docker:
        return [docker, "run", "--rm", "--label", SCAN_LABEL, *_bind(mount, mount_at, readonly=True), image], "docker"
    return f"no local {binary}; {reason}"


CONFIDENCE = {"HIGH": 8, "MEDIUM": 6, "LOW": 4}
# Bandit rules about loading AI models: unpinned Hugging Face downloads and torch.load of model files.
AI_SUPPLY_CHAIN_RULES = {"B615": "LLM03", "B614": "LLM03"}


def run_bandit(root: Path) -> tuple[ToolRun, list[RawHit]]:
    # B101 asserts and B401-B415 "import X" notices are informational; misuse is reported at the call site.
    skips = ",".join(["B101"] + [f"B4{n:02d}" for n in range(1, 16)])
    cmd = [sys.executable, "-m", "bandit", "-r", str(root), "-f", "json", "-q", "-s", skips,
           # at any depth, but anchored to the root: the scanned folder may itself sit in a folder called "build"
           "-x", ",".join(f"{glob.escape(str(root))}{depth}/{d}/*" for d in sorted(SKIP_DIRS) for depth in ("", "/*"))]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
        data = json.loads(out.stdout or "{}")
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        return ToolRun("bandit", "failed", "local", str(exc)[:200]), []
    hits = parse_bandit(data, root)
    return ToolRun("bandit", "ran", "local", hits=len(hits)), hits


def parse_bandit(data: dict, root: Path) -> list[RawHit]:
    hits = []
    for r in data.get("results", []):
        lines = r.get("line_range") or [r["line_number"]]
        cwe = r.get("issue_cwe", {}).get("id")
        hits.append(RawHit(
            "bandit", f"{r['test_id']}-{r['test_name']}", rel(root, r["filename"]), int(r["line_number"]),
            int(max(lines)), f"CWE-{cwe}" if cwe else "CWE-710", r["issue_text"], r["issue_text"],
            CONFIDENCE.get(r.get("issue_confidence", ""), 5), tool_severity=r.get("issue_severity"),
            owasp_llm=AI_SUPPLY_CHAIN_RULES.get(r["test_id"])))
    return hits


def run_semgrep(root: Path) -> tuple[ToolRun, list[RawHit]]:
    runner = _runner("semgrep", "semgrep/semgrep", root, "/src")
    if isinstance(runner, str):
        return ToolRun("semgrep", "skipped", note=runner), []
    base, via = runner
    target = "/src" if via == "docker" else str(root)
    cmd = base + (["semgrep"] if via == "docker" else []) + [
        "scan", "--config", "p/python", "--config", "p/owasp-top-ten", "--json", "--metrics=off", "--quiet", target]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900, env=tool_env())
    except (OSError, subprocess.TimeoutExpired) as exc:
        return ToolRun("semgrep", "failed", via, str(exc)[:200]), []
    try:
        data = json.loads(out.stdout)
    except json.JSONDecodeError:
        data = None
    # semgrep exits 0 (clean) or 1 (findings); anything else, or no result JSON, is a failure, not a clean scan
    if out.returncode not in (0, 1) or not isinstance(data, dict) or "results" not in data:
        return _tool_failed("semgrep", via, out), []
    hits = parse_semgrep(data, root, strip_prefix="/src/" if via == "docker" else None)
    return ToolRun("semgrep", "ran", via, hits=len(hits)), hits


def parse_semgrep(data: dict, root: Path, strip_prefix: str | None = None) -> list[RawHit]:
    hits = []
    for r in data.get("results", []):
        path = r["path"]
        path = path[len(strip_prefix):] if strip_prefix and path.startswith(strip_prefix) else rel(root, path)
        meta = r.get("extra", {}).get("metadata", {})
        cwes = meta.get("cwe") or []
        cwes = [cwes] if isinstance(cwes, str) else cwes
        m = re.search(r"CWE-(\d+)", cwes[0]) if cwes else None
        msg = r.get("extra", {}).get("message", r["check_id"])
        rating = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(
            str(r.get("extra", {}).get("severity", "")).upper())
        hits.append(RawHit("semgrep", r["check_id"], path, int(r["start"]["line"]), int(r["end"]["line"]),
                           f"CWE-{m.group(1)}" if m else "CWE-710", msg.split(".")[0][:120], msg,
                           CONFIDENCE.get(str(meta.get("confidence", "")).upper(), 6), tool_severity=rating))
    return hits


def run_gitleaks(root: Path) -> tuple[ToolRun, list[RawHit]]:
    runner = _runner("gitleaks", "zricethezav/gitleaks:latest", root, "/repo")
    if isinstance(runner, str):
        return ToolRun("gitleaks", "skipped", note=runner), []
    base, via = runner
    with tempfile.TemporaryDirectory(dir=scratch_dir()) as tmp:
        local_report = Path(tmp) / "gitleaks.json"
        if via == "docker":  # the report goes to a writable mount; /dev/stdout stays empty in the container
            image = base.pop()
            base += [*_bind(tmp, "/out"), image]
            source, report = "/repo", "/out/gitleaks.json"
        else:
            source, report = str(root), str(local_report)
        cmd = base + ["detect", "--no-git", "--source", source, "--report-format", "json", "--report-path",
                      report, "--redact", "--exit-code", "0", "--no-banner"]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600, env=tool_env())
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ToolRun("gitleaks", "failed", via, str(exc)[:200]), []
        try:
            data = json.loads(local_report.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = None
        # --exit-code 0 means any non-zero exit is an error; a missing or non-list report is not "no secrets"
        if out.returncode != 0 or not isinstance(data, list):
            return _tool_failed("gitleaks", via, out), []
    hits = parse_gitleaks(data, root, strip_prefix="/repo/" if via == "docker" else None)
    return ToolRun("gitleaks", "ran", via, hits=len(hits)), hits


def parse_gitleaks(data: list, root: Path, strip_prefix: str | None = None) -> list[RawHit]:
    hits = []
    for r in data or []:
        path = r["File"]
        path = path[len(strip_prefix):] if strip_prefix and path.startswith(strip_prefix) else rel(root, path)
        hits.append(RawHit("gitleaks", r.get("RuleID", "secret"), path, int(r["StartLine"]),
                           int(r.get("EndLine") or r["StartLine"]), "CWE-798",
                           f"Hard-coded secret ({r.get('Description') or r.get('RuleID')})",
                           "Secret detected by gitleaks; value withheld.", 8))
    return hits


# Whole-value references to secrets stored elsewhere: Azure Pipelines $(Var), shell/compose ${VAR} and $VAR,
# Windows %VAR%, Jinja/Helm/GitHub Actions {{ var }} / ${{ secrets.X }}, and <placeholder>.
_VARIABLE_REFERENCE = re.compile(
    r"\$\([\w.\-]+\)|\$\{\{?[^{}]+\}?\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^{}]+\}\}|<[^<>\s]+>")


def _not_a_secret(m: re.Match) -> bool:
    """Filters `NAME = "VALUE"` matches that are clearly not credentials (enum constants, labels)."""
    name = m.group(1)
    value = m.group(0)[len(m.group(1)) + len(m.group(2)) + 1:-1]
    if value == name or len(value) < 6:
        return True
    if re.fullmatch(r"[A-Z][A-Z0-9_]*", value):  # UPPER_SNAKE constant, e.g. FALSE_AUTHORITY
        return True
    if _VARIABLE_REFERENCE.fullmatch(value.strip()):  # resolved at deploy time, not a literal secret
        return True
    return bool(re.fullmatch(r"[a-z]+(_[a-z]+)*", value) and value in name.lower())  # value repeats the name


def run_osv(root: Path) -> tuple[ToolRun, list[RawHit]]:
    """Known-vulnerable dependencies from lockfiles/manifests (pip, npm, Go, Maven, Cargo, ...).
    Reads files only: nothing is installed. Package names and versions are sent to OSV.dev; no code."""
    runner = _runner("osv-scanner", "ghcr.io/google/osv-scanner:latest", root, "/src")
    if isinstance(runner, str):
        return ToolRun("osv-scanner", "skipped", note=runner), []
    base, via = runner
    target = "/src" if via == "docker" else str(root)
    cmd = base + ["scan", "source", "--format", "json", "-r", target]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600, env=tool_env())
    except (OSError, subprocess.TimeoutExpired) as exc:
        return ToolRun("osv-scanner", "failed", via, str(exc)[:200]), []
    if out.returncode == 128 or (out.returncode == 0 and not out.stdout.strip()):
        unlocked = count_unlocked_pyproject_dependencies(root)
        note = "no dependency manifests or lockfiles found"
        if unlocked:
            note = (f"pyproject.toml declares {unlocked} dependencies as version ranges with no lockfile: they could "
                    f"NOT be checked (add a lockfile or pinned requirements)")
        return ToolRun("osv-scanner", "ran", via, note), []
    try:
        data = json.loads(out.stdout)
    except json.JSONDecodeError:
        data = None
    # exit 0 = no known vulnerabilities, 1 = vulnerabilities found; anything else is a failure
    if out.returncode not in (0, 1) or not isinstance(data, dict):
        return _tool_failed("osv-scanner", via, out), []
    hits = parse_osv(data, root, strip_prefix="/src/" if via == "docker" else None)
    notes = ["package names and versions sent to OSV.dev (no code)"]
    if "failed resolution" in (out.stderr or ""):
        notes.append("transitive resolution unavailable (network/TLS): direct dependencies only")
    unversioned = count_unversioned_requirements(root)
    if unversioned:
        notes.append(f"{unversioned} requirement(s) have no version and could NOT be checked; pin or lock them")
    return ToolRun("osv-scanner", "ran", via, "; ".join(notes), hits=len(hits)), hits


LOCKFILES = ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock", "requirements.txt")


def count_unlocked_pyproject_dependencies(root: Path) -> int:
    """Dependencies declared only as ranges in pyproject.toml (no lockfile) cannot be matched to advisories."""
    import tomllib

    path = root / "pyproject.toml"
    if not path.is_file() or any((root / name).is_file() for name in LOCKFILES):
        return 0
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (tomllib.TOMLDecodeError, OSError):
        return 0
    project = data.get("project", {})
    deps = list(project.get("dependencies", []))
    for extra in (project.get("optional-dependencies") or {}).values():
        deps += extra
    return len({re.split(r"[<>=!~;\[\s]", d, maxsplit=1)[0].lower() for d in deps if d.strip()})


_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-\[\],]*)\s*(.*)$")


def count_unversioned_requirements(root: Path) -> int:
    """Requirements with no version cannot be matched to advisories; say so instead of looking clean."""
    count = 0
    for p in iter_files(root, (".txt",)):
        if not p.name.lower().startswith("requirements"):
            continue
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.split("#", 1)[0].strip()
            if not line or line.startswith(("-", "git+", "http")):
                continue
            m = _REQ_LINE.match(line)
            if m and not re.search(r"[=<>~!]=|[<>]|@", m.group(2) or ""):
                count += 1
    return count


def _fixed_versions(vulns: list[dict], ids: set[str], package: str) -> list[str]:
    fixed: set[str] = set()
    for v in vulns:
        if v.get("id") not in ids:
            continue
        for aff in v.get("affected", []):
            if aff.get("package", {}).get("name", "").lower() != package.lower():
                continue
            for rng in aff.get("ranges", []):
                if rng.get("type") in ("ECOSYSTEM", "SEMVER"):
                    fixed |= {e["fixed"] for e in rng.get("events", []) if "fixed" in e}
    return sorted(fixed, key=_version)


def _version(s: str):
    """Comparable version for PyPI and npm strings; falls back to the numeric parts."""
    from packaging.version import InvalidVersion, Version

    try:
        return Version(s)
    except InvalidVersion:
        nums = re.findall(r"\d+", s) or ["0"]
        return Version(".".join(nums[:4]))


def _is_prerelease(s: str) -> bool:
    from packaging.version import InvalidVersion, Version

    try:
        return Version(s).is_prerelease
    except InvalidVersion:
        return bool(re.search(r"[-.](alpha|beta|rc|pre|canary|next|dev)", s, re.I))


def upgrade_target(current: str, fixes_per_advisory: list[list[str]]) -> tuple[str | None, int]:
    """Lowest stable version that fixes every advisory: per advisory, the smallest stable fixed release
    above `current`; overall, the highest of those. Never suggests a downgrade or a pre-release.
    Returns (target or None, number of advisories with no stable fix above `current`)."""
    cur = _version(current)
    needs, unfixed = [], 0
    for fixes in fixes_per_advisory:
        above = [f for f in fixes if not _is_prerelease(f) and _version(f) > cur]
        if above:
            needs.append(min(above, key=_version))
        else:
            unfixed += 1
    return (max(needs, key=_version) if needs else None), unfixed


def _upgrade_advice(name: str, target: str | None, unfixed: int, total: int) -> str:
    if target is None:
        return f"No stable fixed version above the one in use is published for {name}; replace or isolate it."
    advice = f"Upgrade {name} to at least {target} and re-lock dependencies."
    if unfixed:
        advice += (f" {unfixed} of {total} advisories have no stable fix above the current version yet; "
                   f"check whether {name} can be replaced.")
    return advice


def parse_osv(data: dict, root: Path, strip_prefix: str | None = None) -> list[RawHit]:
    from .standards import AI_PACKAGES

    hits = []
    for result in data.get("results", []) or []:
        path = result.get("source", {}).get("path", "")
        path = path[len(strip_prefix):] if strip_prefix and path.startswith(strip_prefix) else rel(root, path)
        try:
            lines = (root / path).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            lines = []
        for pkg in result.get("packages", []) or []:
            info = pkg.get("package", {})
            name, version = info.get("name", "?"), info.get("version", "?")
            line = next((i for i, l in enumerate(lines, 1) if re.match(rf"\s*\"?{re.escape(name)}\b", l, re.I)), 1)
            spec = lines[line - 1] if lines else ""
            unpinned = bool(spec) and "==" not in spec and "@" not in spec and path.endswith(".txt")
            vulns = pkg.get("vulnerabilities", []) or []
            groups = pkg.get("groups", []) or [{"ids": [v["id"]], "aliases": v.get("aliases", [])} for v in vulns]
            if not groups:
                continue
            # One finding per vulnerable package (standard SCA practice): all advisories, highest score, upgrade.
            advisories, scores, fixes_per_advisory = [], [], []
            for group in groups:
                ids = set(group.get("ids", []))
                fixes_per_advisory.append(_fixed_versions(vulns, ids, name))
                aliases = sorted(set(group.get("aliases", [])) | ids)
                shown = next((a for a in aliases if a.startswith("CVE-")), sorted(ids)[0] if ids else "advisory")
                try:
                    score = float(group.get("max_severity") or 0) or None
                except ValueError:
                    score = None
                if score is not None:
                    scores.append(score)
                summary = next((v.get("summary") or v.get("details", "") for v in vulns if v.get("id") in ids), "")
                advisories.append((score or 0.0, shown, summary.strip().splitlines()[0][:160] if summary else ""))
            advisories.sort(key=lambda a: -a[0])
            worst_id = advisories[0][1]
            target, unfixed = upgrade_target(version, fixes_per_advisory)
            listing = "; ".join(f"{aid}{f' ({s})' if s else ''}{f': {txt}' if txt else ''}"
                                for s, aid, txt in advisories[:6])
            more = f"; and {len(advisories) - 6} more" if len(advisories) > 6 else ""
            detail = f"{name} {version} has {len(advisories)} known advisor{'y' if len(advisories) == 1 else 'ies'}: " \
                     f"{listing}{more}."
            if unpinned:
                detail += f" The requirement is not pinned ({spec.strip()}); the lowest allowed version was assessed."
            hits.append(RawHit(
                "osv-scanner", worst_id, path, line, line, "CWE-1395",
                f"Vulnerable dependency: {name} {version} ({len(advisories)} advisories, worst {worst_id})", detail, 8,
                owasp_llm="LLM03" if name.lower() in AI_PACKAGES else None,
                advisory_score=max(scores) if scores else None,
                fix=_upgrade_advice(name, target, unfixed, len(advisories))))
    return hits


def run_builtin_secrets(root: Path) -> tuple[ToolRun, list[RawHit]]:
    rules = [(name, pat) for name, pat, _ in REDACTION_RULES if name in SECRET_RULES]
    hits = []
    for p in iter_files(root):
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for name, pat in rules:
            for m in pat.finditer(text):
                value = m.group(0)
                if "[REDACTED" in value or "example" in value.lower():
                    continue
                if name == "secret_assign" and _not_a_secret(m):
                    continue
                line = text.count("\n", 0, m.start()) + 1
                hits.append(RawHit("heimdall_secrets", f"SEC-{name}", rel(root, p), line,
                                   line + value.count("\n"), "CWE-798", f"Hard-coded secret ({name})",
                                   f"Pattern '{name}' matched; value withheld.", 7 if name != "secret_assign" else 5,
                                   owasp_llm="LLM02" if p.suffix == ".py" and "prompt" in text.lower() else None,
                                   secret_value=value))
    return ToolRun("heimdall_secrets", "ran", "builtin", hits=len(hits)), hits


def run_ai_rules(root: Path) -> tuple[ToolRun, list[RawHit]]:
    hits = []
    for p in iter_files(root, (".py",)):
        try:
            source = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for h in scan_source(source):
            hits.append(RawHit("heimdall_ai_rules", h.rule_id, rel(root, p), h.line, h.end_line, h.cwe, h.title,
                               h.detail, h.confidence, owasp_llm=h.owasp_llm))
    return ToolRun("heimdall_ai_rules", "ran", "builtin", hits=len(hits)), hits
