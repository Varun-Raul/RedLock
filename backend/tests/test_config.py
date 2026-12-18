import subprocess
import sys
from pathlib import Path

import pytest

from heimdall.config import ConfigError, find_config, load_config, scan_defaults

EXAMPLE = Path(__file__).resolve().parents[2] / "heimdall.example.yml"


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def test_example_file_is_valid():
    cfg = load_config(EXAMPLE)
    assert cfg.scan.triage == "none" and cfg.scan.target


def test_relative_paths_resolve_from_the_config_folder_and_urls_are_kept(tmp_path):
    cfg_path = _write(tmp_path / "heimdall.yml", """version: 1
scan:
  target: "projects/app"
  out: "reports/app"
  baseline: "reports/app/report.json"
  triage: ollama
  pdf: false
  local_dlp: false
  fail_on_new: HIGH
""")
    d = scan_defaults(load_config(cfg_path), cfg_path)
    assert d["target"] == str((tmp_path / "projects/app").resolve())
    assert d["out"] == str((tmp_path / "reports/app").resolve())
    assert d["no_pdf"] is True and d["no_dlp"] is True and d["fail_on_new"] == "HIGH"
    assert "model" not in d  # unset keys do not override argparse defaults

    url = _write(tmp_path / "u.yml", "scan:\n  target: https://github.com/fportantier/vulpy\n")
    assert scan_defaults(load_config(url), url)["target"] == "https://github.com/fportantier/vulpy"
    absolute = _write(tmp_path / "a.yml", f"scan:\n  target: '{tmp_path / 'x'}'\n")
    assert scan_defaults(load_config(absolute), absolute)["target"] == str(tmp_path / "x")


@pytest.mark.parametrize("body,needle", [
    ("scan:\n  traget: C:/x\n", "traget"),  # typo
    ("scan:\n  openai_api_key: sk-123\n", "openai_api_key"),  # secrets do not belong here
    ("scan:\n  triage: gpt\n", "triage"),
    ("scan:\n  fail_on_new: high\n", "fail_on_new"),
    ("version: 2\n", "version"),
    ("telemetry: true\n", "telemetry"),
])
def test_invalid_configs_are_rejected_with_the_offending_key(tmp_path, body, needle):
    with pytest.raises(ConfigError, match=needle):
        load_config(_write(tmp_path / "heimdall.yml", body))


def test_lookup_order(tmp_path):
    child = tmp_path / "backend"
    child.mkdir()
    assert find_config(None, child) is None
    parent_cfg = _write(tmp_path / "heimdall.yml", "scan: {}\n")
    assert find_config(None, child) == parent_cfg
    own = _write(child / "heimdall.yml", "scan: {}\n")
    assert find_config(None, child) == own
    with pytest.raises(ConfigError, match="not found"):
        find_config(str(tmp_path / "missing.yml"))


def _cli(cwd: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "heimdall", "scan", *args], cwd=cwd, capture_output=True,
                          text=True, timeout=120)


def test_cli_uses_config_target_and_flags_override_it(tmp_path):
    _write(tmp_path / "heimdall.yml", "scan:\n  target: does-not-exist\n")
    out = _cli(tmp_path)
    assert out.returncode != 0 and "config:" in out.stdout
    assert str((tmp_path / "does-not-exist").resolve()) in out.stderr  # resolved from the config's folder
    out = _cli(tmp_path, str(tmp_path / "other-missing"))
    assert "other-missing" in out.stderr and "does-not-exist" not in out.stderr  # command line wins


def test_cli_without_target_or_config_explains_what_to_do(tmp_path):
    out = _cli(tmp_path / ".." / tmp_path.name)  # a folder with no heimdall.yml here or in the parent
    if "config:" not in out.stdout:  # skip if the parent of tmp_path happens to hold a heimdall.yml
        assert out.returncode != 0 and "heimdall.example.yml" in out.stderr
