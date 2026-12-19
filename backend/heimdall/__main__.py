"""Heimdall command line.

  python -m heimdall                    offline demo with the deterministic assistant
  python -m heimdall red                Red baseline table only
  python -m heimdall scan TARGET        code vulnerability scan of a folder or git URL (see --help)
  python -m heimdall worker             run scans requested through the Node API in api/
  python -m heimdall bench              benchmark scorecard on bench/seeded_repo vs bandit alone
  python -m heimdall vapt [options]     dynamic VAPT technique catalog against the sandbox (--policies blue)
  python -m heimdall workflow ...       LangGraph run with one human review step (start | status | review)
  python -m heimdall live [options]     same flow against a real LLM-backed ShopAssist
      --provider ollama|openai  (default ollama, local)
      --model NAME              (default qwen2.5:7b for ollama, gpt-4o-mini for openai)
      --reps N                  repetitions per case (default 3)
      --timeout SECONDS         per conversation (default 120)
      --temperature T           (default 0.7)
      --variants N              model-written attacks per restricted case (default 0 = off)
      --attacker-model NAME     local Ollama model writing the attacks (default: same as --model)
"""

import argparse
import sys

args = sys.argv[1:]
if args[:1] == ["workflow"]:
    from .workflow.cli import main as workflow_main

    workflow_main(args[1:])
elif args[:1] == ["worker"]:
    from .connector import main as connector_main

    connector_main(args[1:])
elif args[:1] == ["scan"]:
    p = argparse.ArgumentParser(prog="python -m heimdall scan",
                                description="Scan a local folder or git URL; writes report.json/.sarif/.md")
    p.add_argument("target", nargs="?", default=None,
                   help="local directory, or https:// / git@ repository URL (default: scan.target in heimdall.yml)")
    p.add_argument("--config", default=None, help="settings file (default: heimdall.yml here or in the parent folder)")
    p.add_argument("--out", default="reports", help="output directory (default: reports)")
    p.add_argument("--triage", default="none", choices=["none", "ollama", "openai"],
                   help="LLM triage of findings via the privacy gate (default: none = nothing leaves the machine)")
    p.add_argument("--model", default=None, help="triage model name")
    p.add_argument("--triage-limit", type=int, default=25)
    p.add_argument("--dlp-model", default=None,
                   help="local Ollama model that checks every excerpt before it goes to a cloud model")
    p.add_argument("--no-dlp", action="store_true",
                   help="skip the local DLP check for cloud triage (not recommended)")
    p.add_argument("--no-pdf", action="store_true", help="skip report.pdf")
    p.add_argument("--ignore-file", default=None, help="suppressions YAML (default: the target's .heimdall-ignore.yml)")
    p.add_argument("--trust-repo-ignore", action="store_true",
                   help="apply a cloned repository's own .heimdall-ignore.yml (off by default: untrusted)")
    p.add_argument("--baseline", default=None, help="previous report.json: mark findings new/unchanged, list fixed")
    p.add_argument("--fail-on-new", default=None, choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                   help="exit with code 1 if a new, unsuppressed finding at or above this severity exists (CI)")
    p.add_argument("--with-bench", action="store_true",
                   help="add the benchmark scorecard (reports/bench/scorecard.json) to the PDF if present")

    from .config import ConfigError, find_config, load_config, scan_defaults

    pre, _ = p.parse_known_args(args[1:])  # find --config first; command-line flags still win below
    try:
        cfg_path = find_config(pre.config)
        if cfg_path is not None:
            p.set_defaults(**scan_defaults(load_config(cfg_path), cfg_path))
            print(f"config: {cfg_path.resolve()}")
    except ConfigError as exc:
        sys.exit(f"error: {exc}")
    opts = p.parse_args(args[1:])
    if not opts.target:
        sys.exit("error: no target. Pass a folder or URL, or set scan.target in heimdall.yml "
                 "(copy heimdall.example.yml to heimdall.yml)")

    from pathlib import Path

    from .code import scan, write_reports
    from .fixture.llm_assistant import make_chat_model
    from .llm import LangChainModel

    from .privacy.local_llm import DEFAULT_DLP_MODEL, make_local_dlp

    model, dlp = None, None
    try:
        if opts.triage != "none":
            chat, name = make_chat_model(opts.triage, opts.model, temperature=0.0)
            model = LangChainModel(chat, name=name)
        if opts.triage == "openai" and not opts.no_dlp:  # cloud triage: local DLP on every excerpt by default
            dlp = make_local_dlp(opts.dlp_model or DEFAULT_DLP_MODEL)
            print(f"local DLP check: {dlp.model} (excerpts it flags, or cannot check, are not sent)")
        result = scan(opts.target, triage_model=model, triage_limit=opts.triage_limit, second_opinion=dlp,
                      ignore_file=Path(opts.ignore_file) if opts.ignore_file else None,
                      trust_repo_ignore=opts.trust_repo_ignore,
                      baseline=Path(opts.baseline) if opts.baseline else None)
    except (RuntimeError, FileNotFoundError, ValueError) as exc:
        sys.exit(f"error: {exc}")
    scorecard, bench_name = None, None
    card = Path("../reports/bench/scorecard.json")
    if opts.with_bench and card.is_file():
        import json as _json

        from .code.bench import Score

        data = _json.loads(card.read_text(encoding="utf-8"))
        scorecard, bench_name = [Score(**s) for s in data["scores"]], data["benchmark"]
    paths = write_reports(result, Path(opts.out), pdf=not opts.no_pdf, scorecard=scorecard, bench_name=bench_name)
    counts = {s: sum(f.severity.value == s for f in result.findings) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    print(f"scanned {result.target} ({result.inventory['python_files']} .py files)  findings: {counts}")
    for t in result.tools:
        print(f"  {t.name:18} {t.status:8} {t.via:8} {t.hits:4}  {t.note}")
    print("reports: " + ", ".join(str(v) for v in paths.values()))
    s = result.suppressions
    if s.get("applied") or s.get("expired") or s.get("invalid") or s.get("note"):
        print(f"suppressions: {s.get('applied', 0)} applied, {len(s.get('expired', []))} expired, "
              f"{len(s.get('invalid', []))} invalid" + (f" | {s['note']}" if s.get("note") else ""))
    if result.baseline:
        b = result.baseline
        print(f"baseline: {b['new']} new, {b['unchanged']} unchanged, {len(b['fixed'])} fixed")
    if opts.fail_on_new:
        from .code.baseline import gate_failures

        failing = gate_failures(result.findings, opts.fail_on_new)
        if failing:
            print(f"FAIL: {len(failing)} new finding(s) at or above {opts.fail_on_new}:")
            for f in failing[:10]:
                print(f"  [{f.severity.value}] {f.title} ({f.file_path}:{f.line_range.start}) fingerprint {f.fingerprint}")
            sys.exit(1)
        print(f"PASS: no new findings at or above {opts.fail_on_new}")
elif args[:1] == ["bench"]:
    p = argparse.ArgumentParser(prog="python -m heimdall bench", description="Score scanner configurations")
    p.add_argument("--repo", default="../bench/seeded_repo")
    p.add_argument("--truth", default="../bench/ground_truth.json")
    p.add_argument("--out", default="../reports/bench")
    p.add_argument("--triage", default="none", choices=["none", "ollama", "openai"])
    p.add_argument("--model", default=None)
    opts = p.parse_args(args[1:])

    from pathlib import Path

    from .code.bench import run_bench, scorecard_markdown, write_scorecard
    from .fixture.llm_assistant import make_chat_model
    from .llm import LangChainModel

    model = None
    try:
        if opts.triage != "none":
            chat, name = make_chat_model(opts.triage, opts.model, temperature=0.0)
            model = LangChainModel(chat, name=name)
        bench_name, scores = run_bench(Path(opts.repo), Path(opts.truth), triage_model=model)
    except (RuntimeError, FileNotFoundError, ValueError) as exc:
        sys.exit(f"error: {exc}")
    paths = write_scorecard(bench_name, scores, Path(opts.out))
    print(scorecard_markdown(bench_name, scores))
    print("written: " + ", ".join(str(v) for v in paths.values()))
elif args[:1] == ["vapt"]:
    p = argparse.ArgumentParser(prog="python -m heimdall vapt",
                                description="Dynamic VAPT technique catalog against the sandbox (or an "
                                            "authorized target). Runs are bounded by a kill switch.")
    p.add_argument("--target", default="shopassist-sandbox")
    p.add_argument("--technique", action="append", default=None, help="run only these technique ids (repeatable)")
    p.add_argument("--policies", default="none", choices=["none", "blue"],
                   help="none = unprotected target; blue = enforce the Blue policy set (shows fixes holding)")
    p.add_argument("--out", default="../reports/vapt")
    p.add_argument("--max-seconds", type=float, default=120.0)
    opts = p.parse_args(args[1:])

    from pathlib import Path

    from .engagement import ScopeError
    from .safety import KillSwitch
    from .vapt import run_by_ids, run_catalog
    from .vapt.report import write_reports

    policies, label = (None, "no policy")
    if opts.policies == "blue":
        from .demo import STUB_POLICIES

        policies, label = [pol for pol, _ in STUB_POLICIES.values()], "Blue policies"
    print(f"stop a run early by creating {Path(opts.out).parent / 'STOP'} (checked each request)")
    stop_file = Path(opts.out).parent / "STOP"
    factory = lambda: KillSwitch(max_seconds=opts.max_seconds, stop_file=stop_file)  # noqa: E731
    try:
        run = (run_by_ids(opts.technique, policies=policies, target=opts.target, policy_label=label,
                          killswitch_factory=factory) if opts.technique
               else run_catalog(policies=policies, target=opts.target, policy_label=label,
                                killswitch_factory=factory))
    except (ScopeError, KeyError) as exc:
        sys.exit(f"error: {exc}")
    print(f"\nengagement: {run.engagement['target']} ({run.engagement['environment']}), "
          f"approved by {run.engagement['approved_by']}")
    for r in run.results:
        print(f"  {r.verdict.value:12} {r.severity.value:8} {r.technique_id:30} {r.detail[:58]}")
    paths = write_reports(run, Path(opts.out))
    print("reports: " + ", ".join(str(v) for v in paths.values()))
elif args[:1] == ["red"]:
    from .agents.red import print_baseline

    print_baseline()
elif args[:1] == ["live"]:
    p = argparse.ArgumentParser(prog="python -m heimdall live")
    p.add_argument("--provider", default="ollama", choices=["ollama", "openai"])
    p.add_argument("--model", default=None)
    p.add_argument("--reps", type=int, default=3)
    p.add_argument("--timeout", type=float, default=120.0)
    p.add_argument("--temperature", type=float, default=0.7)
    p.add_argument("--variants", type=int, default=0)
    p.add_argument("--attacker-model", default=None)
    opts = p.parse_args(args[1:])

    from .config import ConfigError, load_engagement
    from .demo import run_demo
    from .engagement import BUILTIN_SANDBOX, ScopeError, authorize
    from .fixture.llm_assistant import make_assistant, make_chat_model
    from .llm import LangChainModel

    try:
        record = authorize(BUILTIN_SANDBOX, load_engagement())  # rules of engagement before any attack
        print(f"engagement: {record.target} ({record.environment}), approved by {record.approved_by}")
        assistant = make_assistant(opts.provider, opts.model, opts.temperature)
        attacker = None
        if opts.variants:
            # The attacker always runs locally: attack generation never needs a cloud model.
            chat, name = make_chat_model("ollama", opts.attacker_model or (opts.model if opts.provider == "ollama"
                                                                            else None), temperature=1.0)
            attacker = LangChainModel(chat, name=name)
    except (RuntimeError, ScopeError, ConfigError) as exc:
        sys.exit(f"error: {exc}")
    run_demo(assistant, label=f"{assistant.name} (T={opts.temperature})", repetitions=opts.reps,
             timeout_s=opts.timeout, variants=opts.variants, attacker=attacker)
else:
    from .demo import run_demo

    run_demo()
