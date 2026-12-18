# Heimdall project handoff

Read docs/CONTEXT.md and docs/USER_FLOW.md before changing the prototype. Update docs/CONTEXT.md in the same change when decisions, scope, evidence or implementation status change. Record what was verified and distinguish simulated KPIs from measured outcomes.

At session start run `python scripts/service_graph.py status`. If stopped, run `python scripts/service_graph.py watch` in a managed background session or `python scripts/service_graph.py start` from a regular terminal. Use graphify-out/services.json for orientation and verify relationships in source. The watcher refreshes both maps automatically. If background work is unavailable, run `python scripts/service_graph.py update` after changes. Keep graphify-out local.

