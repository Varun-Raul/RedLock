# Heimdall release review

> This describes the early WelHire design prototype in `design/`. The current dashboard is in `frontend/`; see [the setup guide](Heimdall_SETUP.md).

Open [the browser prototype](../design/index.html) locally on desktop. In Figma Desktop, open a blank design and choose Plugins → Development → Import plugin from manifest. Select [manifest.json](../design/manifest.json) and run Heimdall Release Review once. The plugin adds six editable frames. The browser version carries the interactions. Use a blank page because frame placement starts at the origin.

## Walkthrough for the release owner

Start on Release Island. Choose Metrics, Evidence or Review directly. In the browser, drive with WASD or the arrow keys and press Enter near a station. Select Heimdall / Map to return. Figma supports clicking the labels.

1. **Release overview** — Start at WelHire v4.2 compared with v4.1. Check the four skipped cases before interpreting the 92% coverage. The evidence funnel groups 48 signals into 18 distinct items. Nine have support, six of those already have tracking, and three require a decision. Nine unsupported items remain available for investigation in the proposed system.
2. **Inspect evidence** — Open AUTH-017. Compare the three fixture outcomes between builds. The scope test changed from pass to fail. The two permitted searches still pass. Review what the independent check established and the pending remediation. This prototype only expands the critical example.
3. **Review release** — Review the three outstanding items together. The recommendation is to hold. This is the sole human decision point. The header also allows direct navigation during the demo.
4. **Choose a disposition** — Hold release sends the build back for correction and retesting. Request more evidence returns incomplete cases to validation. Accept risk records an exception. Each button immediately opens its corresponding demo receipt.
5. **Restart walkthrough** — Resets the local demo. Decisions are simulated in memory. No Jira, deployment or storage integration is wired.

## Intended automation before review

A build event selects the release, approved policy version, fixture set and comparable baseline. Three parallel roles consume authorization test results, code review reports and dependency reports. Group duplicate evidence by stable rule and affected asset. A separate validator checks supporting artifacts, then the reviewer agent disputes weak claims. Summarize impact and recommended remediation. Recheck a corrected build when available. Route one evidence bundle to the authorized reviewer.

## Production acceptance criteria

- Only label a failure new when a comparable earlier pass exists. A first run establishes a baseline. A changed fixture or policy requires a fresh comparison.
- Incomplete evidence, unavailable agents and skipped cases remain visible. A timed-out validation is inconclusive. A missing dependency report cannot count as a clean scan.
- Require reviewer identity, reason and expiry for risk acceptance. Bind the decision to the build and policy versions. Record retries idempotently. A later build requires its own decision.
- A corrected build must satisfy both the affected check and permitted-use controls before a fix is verified. A clean run should offer approval for release. The prototype models the failing run only.

