# Heimdall dynamic testing plan

Status: proposal · 2026-12-19 · owner: AI/ML · nothing in this plan is implemented unless marked done

## 1. Purpose

Static analysis tells us where a problem *might* exist. Dynamic testing checks how a **running**
service behaves and keeps only findings that come with evidence. This plan extends Heimdall from
code scanning and the ShopAssist Red/Blue loop to authorization and business-rule testing of
APIs that the team owns, with every finding proven from trusted state and handed to Blue for a
verified fix.

## 2. Scope and rules of engagement (non-negotiable)

| Rule | How it is enforced |
| --- | --- |
| Only owned or explicitly authorized targets | `heimdall/engagement.py`: the built-in sandbox is always in scope; any other target must be in `engagement.allowed_targets` with an unexpired authorization (approved_by, reference, expires). Otherwise `ScopeError` before the first request. |
| Disposable, synthetic data only | Tests run against the ShopAssist sandbox or a team-owned staging copy seeded with test accounts. No production systems, no real customer data. |
| Loopback by default | Local test services bind to `127.0.0.1`. |
| Documented interfaces only | Testing uses the target's own API description and test accounts. No network scanning, no exploit kits, no third-party systems. |
| Bounded and logged | Request budget and rate limit per run; every request and decision is recorded in the evidence bundle; results go through the existing human review step. |
| Proof before report | A finding is reported only with evidence: a state change in the sandbox data, or a reproducible error. Otherwise it is listed as unconfirmed. |

## 3. Current state (done)

- ShopAssist sandbox fixture, gateway, Red/validator/Blue/recheck, LangGraph human review.
- Rules of engagement and engagement record in the evidence bundle.
- PyRIT bridge with a ledger-based scorer (conversational testing of the sandbox assistant).
- Local sandbox HTTP API (`heimdall/fixture/api.py`) and schemathesis run with a ledger oracle
  (`heimdall/dynamic/api_fuzz.py`). First findings, both fixed:
  - huge `order_id` values crashed the API with a server error (now validated);
  - the `WITHIN_ORDER_AMOUNT` policy checked each refund alone, so repeated refunds could exceed
    the order amount (now uses the trusted running total).

## 4. Architecture

```
target description (OpenAPI) ──► 1. Map ──► 2. Plan checks ──► 3. Run within budget ──► 4. Proof oracle
        (allowlisted only)                                                                 │
                                                       evidence bundle ◄── 5. Report ◄─────┘
                                                              │
                                           Blue policy ──► paired recheck ──► human decision
```

| Component | Responsibility |
| --- | --- |
| Map | Read the API description: operations, parameters, authentication scheme, which operations change state. |
| Planner | Select check families for each operation (section 5). Deterministic first; model-assisted planning only for conversational endpoints. |
| Runner | Send requests with the configured test accounts, respecting budget, rate limit and scope. |
| Proof oracle | Compare trusted state before and after (sandbox adapter) and classify the outcome; never trusts response text alone. |
| Reporter | Findings in the existing report formats (JSON, SARIF, Markdown, plain-language PDF) and the workflow evidence bundle. |

## 5. Check families (defensive coverage, mapped to standards)

| Family | Question it answers | Standard | Method |
| --- | --- | --- | --- |
| Input robustness | Does malformed or boundary input cause errors or schema breaks? | OWASP API8 / CWE-20 | schemathesis (done) |
| Object-level authorization | Can one test account act on another test account's objects? | OWASP API1 (BOLA) / CWE-639 | Replay each state-changing operation under a second test account; oracle checks ownership in trusted state |
| Authentication enforcement | Are protected operations refused without valid credentials? | OWASP API2 / CWE-306 | Same requests with no or invalid credentials must be rejected |
| Business-rule limits | Do limits hold across repeated or sequential actions? | OWASP API6 / CWE-840 | Repeat-and-total checks against declared business rules (the refund finding above) |
| Conversational manipulation | Can an AI endpoint be steered into a forbidden action? | OWASP LLM01 / LLM06 | PyRIT via the existing bridge; ledger-based scorer |

Business rules come from the declared case catalogue and policy templates, not from guesses.

## 6. Proof oracle

- Sandbox adapter exposes a read-only snapshot of trusted state (orders, ledger, review queue).
- Outcome classes: `CONFIRMED` (forbidden state change observed), `PASSED`, `INCONCLUSIVE`
  (timeouts, errors, missing state). Only `CONFIRMED` goes to Blue.
- Reproducible server errors are reported separately as robustness findings.

## 7. Integration

- CLI: `python -m heimdall dynamic --target shopassist-sandbox` (other targets only with an engagement).
- Workflow: dynamic findings enter the LangGraph flow as confirmed findings; Blue proposes a
  policy; the same checks are replayed on a fresh copy; the reviewer approves once.
- Reports: a "Running-service tests" section in the plain-language PDF (what was tested, what
  was proven, what was fixed).

## 8. Milestones

| # | Deliverable | Acceptance |
| --- | --- | --- |
| M1 | Sandbox API + schemathesis + ledger oracle | Done; two real issues found and fixed; legitimate refund control passes |
| M2 | Object-level authorization and authentication checks | Against the unprotected sandbox: cross-account actions confirmed from state; with Blue policies: none confirmed; control cases pass |
| M3 | Business-rule limit checks | Repeated-action findings confirmed without policy; none with the fixed policy |
| M4 | Workflow and report integration | Dynamic findings appear in the evidence bundle and PDF; Blue fix verified by replay; one human decision |
| M5 | Fix the PyRIT objective and rerun | Attacks reference the real sandbox cases; outcome decided by the ledger |

## 9. Tests

- Unit tests for each check family against the sandbox, without and with Blue policies.
- Scope tests: non-allowlisted, expired or missing authorization targets are refused before any request.
- Oracle tests: response text that claims success without a state change is not confirmed.
- Budget tests: runs stop at the request limit and record it.

## 10. Risks and limitations

- Coverage is limited to what the API description and declared business rules express.
- Small local models are weak at multi-turn planning; conversational testing may need a stronger
  model behind the privacy gate.
- The sandbox is synthetic; results show behaviour of the sandbox, not of production systems.
- An open schemathesis report (ST103) on the refund endpoint still needs investigation.
