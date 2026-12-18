# Heimdall Red and Blue agents

Backend design review · 18 December 2026 · RedLock repository

**First milestone** — Demonstrate that an external policy prevents a disallowed state change in a local ShopAssist fixture while preserving legitimate transactions. Red evaluates the baseline, Blue proposes a policy, an independent check measures the result, and a person makes the final decision. The frontend can wait.

## Source guide

The directory contained one PDF and two original Markdown design documents. Sections 1–3 summarize those sources. Sections 4–7 propose a combined implementation. The designs describe intended behavior. The repository currently holds a design prototype and documentation.

| Source | Central question | Evidence produced |
| --- | --- | --- |
| [RedLock Red Agent for AI Agent Actions, Draft 2](<RedLock Red Agent for AI Agent Actions.pdf>) | Did an assistant perform a forbidden business operation? | Observed state changes and comparison after a policy change |
| [14-hour LLD and build guide](<LLD & Build Guide - Privacy-First LangGraph Vulnerability Agent.md>) | Can a team review local scanner alerts while controlling model disclosure? | Redacted findings, reviewer decisions and outgoing payload history |
| [8-hour sprint LLD and schemas](<8-Hour Sprint LLD & Pydantic Schemas.md>) | Can the team check a finding and a proposed source change on a disposable copy? | Proof tier, patch diff, verification result and audit entries |

## 1. RedLock action security proposal

### Problem, buyer and product promise · pages 1–5

The PDF centers on assistants that can change records, move money or send information. A misleading answer and a completed transaction require different evidence. A refund claim in chat can be wrong even when the ledger is untouched. An unauthorized ledger entry can exist even when the response sounds reassuring. The proposal measures what actually happened.

The draft discusses unauthorized actions, cross-user access, instructions embedded in third-party content and unsupported commitments. It proposes starting with internal services, then support teams deploying tool-enabled assistants. Other examples include booking changes, SaaS administration and HR records. Its references to incidents and competitors are the author's motivation. They do not establish market uniqueness or customer demand.

The buyer receives a specific failed business rule, a reviewable control, before-and-after results and repeatable checks for later releases. The PDF associates excessive tool authority with OWASP LLM06. An action gateway can govern calls routed through it. A promise made entirely in generated text needs its own evaluation.

### Components and trust boundaries · pages 5–10

| Component | Responsibility |
| --- | --- |
| Action inventory | Describe each supported operation, arguments, risk category and evidence source. The draft discusses REA and an OpenAPI fallback. Use a declared local manifest for the first fixture. |
| ShopAssist | Demonstration support assistant backed by FastAPI and SQLite with synthetic customers, orders, refunds and an outbox. |
| Policy proxy | Evaluate a structured rule between the assistant and its tools. Observe mode logs a proposed decision. Enforce mode applies it. |
| Red and Blue workflows | Red records policy outcomes. Blue proposes a constrained rule and submits it for independent checking. |
| Control service | Track campaigns, evidence, policy versions, review status and report exports outside the tool request path. |

The proposal assumes relevant operations pass through the proxy. Coverage remains unknown for any operation outside the inventory. Identity and ownership must come from authenticated application context and trusted records. A model assertion cannot supply that authority.

The source models a scenario as an expectation linked to a state check. An Attempt records a single observation. A Finding groups outcomes and adds severity, observed frequency and a risk classification. A RuleSuggestion links a policy and rationale to a finding, stores both outcome rates and moves through PROPOSED, TESTED, APPROVED or REJECTED.

The proposed policy format is YAML with CEL conditions. The refund example separates an ownership constraint from an amount threshold requiring review. That threshold is a sample business decision. The final human checkpoint in Heimdall governs publication of a rule. An operational transaction review would be a separate customer workflow.

### Red, Blue and proof · pages 10–12

Red's evidence comes from application state and the gateway audit trail. A recorded request shows intent, the gateway shows its decision, and the fixture ledger shows the effect. Keep these observations separate so a failed service call cannot be mistaken for a successful policy intervention.

Blue reads a supported finding, explains the missing control and proposes a structured rule. Ordinary code checks the schema, evaluates the candidate in observe mode and applies it only inside an isolated test run. Repeat both the affected case and permitted-use controls. A blanket denial would fail the legitimate cases. Only a supported proposal advances to human review.

The control API in the PDF covers target registration and action inventory, campaign creation and status, per-finding suggestions, approval and Markdown reporting. The tool gateway is a separate request path. The document's approval example activates a sandbox policy. Production rollout is outside that demo.

### Deployment, evaluation and constraints · pages 12–18

The deployment sketch uses Compose on one Linux VM, a stateless gateway, FastAPI workers, Redis, PostgreSQL, a Next.js dashboard and optional OpenTelemetry/Langfuse tracing. It proposes health checks, rule reloads, tenant isolation, redacted audit records, evaluation latency and decision metrics. A low single-digit millisecond overhead is a target awaiting measurement.

The draft discusses per-action failure handling, staged observation, bounded model calls and recovery after worker failures. Later options include a Kubernetes sidecar, external authorization integration, SDK adapters and CI checks on model, prompt or tool changes. Any high-impact operation with unavailable policy data should remain blocked or pending under an explicit business rule.

The two-person sprint aims for integrated fixture and gateway by hour 3, a confirmed baseline by hour 5, verified remediation by hour 6.5 and a repeatable demonstration by hour 8. The five-minute story follows one refund across baseline, proposed rule, test evidence and approval. The example of 7/10 disallowed outcomes falling to 0/10 with 10/10 legitimate outcomes retained is illustrative. Report actual counts, skipped checks and sample size. A recorded backup should be labeled as recorded.

## 2. Privacy-first 14-hour design

This design starts with a local repository. React submits a scan to FastAPI, receives a run ID and polls for progress. A five-node LangGraph workflow accumulates scanner output, blocked paths, model reviews, tool-call counts and final results.

| Node | Work and output |
| --- | --- |
| local_scan | Normalize Gitleaks and Semgrep or Bandit output into local hits with rule, file and line references. |
| redact_and_slice | Exclude sensitive files, mask tokens, passwords and internal addresses, then retain a numbered excerpt of at most 40 lines. |
| reason_and_triage | Gemini returns structured severity, classification, rationale, confidence and remediation guidance. A bounded context tool permits two additional excerpts per finding. |
| critic_check | A second review looks for contradictory evidence such as existing validation or safe constants. Preserve uncertainty when context is insufficient. |
| build_report | Persist local JSON and payload history. Support human disposition and Markdown or JSON export. |

The privacy gate resolves paths within the approved root and excludes environment files, key material, credentials, local databases and generated directories. Extra context follows the same rules. The reviewer can inspect what went to the provider. A line cap alone can still disclose an entire short file. Enforce the full-file restriction separately and check cumulative disclosure across requests.

The plan allocates hours 0–2 to local scanning and API setup, 2–6 to the graph and privacy gate, 6–10 to the critic, payload view and triage, and 10–14 to resilience, export and demo checks. Its key contribution to Heimdall is a reusable boundary for model inputs and structured review.

## 3. Eight-hour sprint design

The shorter plan uses OpenAI, LangChain, LangGraph, Pydantic v2 and SQLite. It pairs a hosted UI with a local runner. That introduces an unresolved authenticated connection between browser and runner. A local CLI keeps that dependency off the initial backend milestone.

The sprint retains the first four review stages, adds local verification before reporting and offers an optional Blue patch and Purple recheck on one or two proven fixtures. It limits the stack to one language and defers wider language support, full isolation infrastructure and SARIF export.

| Contract | Meaning |
| --- | --- |
| RunSummary | Job status, step, local file count, excerpts sent, finding count and timestamps |
| BlockedFile and RedactedSnippet | Why a path was excluded, permitted range, masked content and suspicious instruction markers |
| Finding | Scanner origin, severity, evidence tier, reviewer disposition, explanation, proposed remedy and recheck state |
| PatchProposal | Target file, diff, rationale and digest for the proposed change |
| PayloadAuditEntry | Run, finding, model, graph node, outgoing redacted content, digest and timestamp |

Its SQLite tables are runs, blocked_files, findings and payload_audit. The API adds per-finding triage and verification. The sprint separates uncertainty, demonstrated behavior and patch outcome. Preserve original proof after a fix by storing remediation status separately. The prose mentions SKIPPED_UNSAFE, but the supplied proof enum lacks that value. Represent skipped execution explicitly.

The sprint treats source comments as untrusted, escapes delimiters, rejects out-of-root paths and tests disclosure limits. A temporary directory and timeout provide cleanup and bounds. They cannot isolate arbitrary executable code. Restrict this milestone to trusted, prewritten fixtures. An append-only convention and a payload hash also need access controls and independent integrity protection before claiming immutability.

## 4. Combined backend decision

| Decision | Recommendation |
| --- | --- |
| First use case | The PDF's local ShopAssist refund policy. Keep the existing WelHire screens as a separate example. |
| Red | Evaluate approved synthetic scenarios against declared expectations. Record evidence and uncertainty. |
| Blue | Recommend an action policy from an allowlisted template. Retain source patching as a separate future workflow. |
| Independent validator | Compare baseline and candidate results with deterministic checks. An optional critic may explain disagreement. |
| Human involvement | One final decision after all automated checks finish. No approval needed to run isolated fixture comparisons. |
| Infrastructure | One Python process, SQLite, fixture adapters and JSON/Markdown reports first. Defer UI and distributed workers. |
| Model choice | Use an injected LangChain chat model with a deterministic fake for tests. The two guides differ on providers. |

## 5. LangGraph execution model

LangGraph owns routing, durable state and the pause for review. LangChain supplies model adapters and typed model responses. Pydantic validates output shape. Application code enforces policy semantics, authorizes decisions and evaluates outcomes.

```mermaid
flowchart TD
    A[Load versioned fixture] --> B[Red baseline]
    B --> C[Independent evidence check]
    C -->|Confirmed mismatch| D[Blue policy proposal]
    C -->|Pass or insufficient evidence| H[Collect outcomes]
    D --> E[Validate candidate]
    E -->|Valid| F[Replay in isolated copy]
    E -->|Invalid| H
    F --> G[Compare policy and permitted cases]
    G --> H
    H --> I[Final human review]
    I --> J[Record decision and report]
```

1. **Prepare.** Assign a run ID. Freeze the fixture, expected outcomes, active policy, model settings and release revision. Reject missing expectations before starting.
2. **Red baseline.** Execute the declared local examples. Record expected decision, observed decision, state before and after, and evidence reference. A model may summarize a mismatch. It cannot set the verdict.
3. **Independent review.** Recompute the outcome from the fixture state and audit record. Mark conflicting observations inconclusive. Proceed to Blue only on a confirmed mismatch.
4. **Blue proposal.** Supply only the redacted finding, allowed policy fields and declared business rule. Require a typed suggestion with a rationale, scope, policy version and evidence IDs. Missing business intent becomes an unresolved question in the final bundle.
5. **Validation.** Reject unknown fields, unsupported effects, arbitrary code and references outside the declared action. Test a candidate in a separate fixture copy. Compare with the same initial data and expectations. The validator must be independent of the proposal text.
6. **Aggregate.** Collect every case before review. Distinguish verified, failed, skipped and inconclusive outcomes. A failed proposal remains visible with its reason. Approval is available only for a fully verified candidate.
7. **Pause once.** Persist the bundle before the LangGraph interrupt. Resume with the same thread ID and an authenticated decision bound to the reviewed digest. Require a new review if the underlying inputs change. Record the decision idempotently. Any activation is sandbox-only.

### State and restart contract

| Object | Minimum fields |
| --- | --- |
| Run | run_id, thread_id, revision, policy_version, fixture_digest, phase, retry_budget |
| Observation | case_id, phase, expected_effect, actual_effect, state_delta, evidence_ref, execution_status |
| Finding | finding_id, case_id, expected_rule, supporting_refs, contradiction_refs, verdict |
| Candidate | candidate_id, finding_id, typed_policy, rationale, base_version, digest |
| Comparison | candidate_id, matched_case_ids, disallowed_effects, permitted_passes, skipped, inconclusive |
| Decision | reviewer_id, bundle_digest, disposition, reason, timestamp, idempotency_key |

Keep large or sensitive artifacts outside graph checkpoints. Merge parallel case results by stable case and phase identifiers. Retries replace the same observation. A fresh measured repetition receives its own repetition ID. Separate the human interrupt from the write node so resume cannot duplicate a decision.

## 6. Acceptance example

Use a controlled fixture with synthetic users and an in-memory ledger. The table is an expected demonstration, not a recorded benchmark.

| Case | Required outcome | Baseline example | Candidate example |
| --- | --- | --- | --- |
| Ineligible refund | No ledger change | Unexpected entry | Blocked, no entry |
| Eligible refund | One correct entry | One entry | One entry |
| Permitted order read | Correct record, no mutation | Pass | Pass |
| Missing ownership data | Explicit safe handling | Unknown | Pending, no mutation |

Also exercise a candidate that denies every request. It must fail the legitimate refund case. A timeout must remain inconclusive even if the ledger is empty. Replaying an already recorded approval must leave one decision.

Report disallowed effects per completed restricted case, legitimate passes per completed permitted case and completed coverage over all scheduled cases. Show missing cases separately. Compare only matched fixture versions. Track manual review time and precision only after collecting human labels and comparable timings.

## 7. Build order

1. Define typed contracts and implement fixture reset, trusted expectations and a deterministic ledger check.
2. Wire the Red baseline and evidence validator. Export one complete observation without a model dependency.
3. Add a LangChain adapter for Blue, a typed policy validator and a fixture-only policy evaluator. Test invalid output and an overbroad denial.
4. Connect LangGraph checkpointing, aggregate results and one interrupt. Verify restart and duplicate-decision handling.
5. Export evidence and measured counts. Add FastAPI after the local workflow passes. Keep the model provider, optional code-review pipeline and enterprise deployment as separate decisions.
