# UDDL Human-Governed Development Overview

**As of December 5, 2026.** This overview describes UDDL’s human-governed, AI-assisted development workflow. It grants no authority or new project policy. [AGENTS.md](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/blob/main/AGENTS.md), approved specifications and verified Owner decisions govern; [CONTRIBUTING.md](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/blob/main/CONTRIBUTING.md) defines contribution responsibilities. The [AI Coordination Runbook](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/blob/main/docs/operations/UDDL_AI_COORDINATION_RUNBOOK.md) supplies procedures and dated operating history; its historical status statements are not a live authorization record.

## People, agents and execution

Tony Olsen, the Project Owner, decides architecture and grants bounded work scopes. The Architect develops proposals and maintains specifications; contributors may question a design without acquiring authority to change it. Tony also collaborates directly with the Architect and Developer. Technical discussion is distinct from verifiable authorization for a consequential action.

Dot coordinates assignments, verifies authorization and candidate identity, routes findings and records outcomes. A Project Manager supports dependency and decision synthesis when needed. Roles do not imply that every worker is continuously active. The narrowly scoped [Owner-authorized standalone Step 3 task](../../AGENTS.md#owner-authorized-standalone-step-3-task-2026-12-10) is an explicit exception to private Dot-assignment verification for an Owner-issued isolated implementation task; independent review and Owner-controlled publication gates remain.

```mermaid
flowchart TD
    O["Project Owner: decisions and scoped authorization"] <--> D["Dot: coordination and verified handoffs"]
    D <--> A["Architect: design and documentation"]
    D <--> V["Developer: implementation and corrections"]
    O -. "Technical collaboration" .-> A
    O -. "Technical collaboration" .-> V
    D -.-> M["PM: synthesis as needed"]
    A --> C["Pinned candidate: exact docs or code revision"]
    V --> C
    D <-->|"Review request / findings"| Q["Independent QA: acceptance and evidence"]
    D <-->|"Review request / findings"| S["Independent Security: risk and safeguards"]
    C --> Q
    C --> S
    V -.-> E["Codex / approved execution environment"]
    Q -. "Authorized native tests, where needed" .-> E
    D -.- P["Private: verified handoffs, approvals and evidence"]
    Q --> R["Reconcile findings; re-review affected changes"]
    S --> R
    R -->|"When required reviews clear"| B["Verify publication authority"]
    B --> PR["Open pull request for Owner review"]
    PR --> H["Owner-controlled merge, acceptance and release gates"]
    H -->|"Record authorized public outcomes"| G["Public GitHub: governance, specs and PR history"]
```

The arrows describe responsibilities and information flow, not automatic execution or universal access. Native Windows work uses an approved workspace and tooling, including Codex where applicable. Conversation access, machine connectivity, filesystem permissions and authorization to execute are separate prerequisites. Source-only review need not execute software. Build and test results feed independent review; the execution environment does not approve or perform Owner decisions. The pull request is opened on GitHub before the merge decision. The bottom box represents the public record, not a claim that every milestone decision is published or that GitHub is used only at the end.

## From candidate to delivery

1. **Scope and prepare.** Dot identifies the authorized work, sources, revision, environment, limits and expected evidence. The assigned author produces a bounded candidate; the Developer owns implementation, while the Architect owns normative design documents.
2. **Review independently.** QA and Security examine the same identified revision or exact patch and produce independent initial findings. Dot preserves their distinct conclusions and routes corrections. Materially changed portions receive affected re-review against the new candidate before authorized publication; earlier receipts do not silently cover changed bytes.
3. **Publish within authority.** Dot coordinates publication and may perform it only under a verified grant. Workers do not acquire GitHub write authority merely by producing artifacts. Review receipts may reside outside GitHub, and tests may run in an approved local environment rather than CI.
4. **Keep gates separate.** A PR is a proposal, not a merge or acceptance. Merge remains Owner-controlled under the applicable verified governance; any scoped delegation must be independently established. Milestone acceptance and release require their own Owner decisions. Passing tests, review clearance and a completed agent turn do not grant the next gate.

## Evidence and demonstrated limits

Public GitHub holds governance, specifications, published review material and PR/merge history. Private authorized storage holds verified handoffs, approval references and original review/test receipts. Public summaries exclude private operational details. Retained records support continuity; they do not establish automatic backup, uninterrupted memory or guaranteed message delivery. Uncertain delivery is reconciled before any authorized retry.

[PR #17](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/pull/17) records a bounded Windows clean-restart proof: a replacement service process recognized one previously published native SQLite COMMIT, retaining the exact signed block and making no new publication calls. Developer and independent Windows QA reported passing checks; Security’s review was source-only. This demonstrated neither interrupted-publication recovery nor full Step 2 acceptance.

Implementation progress, native compile/link/package verification, independent QA and milestone acceptance remain distinct. This workflow is coordinated work with explicit evidence and human gates, not a claim of always-on autonomous delivery.
