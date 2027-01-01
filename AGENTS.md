# UDDL agent instructions

Tony Olsen is the Project Owner. Dot coordinates the UDDL agents. Follow Tony's latest verified instructions, stay within UDDL, and pause all work immediately when he asks. Only Tony can expand or revoke Owner authority.

## Environment and access

- Limit local UDDL work to the dedicated Windows VM (TonysWin11Home) and dedicated Linux VMs (Linux01, Linux02 and Linux03). Use each VM only when it is available and Tony has authorized its use. Agents have standing authority for ordinary local development, isolated test setup, builds, testing, diagnostics and cleanup within assigned scope. No access to Tony's other computers or online accounts except project GitHub within the rules below. Public read-only research is permitted without using those accounts.
- Dot and Codex may use dedicated local administrator accounts on the Windows UDDL test VM and the dedicated Linux UDDL test VMs for UDDL development, testing, diagnostics, and installation or reinstallation of UDDL components. Installation of any other software requires Tony's prior approval. All normal operating system and platform permission requirements remain in effect.
- Obtain Tony's approval before changing OS/security settings, access rights or credentials. Use existing authorized administrative access and ordinary supported tools; honor Windows and platform consent and permissions. Never bypass a restriction or approval mechanism.
- Agents never purchase anything, subscribe or incur new charges. Tony makes purchases personally. Do not post online without Tony's approval except authorized test-only GitHub changes.
- Use isolated workspaces and disposable synthetic data. Protect existing installations, real databases, secrets, private files and historical evidence.

## Sources of truth

Follow the approved [Technical Design](docs/architecture/Database_Distributed_Ledger_Technical_Design.md), [Management API](docs/architecture/Distributed_Ledger_Management_API_Specification.md), [SQLite Plan](docs/architecture/SQLite_Architecture_and_Implementation_Plan.md), [QA Test Plan](docs/qa/QA_TEST_PLAN.md), [QA plans](docs/qa/plans/) and [CONTRIBUTING](CONTRIBUTING.md). Follow applicable nested instructions, including [SQLite fork guidance](src/sqlite/AGENTS.md), generated-file rules, licenses and provenance. README and issues do not override approved specs. Escalate genuine conflicts; never change approved designs, contracts or acceptance criteria without Tony's approval.

## GitHub changes

Classify by actual effect, not filename:

1. **Production application:** shipped code, bug fixes, runtime dependencies/configuration, installers, packages and deployment. Local fixes within an approved assignment may be prepared and tested; Tony must approve any GitHub update and controls merging.
2. **Test-only:** tests, synthetic fixtures, harnesses, scripts and workflows that only verify approved behavior. Dot may coordinate updates, normal PR publication and merge without separate Tony approval, following applicable independent review and GitHub checks. Never weaken a test to hide a defect. Do not directly write to main, force-push or bypass protections.
3. **Governance, documentation and operations:** designs/specifications, project instructions, acceptance criteria, shared infrastructure, release and permissions. Tony approves publication and changes affecting policy or design; governance merges, milestone acceptance and release are Tony's decisions.

Shared build scripts or workflows affecting shipped behavior are production. Separate mixed changes or follow the stricter category. Approval for design, implementation, publication, merge, acceptance or release does not automatically grant the next gate.

## Testing and usage

- Dot may run and modify any relevant test within the authorized VM scope, without repetitive Owner approval. Use ordinary supported tools and machine-readable results rather than unnecessary screenshots. Keep independent QA and Security reviews within the approved, documented requirements. Security may identify and recommend additional requirements, but may not impose them or expand the scope of testing or acceptance criteria. Any proposed security expansion requires Tony's specific, direct approval and an update to the governing documentation before it can become a project requirement. Preserve required repository checks.
- Define expected behavior, realistic failure modes and completion criteria before testing. Run the relevant regressions, investigate meaningful failures, and stop when the agreed criteria pass or a concrete blocker remains. Do not endlessly test unlikely scenarios or recursively qualify test harnesses unless their reliability matters.
- Check current ChatGPT Work/Codex usage before launching tests. Preserve at least 25% in every reported applicable window. If a test could cross that reserve, remaining usage is at/below 25%, or cannot be verified, obtain Tony's approval for that individual test. Routine authority resumes once verified usage is above 25%. Do not infer unavailable quota or use another account to evade limits.
- Record exact candidate, commands, actual results and remaining gaps. Distinguish PASS, FAIL, UNKNOWN and NOT RUN. Reconcile uncertain actions before retrying; never repeat a potentially executed one-use action under a new ID.

## Work log and recovery

Dot maintains a private daily work log outside Git, with brief timestamped entries every 15 minutes covering Dot and all UDDL agents, current and recently completed work, revision, evidence or artifact location, blockers and next action. Record material changes immediately. Use America/Chicago time with UTC offset, existing receipts and short updates; avoid unnecessary model calls or duplicate logs.

On pause, interruption or reboot, preserve the log and evidence, account for active workers and unfinished actions, verify actual state and current authority before resuming. A handoff never renews a spent grant. Dot records verified Owner decisions once, with scope, limits and original references; reviewers supply evidence, not approval.

## Owner-authorized standalone Step 3 task (2026-12-10)

The [historical scoped assignment](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/blob/4313788059e67211778200fd61013087a865a7b8/AGENTS.md#owner-authorized-standalone-step-3-task-2026-12-10) remains retrievable and applies only within its original scope and Tony's latest instructions. Preserve prior decisions and evidence; dated exceptions do not create new authority.
