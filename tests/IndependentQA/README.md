# Independent QA

Independent QA has its own runs and evidence. `scripts/test.ps1` runs the current
Developer regressions.

| Folder | Contents |
| --- | --- |
| runners/ | Historical PowerShell launchers with exact candidate/hash guards |
| suites/ | Python suite bodies, independent reference calculations and receipt validators |
| fixtures/ | Public nonproduction fixture data |
| adapters/ | C# fault driver, byte verifier and independent equivalence verifier |
| suites/legacy-dev003/ | Eight byte-preserved original files and their manifest; keep the acceptance ZIP beside its verifier |

[QA documentation](../../docs/qa/README.md) contains the plan, active Step 2
planning documents, reports and compact published evidence. Historical outcomes
and qualifications remain unchanged. [Repository layout](../../docs/development/REPOSITORY_LAYOUT.md)
explains current commands and local storage.

Use the [historical independent QA launcher](../../docs/qa/README.md#historical-independent-qa)
with the verified historical checkout. Ordinary PowerShell outside Codex remains
required for Windows filesystem acceptance.
