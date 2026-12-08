# QA documentation and evidence

QA owns this area. Runnable independent programs remain under
[tests/IndependentQA](../../tests/IndependentQA/README.md). The default
`scripts/test.ps1` runs current Developer regressions.

- [QA test plan and running log](QA_TEST_PLAN.md)
- [Step 2 design acceptance plan](plans/QA_STEP2_DESIGN_ACCEPTANCE_PLAN.md)
- [Step 2 bypass/fault matrix](plans/QA_STEP2_BYPASS_AND_FAULT_MATRIX.md) — design only
- [QA-016 final Step 1 report](reports/qa016/QA016_REPORT.md) — accepted production `fbb3878`
- [QA-017 maintenance report](reports/qa017/QA017_REPORT.md) — authorized successor `83cbcb5`
- [QA-017 handoff](reports/qa017/QA017_HANDOFF.md)
- [Earlier reports](reports/) — preserve each candidate and its original PASS/FAIL history
- [Compact published evidence](evidence/20261110/) — existing public nonproduction archives
- [Earlier QA plans and integration records](../archive/qa/)

Reports are immutable historical records, including their original commands,
absolute local evidence paths, candidate hashes and initial harness failures.
Their older paths are not a current invocation guide. Full original receipts
remain in their existing excluded locations; future runs go to ignored `local/qa`.
A fresh clone includes the reports/fixtures, not private local run directories.

## Historical independent QA

From the current checkout, invoke the historical launcher with a separate,
clean checkout at `6b8fbcb5e1380cc4367b2b8722e78aaee0e3b055`. That revision
contains the original runner with the approved managed source tree
`f7766464788ac4991a02ea0fc3bb981f57a4d00f` and the pristine SQLite tree
`9e69364cf105a1d38e1d17ee66290967f640f78d` at its historical path.

```powershell
pwsh -NoProfile -File ./scripts/test-historical-qa.ps1 -HistoricalCheckout 'C:\path\to\historical-checkout' -RunContext OrdinaryWindowsPowerShell -PythonExe 'C:\path\to\python.exe'
```

Use Git, PowerShell 7, the historical checkout's pinned .NET SDK and locked
packages, and existing Python 3 with `cryptography` and `lzma`. Use ordinary PowerShell outside
Codex for Windows filesystem qualification. The launcher checks the historical
revision before building and invokes the original runner with its existing pins.
Fresh receipts go under the historical checkout's ignored `local/qa` directory.
Historical `Invoke-QA*.ps1` programs retain their original candidate and hash guards.
