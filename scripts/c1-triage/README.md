# C1 evidence triage with LangGraph

Did a check fail, did it never run, or is the evidence incomplete? This optional
developer tool reads one saved summary and recommends a follow-up. It never
starts UDDL, submits SQL, requests replay, retries a transaction or changes
a harness result. All examples here are synthetic.

**Start with [the interrupted example](examples/interrupted.json).** It contains
a COMMIT start and a successful finish. The attempt IDs differ, so the second
event cannot complete the first. The graph asks for evidence reconciliation.

## Run locally

Use Python 3.11+ in an isolated virtual environment. The example was tested on
Windows with Python 3.14.11. From this directory in PowerShell, run the following
commands. Package installation needs a package source. Execution uses local files
with tracing disabled, without a model, API key, Studio or server.

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe triage.py --case examples/interrupted.json
~~~

With the environment activated, use the same commands on Windows or Linux.

~~~sh
python triage.py --case examples/pass.json --out pass.status.json
python triage.py --case examples/fail.json
python triage.py --diagram
python -m unittest -v test_triage
~~~

The CLI prints one JSON object. With `--out` it creates a **new** file and
refuses to overwrite anything. Exit 0 means a report or diagram was produced,
including for a reported failure. Exit 2 indicates bad arguments, invalid input
or a file error. Read `outcome` to select a follow-up. Keep local reports and
source logs out of version control.

## How to read the output

For the interrupted example, the report is

~~~json
{
  "harness_verdict": "INCONCLUSIVE",
  "outcome": "INCONCLUSIVE",
  "reason": "missing_boundary",
  "action": "reconcile_saved_evidence",
  "review": {
    "check_reached": true,
    "native_extended": null,
    "retry": "never_automatic"
  }
}
~~~

The input verdict belongs to the existing harness. The graph can withhold
confirmation when records conflict. An observed native error can therefore
remain visible even when the harness cannot decide whether the check failed.
An error or interruption does **not** establish rollback or make a retry safe.

```mermaid
flowchart TD
    A["Read one saved summary"] --> B{"What stage did the harness reach?"}
    B -->|Approval or launch block| C["Review permission or launch conditions"]
    B -->|Setup stopped| D["Review setup and log capture"]
    B -->|Earlier stop| E["Find last completed stage"]
    B -->|Explicit COMMIT| F{"Bound observations and caller result agree?"}
    F -->|No| G["Reconcile saved evidence"]
    F -->|Yes| H{"Corroborated harness verdict?"}
    H -->|PASS| I["Retain result"]
    H -->|FAIL| J["Review product failure"]
    H -->|Uncertain| G
```

This decision diagram assumes consistent stage information. A contradictory
receipt goes to review. [The compiled graph](workflow.md) shows the actual
LangGraph nodes and conditional edges. Preview either Markdown file in VS Code
with **Ctrl+Shift+V**. To regenerate locally use
`python triage.py --diagram --out preview.md` with an unused filename.

| Try this input | Triage outcome | Recommended follow-up |
| --- | --- | --- |
| [pass](examples/pass.json) | PASS | Retain the corroborated result |
| [fail](examples/fail.json) | FAIL | Investigate the observed native failure |
| [approval](examples/approval.json) | LAUNCH_BLOCKED | Check missing approval |
| [launch](examples/launch.json) | LAUNCH_BLOCKED | Check launch conditions |
| [setup](examples/setup.json) | SETUP_BLOCKED | Inspect setup or capture before the check |
| [unreached](examples/unreached.json) | INCONCLUSIVE | Locate the last completed stage |
| [interrupted](examples/interrupted.json) | INCONCLUSIVE | Reconcile missing observations without rerunning |

## Why the interrupted example stays unresolved

```mermaid
sequenceDiagram
    participant H as Saved receipt
    participant R as Reader
    participant G as Graph
    H->>R: Select COMMIT attempt A
    H->>R: COMMIT_STARTED for A
    H->>R: COMMIT_FINISHED for B
    Note over R: Ignore B even if the request ID matches
    R->>G: A lacks a matching finish
    G-->>H: Report INCONCLUSIVE, no retry
```

## Input boundary and decision rules

[Evidence rules](evidence.py) are ordinary Python. [LangGraph](triage.py)
routes the result to a specific review action and returns a compact report.
This is a proposed **summary format 1** for the example, separate from UDDL
event versions. Supply a UTF-8 JSON object up to 2 MiB. A trusted harness or
a reviewed adapter must establish the verdict, case identity, collection
completeness and source integrity before a summary can represent a real run.
This tool does not parse arbitrary raw JSONL, authenticate logs or replace QA.

- `format` is 1. `stage` is one of `APPROVAL_BLOCKED`, `LAUNCH_BLOCKED`,
  `SETUP_STOPPED`, `CHECK_NOT_REACHED` or `COMMIT_REACHED`. The first four
  expect `verdict: "NOT_RUN"` and no caller result. Missing evidence alone
  never proves a block.
- `verdict` is the harness observation (PASS, FAIL, INCONCLUSIVE or NOT_RUN).
  At COMMIT, supply the selected `attempt_id`, the durable `request_id` when
  established, and the directly observed caller `native_extended` code or null.
  IDs are canonical lowercase nonzero UUIDs. One request can span attempts.
- `events` is an array of **projections** of already validated events. See
  [the complete example](examples/pass.json) for the fields used here and
  [UDDL event contract sections 4–6](../../docs/architecture/UDDL_EVENT_LOG_CONTRACT.md#4-event-record-schema)
  for the full wire requirements. Example objects omit unrelated wire fields.
  The reader handles the shared explicit COMMIT fields in versions 2, 3 and 4.
  Use a single version per pair. Unsupported versions cannot corroborate a verdict.
- Only the selected attempt's observed SQLite fork boundaries count. A
  missing attempt ID on a COMMIT record invalidates the summary. Ignore
  other attempts and background events. Check request identity where present,
  match writer and connection, and compare numeric writer sequences rather
  than timestamps or file order. Deduplicate identical projected records by
  `record_id`. Conflicts, ambiguous pairs and a matching
  `COMMIT_RETURN_OVERRIDDEN` require reconciliation.
- `COMMIT_FINISHED` records a decision. Corroboration also requires a matching
  caller return. For this mutation example, PASS requires harness PASS,
  success (0 or 101), COMPLETED, COMPLETE, a matching request on the finish,
  and equal positive required, durable and acknowledged counts. Counts are
  decimal strings. Their equality alone cannot prove complete manifest coverage.
- FAIL requires harness FAIL, a matching native error and a recognized failure
  reason. A cancellation, uncertain publication, missing return or unknown
  cause stays inconclusive. These rules deliberately cover only this example's
  COMMIT check. Other assertions require separate evidence and review.

## Review before adoption

The included tests exercise the CLI against synthetic summaries, verify the
diagram and cover misleading or incomplete evidence. They do not establish
conformance to a private or live harness. Have the harness owner and independent
QA check the mapping against qualified saved runs before operational use.
Never publish private logs, receipts, identifiers or benchmark details here.

See also the [LangGraph Graph API](https://docs.langchain.com/oss/python/langgraph/graph-api)
and [local Mermaid generation](https://docs.langchain.com/oss/python/langgraph/graph-api-visualize).
