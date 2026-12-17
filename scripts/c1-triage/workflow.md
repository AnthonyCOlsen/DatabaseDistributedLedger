```mermaid
---
config:
  flowchart:
    curve: linear
---
graph TD;
	__start__([<p>__start__</p>]):::first
	evaluate(evaluate)
	record_success(record_success)
	inspect_failure(inspect_failure)
	check_launch(check_launch)
	check_setup(check_setup)
	reconcile(reconcile)
	__end__([<p>__end__</p>]):::last
	__start__ --> evaluate;
	evaluate -. &nbsp;LAUNCH_BLOCKED&nbsp; .-> check_launch;
	evaluate -. &nbsp;SETUP_BLOCKED&nbsp; .-> check_setup;
	evaluate -. &nbsp;FAIL&nbsp; .-> inspect_failure;
	evaluate -. &nbsp;INCONCLUSIVE&nbsp; .-> reconcile;
	evaluate -. &nbsp;PASS&nbsp; .-> record_success;
	check_launch --> __end__;
	check_setup --> __end__;
	inspect_failure --> __end__;
	reconcile --> __end__;
	record_success --> __end__;
	classDef default fill:#f2f0ff,line-height:1.2
	classDef first fill-opacity:0
	classDef last fill:#bfb6fc
```
