"""No live owner supplied. Single-job ordering and cleanup for independent review."""
import asyncio
from binding import require
from owned_image import seal, detached, PresentBeforeOpen
from recovery_session import host_again, exercise, drained


async def case(owner, runner, controller):
    """Only an external, reviewed controller can create an owner. Never re-enter."""
    owner.claim_case_once()
    failure = None
    try:
        async with asyncio.timeout_at(owner.work_deadline):
            # Ordinary six-row job up to clean stop and after grade; no unregister yet.
            old, status, verified, graded_image, spool, prior_ids = await owner.graded_baseline()
            checks = runner.checks
            require(old.phase == "baseline-drained" and old.pending_read is False,
                    "baseline not cleanly closed")
            frozen = await old.read(seal,old,checks,status,verified,graded_image)
            # Deliberately no capability here to alter any file. The fresh
            # owner must separately witness preservation before restart.
            await owner.preservation_barrier(frozen.original)
            await old.read(detached,old,checks,frozen)
            new = await owner.normal_restart_once()
            require(new.base == old.base and new.pid > 0 and new is not old, "foreign restart")
            try:
                await host_again(new,frozen,runner,spool)
                saved = await exercise(new,frozen,runner,controller,owner,
                                       owner.probe_digest,owner.probe_fileid)
            except PresentBeforeOpen:
                await owner.record_present_without_open()
                raise
            require(new.phase == "recovery-read-closed" and new.pending_read is False,
                    "incomplete child closure")
            verified_rows, writers = await owner.stop_and_drain_once(saved[3])
            replay = await new.read(drained,new,frozen,checks,controller.inventory,saved,
                                    verified_rows,prior_ids,writers,cleanup=True)
            boundary = await owner.reconcile_attribution(replay, saved)
            require(boundary == (replay, saved[0][0][1], "ABSENT_AT_OPEN"),
                    "unknown or earlier reconstruction")
    except BaseException as error:
        failure = error
        raise
    finally:
        # Same finite reserve on both paths. Preserve the first error on dual failure.
        try:
            async with asyncio.timeout_at(owner.cleanup_deadline):
                await owner.close_and_verify_removal_once()
        except BaseException as secondary:
            if failure is None:
                raise
            failure.add_note("Additional cleanup hold " + type(secondary).__name__)
    return {"observation":"six-row comparison complete", "replay_id":replay}
