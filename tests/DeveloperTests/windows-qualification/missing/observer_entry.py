"""Missing-image observer. No grant or service control here."""
import asyncio
from contextlib import redirect_stdout
import io
import re
import sys
from pathlib import Path


PHASES = frozenset((
    "ADMISSION VERIFIER LEASE JOB PROBE_PIN OWNER REGISTRY RESERVE BINDINGS CLIENTS "
    "CLIENT_PROVISION MODULE_SERVICE LOG_SERVICE OPEN_WRITER MODULE_WRITER LOG_WRITER "
    "BASE_COMMIT OPEN_READER MODULE_READER LOG_READER APPEND_REPLAY REOPEN MCP POST_MCP "
    "CLIENT_CLOSE BASELINE REPLAY_LOOKUP REPLAY_STATE REPLAY_GENERATION FINAL_CHECKPOINT "
    "BATCH_COUNT FINAL_BINDINGS FINAL_HISTORY SPOOL RESULT_ENCODE RESULT_EXCLUSIVE "
    "PRE_STOP LIVE_GROUP UNKNOWN "
).split())
WRITER = frozenset((
    "LAUNCH CLOCK_READ CLOCK_CHECK FIRST_RESPONSE PROJECTOR_UNAVAILABLE RECONSTRUCT_STATUS "
    "REOPEN_RESPONSE OPEN_CHECK INITIAL_STATUS CLIENT_EXIT DLL_LOAD DLL_PATH PATH_ENCODING "
    "QPC ARGUMENTS STATUS_REPLY PROJECTION_FAILED "
).split())
APPEND = frozenset((
    "READER_WINDOW INITIAL_LAYOUT APPEND_COMMIT APPEND_HISTORY APPEND_EFFECTS "
    "APPEND_STATUS APPEND_CHECKPOINT SNAPSHOTS COMMIT_LAYOUT REPLAY_REQUEST REPLAY_ACK "
    "RETIRE REPLAY_STATUS REPLAY_CHECKPOINT FRESH_READ REPLAY_LAYOUT REPLAY_HISTORY "
).split())
REASONS = frozenset((
    "TIMEOUT CLIENT_PIPE IO FORMAT CLIENT_SIGNAL MANAGEMENT TARGET PROJECTION_FAILED "
    "REPLAY_FAILED SIBLINGS REDIRECTION FILE_KIND IDENTITY STAGING JOURNAL COMPANIONS "
    "PRIOR_HISTORY EFFECT_COUNT PAYLOAD EVENT_KIND ASSERTION OTHER "
).split())

CHECKPOINT_DETAIL = re.compile(
    r"CHECKPOINT (?:MISSING|NULL|STRING|INTEGER|BOOLEAN|ARRAY|OBJECT|FLOAT|OTHER) KEYS (?:MATCH|DIFFER|NA) "
    r"ID (?:MISSING|NULL|(?:STRING|INTEGER|BOOLEAN|ARRAY|OBJECT|FLOAT|OTHER)_(?:MATCH|DIFFER|TYPE)) GENERATION (?:MISSING|NULL|(?:STRING|INTEGER|BOOLEAN|ARRAY|OBJECT|FLOAT|OTHER)_(?:MATCH|DIFFER|TYPE)) "
    r"HISTORY_REVISION (?:MISSING|NULL|(?:STRING|INTEGER|BOOLEAN|ARRAY|OBJECT|FLOAT|OTHER)_(?:MATCH|DIFFER|TYPE)) APPLIED_EVENT_COUNT (?:MISSING|NULL|(?:STRING|INTEGER|BOOLEAN|ARRAY|OBJECT|FLOAT|OTHER)_(?:MATCH|DIFFER|TYPE)) "
    r"STATE (?:READY|REBUILDING|RECONCILING|FAILED|NOT_INSTALLED|UNAVAILABLE|NULL|MISSING|OTHER) GATE (?:REPLAY_IN_PROGRESS|RECOVERY_REQUIRED|RECONSTRUCTION_REQUIRED|REPLAY_FAILED|NOT_INSTALLED|PROJECTOR_UNAVAILABLE|NULL|MISSING|OTHER) "
    r"PROJECTOR (?:AVAILABLE|OWNERSHIP_UNRESOLVED|APPLICATION_OFFLINE|CONNECTION_UNAVAILABLE|UNKNOWN|NULL|MISSING|OTHER) "
    r"LAST_GENERATION (?:MISSING|NULL|(?:STRING|INTEGER|BOOLEAN|ARRAY|OBJECT|FLOAT|OTHER)_(?:MATCH|DIFFER|TYPE)) CURRENT_GENERATION (?:MISSING|NULL|STRING|INTEGER|BOOLEAN|ARRAY|OBJECT|FLOAT|OTHER) CURRENT_COUNT (?:MISSING|NULL|STRING|INTEGER|BOOLEAN|ARRAY|OBJECT|FLOAT|OTHER)"
)

# Only fixed categories leave this process. Do not stringify errors or dump frames.
def incomplete(observer, error):
    try:
        from binding import Hold
        stage = observer.PHASE
        if type(stage) is str and stage == "STOP1":
            return "HOLD INCOMPLETE", 1  # Later lifecycle holds keep the original protocol.
        if type(stage) is not str or stage not in PHASES:
            stage = "UNKNOWN"
        reason = observer.append_reason(error)
        if type(reason) is not str or reason not in REASONS:
            reason = "OTHER"
        detail = "NONE"
        if stage in ("OPEN_WRITER", "APPEND_REPLAY"):
            value, allowed = ((observer.controller.writer_stage, WRITER) if stage == "OPEN_WRITER"
                              else (observer.controller.append_stage, APPEND))
            detail = value if type(value) is str and value in allowed else "UNKNOWN"
        elif type(error) is Hold and len(error.args) == 1 and type(error.args[0]) is str:
            reason = "PREDICATE"
            detail = {
                "unknown mapped companion": "MAPPED_NAMES",
                "foreign sibling": "MAIN_NAMES",
                "unbound live group": "LIVE_IDS",
                "unexpected member": "UNEXPECTED_MEMBER",
                "not a missing leaf": "MISSING_LEAF",
                "changed deployment": "DEPLOYMENT",
                "wrong receipt configuration": "CONFIGURATION",
                "wrong retained installation": "REGISTRATION",
                "preflight drift": "INITIAL_PINS",
            }.get(error.args[0], "UNKNOWN")
        label = f"HOLD INCOMPLETE {stage} {detail} {reason}"
        if label == "HOLD INCOMPLETE FINAL_CHECKPOINT UNKNOWN PREDICATE" and error.args == ("baseline changed",):
            value = getattr(error, "checkpoint_detail", None)
            if type(value) is str and len(value) <= 400 and CHECKPOINT_DETAIL.fullmatch(value):
                return label + " " + value, 1
        return label, 1
    except Exception:
        return "HOLD INCOMPLETE", 1


def session(observer, root, channel):
    from whole_parent import observe, RetainedPair, ProjectorUnavailable, EarlierEpisode, PresentBeforeOpen
    try:
        with redirect_stdout(io.StringIO()):
            asyncio.run(observe(observer,root,channel))
        return "COMPARED",0
    except RetainedPair:
        return "HOLD COMPANIONS_RETAINED",1
    except ProjectorUnavailable:
        return "HOLD PROJECTOR_UNAVAILABLE",1
    except PresentBeforeOpen:
        return "HOLD PRESENT_BEFORE_OPEN",1
    except EarlierEpisode:
        return "HOLD ACTIVITY_BEFORE_OPEN",1
    except Exception as error:
        return incomplete(observer, error)


if __name__=="__main__":
    import os
    if (sys.platform != "win32" or len(sys.argv) != 2 or
            os.environ.get("MISSING_FIXTURE_OWNER") != sys.argv[1] or
            os.environ.get("UDDL_TEST_RELEASE") != "REVIEWED_LOCAL_SERVICE_ONCE"):
        raise SystemExit("INACTIVE")
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import runner
    label,rc = session(runner,Path(sys.argv[1]),sys.stdout)
    print(label,flush=True)
    raise SystemExit(rc)
