"""Not used by installed qualification. No grant or service control here."""
import asyncio
from contextlib import redirect_stdout
import io
import sys
from pathlib import Path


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
    except Exception:
        return "HOLD INCOMPLETE",1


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
