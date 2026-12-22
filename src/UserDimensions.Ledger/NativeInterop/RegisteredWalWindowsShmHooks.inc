/* Private per-connection observation only. No lookup, lock, I/O or grant.
** Include at the Win32 SHM type boundary. The separately verified owner
** would have to keep the trace, file, life, pin and exclusion live until
** the connection has detached and all final purge callbacks have returned.
** No runtime provider is installed here. A missing trace proves nothing. */
#if !defined(UDDL_WIN_SHM_COMPONENT_CHECK) || !defined(_WIN64) || \
    defined(UDDL_WAL_TARGET_READER) || defined(UDDL_WAL_TARGET_WRITER)
# error "Private Windows SHM compilation only"
#endif
#ifdef __cplusplus
# define UDDL_TRACE_FN static constexpr
#else
# define UDDL_TRACE_FN static
#endif
enum UddlWinShmEvent {
  UDDL_CLEAN_LOCK=1, UDDL_CLEAN_VIEW=2, UDDL_CLEAN_REGION=4,
  UDDL_CLEAN_FILE=8, UDDL_CLEAN_SECTION=16, UDDL_CLEAN_EARLY=32
};
typedef struct UddlWinShmTrace UddlWinShmTrace;
struct UddlWinShmTrace {
  const winFile *owner;
  UddlWinShmLife *life;
  const UddlWinShmPin *pin;
  UddlWinShmRef ref;
  int operationRc, observeRc, cleanupRc;
  unsigned seen, failed, missing, firstFailure;
  int firstIndex;
};

/* Record SQLite's original failure separately from both observation
** and OS cleanup errors. None of these functions set SQLite's rc. */
UDDL_TRACE_FN void uddlTraceOperation(UddlWinShmTrace *t,int rc){
  if( t && rc && !t->operationRc ) t->operationRc=rc;
}
UDDL_TRACE_FN void uddlTraceObserver(UddlWinShmTrace *t,int rc){
  if( t && rc && !t->observeRc ) t->observeRc=rc;
}
UDDL_TRACE_FN UddlWinShmTrace *uddlTraceFor(const winFile *file){
  UddlWinShmTrace *t=file->pUddlShm;
  if( t && (t->owner!=file || !t->life || !t->pin) ){
    uddlTraceObserver(t,SQLITE_MISUSE);
    return 0;
  }
  return t;
}

/* Invoke only for an actual OS call. Store bounded cumulative site masks
** and the first failed site/index even when an earlier hook was on hold. */
UDDL_TRACE_FN int uddlTraceResult(UddlWinShmTrace *t,unsigned site,int i,int ok){
  int rc=ok ? SQLITE_OK : SQLITE_IOERR_CLOSE;
  if( t ){
    t->seen |= site;
    if( !ok ){
      t->failed |= site;
      if( !t->cleanupRc ){
        t->cleanupRc=rc;
        t->firstFailure=site;
        t->firstIndex=i;
      }
    }
  }
  return rc;
}

/* A required but absent object means no OS outcome to report. */
UDDL_TRACE_FN void uddlTraceMissing(UddlWinShmTrace *t,unsigned site){
  if( t ){
    t->missing |= site;
    uddlTraceObserver(t,uddlWinShmHold(t->life,SQLITE_IOERR_CLOSE));
  }
}
UDDL_TRACE_FN int uddlTraceHandle(HANDLE h){
  return h && h!=INVALID_HANDLE_VALUE;
}

/* Do not attribute unrelated empty nodes encountered during the sweep.
** The expected node comes from the departing SQLite connection. */
UDDL_TRACE_FN UddlWinShmTrace *uddlTracePurge(UddlWinShmTrace *t,
                                              const winShmNode *departing,
                                              const winShmNode *swept){
  if( !t || !swept || swept!=departing ) return 0;
  if( t->life->node!=swept ){
    uddlTraceObserver(t,uddlWinShmHold(t->life,SQLITE_MISUSE));
    return 0;
  }
  return t;
}
#undef UDDL_TRACE_FN
