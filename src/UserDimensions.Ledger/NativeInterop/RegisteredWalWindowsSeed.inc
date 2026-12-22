/* Win64 component only. No registered writer gate or public entry point.
** Include after sqlite3.c and RegisteredWalWindowsFile.inc. The sole future
** caller must use the original service-owned EmptyMainPin under its verified
** stage owner, pinned namespace and exclusive replacement lease. Never accept
** a handle from a client. This routine establishes no such authority. */
#if !defined(UDDL_WINDOWS_SEED_COMPONENT) || !defined(_WIN64) || \
    !defined(SQLITE_ENABLE_UDDL_STEP2A) || !defined(SQLITE_ENABLE_UDDL_NATIVE) || \
    defined(UDDL_WAL_TARGET_WRITER) || defined(UDDL_WAL_TARGET_READER)
# error "Compile-only registered stage component required"
#endif

/* Borrow the already validated GENERIC_READ|GENERIC_WRITE pin for this call.
** ReOpenFile addresses the same file object without resolving a pathname a
** second time. It gives SQLite its own synchronous file pointer. There is
** no creation disposition, inheritable handle or read-only retry. */
static int uddlWinReopenEmptyStage(HANDLE pin,HANDLE *out,UddlWinFileFacts *pinFacts){
  UddlWinFileFacts before,opened,after;
  HANDLE file;
  if( out ) *out=INVALID_HANDLE_VALUE;
  if( pinFacts ) ZeroMemory(pinFacts,sizeof(*pinFacts));
  if( !out || !pinFacts ) return SQLITE_MISUSE;
  if( !uddlWinObserveFile(pin,&before) || !uddlWinWalFileFactsUsable(&before)
   || before.length!=0 ) return SQLITE_CANTOPEN;
  file=ReOpenFile(pin,GENERIC_READ|GENERIC_WRITE,
                  FILE_SHARE_READ|FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT);
  if( file==INVALID_HANDLE_VALUE ) return SQLITE_CANTOPEN;
  if( !uddlWinObserveFile(file,&opened) || !uddlWinWalFileFactsUsable(&opened)
   || opened.length!=0 || !uddlWinSameObject(&before,&opened)
   || !uddlWinObserveFile(pin,&after) || !uddlWinWalFileFactsUsable(&after)
   || after.length!=0 || !uddlWinSameObject(&before,&after) ){
    return osCloseHandle(file) ? SQLITE_CANTOPEN : SQLITE_IOERR_CLOSE;
  }
  /* Transfer exactly once into a future authorized winOpen. On any
  ** intervening failure the recipient owns and must close this handle.
  ** The borrowed pin always remains the managed caller's responsibility. */
  *pinFacts=before;
  *out=file;
  return SQLITE_OK;
}
