/* Disabled Win32 registered-reader SHM open candidate.
** Include after the Windows SQLite amalgamation, the common companion map
** and RegisteredWalWindowsFile.inc. A caller must retain an already-admitted,
** immutable target/generation and its authorized namespace + expected SHM
** identity. This helper neither establishes nor extends that authority.
*/
#ifndef UDDL_WINDOWS_REGISTERED_READER_SHM_OPEN_INC
#define UDDL_WINDOWS_REGISTERED_READER_SHM_OPEN_INC

static int uddlWinOpenRegisteredReaderShm(
  const sqlite3_vfs *authorizedVfs,
  const char *auxStem,
  const char *sqliteShmName,
  const UddlWinFileFacts *expectedShm,
  int *pReadonly,
  HANDLE *pOut
){
  UddlWinFileFacts observed;
  LPWSTR osName;
  char *mapped;
  size_t n;
  HANDLE h;
  DWORD err, flags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT;
  if( pOut ) *pOut = INVALID_HANDLE_VALUE;
  if( pReadonly ) *pReadonly = 1;
  if( !authorizedVfs || !auxStem || !auxStem[0] || !sqliteShmName ||
      !expectedShm || !uddlWinWalFileFactsUsable(expectedShm) ||
      !pReadonly || !pOut || authorizedVfs->mxPathname<5 )
    return SQLITE_CANTOPEN_BKPT;
  n = strlen(auxStem);
  if( n>(size_t)(authorizedVfs->mxPathname-4) || n>0x7fffffffU-5U )
    return SQLITE_CANTOPEN_BKPT;
  mapped = sqlite3_malloc64((sqlite3_uint64)n+5);
  if( !mapped ) return SQLITE_IOERR_NOMEM_BKPT;
  if( sqlite3UddlSidecarPath(auxStem,UDDL_IMAGE_SHM,mapped,n+5)!=SQLITE_OK ||
      strcmp(mapped,sqliteShmName) ){
    sqlite3_free(mapped);
    return SQLITE_CANTOPEN_BKPT;
  }
  osName = winConvertFromUtf8Filename(mapped);
  sqlite3_free(mapped);
  if( !osName ) return SQLITE_IOERR_NOMEM_BKPT;
#ifdef SQLITE_ENABLE_SETLK_TIMEOUT
  flags |= FILE_FLAG_OVERLAPPED;
#endif
  /* Same sharing contract as SQLite's winHandleOpen. Never create or open a
  ** writable file. Opening a leaf reparse point itself lets the identity/facts
  ** check reject it without following its target. The existing installer/VFS
  ** contract must independently validate and pin the containing namespace. */
  h = osCreateFileW(osName,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,
                    NULL,OPEN_EXISTING,flags,NULL);
  err = h==INVALID_HANDLE_VALUE ? osGetLastError() : ERROR_SUCCESS;
  sqlite3_free(osName);
  if( h==INVALID_HANDLE_VALUE )
    return winLogError(SQLITE_CANTOPEN_BKPT,err,"CreateFileW",sqliteShmName);
  if( !uddlWinObserveFile(h,&observed) ||
      !uddlWinWalFileFactsUsable(&observed) ||
      !uddlWinSameObject(&observed,expectedShm) ){
    if( !osCloseHandle(h) )
      return winLogError(SQLITE_IOERR_CLOSE,osGetLastError(),"CloseHandle",sqliteShmName);
    return SQLITE_CANTOPEN_BKPT;
  }
  *pOut = h;
  return SQLITE_OK;
}

#endif
