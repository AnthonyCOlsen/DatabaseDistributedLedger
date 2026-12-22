/* Private Windows registered-reader candidate: include only after the full
** SQLite Windows amalgamation with the shared sqliteInt.h companion renderer
** and RegisteredWalWindowsFile.inc. Not wired to an installed runtime.
**
** Caller owns the already authorized reader lease, db/B-tree lifetime and
** mutexes. expected identity facts must come from the corresponding authorized
** generation's validated storage evidence, not from this routine or pathname
** inspection. The adapter only compares held objects; it does not grant access.
*/
#ifndef UDDL_WINDOWS_REGISTERED_READER_FACTS_INC
#define UDDL_WINDOWS_REGISTERED_READER_FACTS_INC

typedef struct UddlWinRegisteredReaderRoute UddlWinRegisteredReaderRoute;
struct UddlWinRegisteredReaderRoute {
  const char *mainPath;
  const char *auxStem;
  sqlite3_vfs *authorizedVfs;
  const UddlWinWalFileFacts *expected;
};

static BOOL uddlWinObserveRegisteredReader(
  Btree *pBt,
  const UddlWinRegisteredReaderRoute *route,
  UddlWinWalFileFacts *result
){
  Pager *pager;
  sqlite3_file *mainBase, *walBase;
  winFile *mainFile, *walFile;
  winShm *readerShm;
  winShmNode *shm;
  UddlWinWalFileFacts seen;
  UddlWinFileFacts locking;
  char *name;
  size_t cap, n;
  BOOL ok = FALSE;
  if( !result ) return FALSE;
  /* The previously accepted set is immutable for this call. Reject an aliased
  ** output without modifying it (it could be the accepted set itself). */
  if( route && result==route->expected ) return FALSE;
  ZeroMemory(result,sizeof(*result));
  if( !pBt || !route || !route->authorizedVfs || !route->expected ||
      !route->mainPath || !route->mainPath[0] ||
      !route->auxStem || !route->auxStem[0] ) return FALSE;
  assert( sqlite3_mutex_held(pBt->db->mutex) );
  assert( sqlite3BtreeHoldsMutex(pBt) );
  if( sqlite3BtreeTxnState(pBt)!=SQLITE_TXN_READ ) return FALSE;
  pager = sqlite3BtreePager(pBt);
  if( !pagerUseWal(pager) ) return FALSE;
  mainBase = sqlite3PagerFile(pager);
  walBase = sqlite3PagerJrnlFile(pager);
  if( !mainBase || !walBase || mainBase->pMethods!=&winIoMethod ||
      walBase->pMethods!=&winIoMethod ) return FALSE;
  mainFile = (winFile*)mainBase;
  walFile = (winFile*)walBase;
  if( mainFile->pVfs!=route->authorizedVfs || walFile->pVfs!=route->authorizedVfs ||
      !(mainFile->ctrlFlags&WINFILE_RDONLY) || !(walFile->ctrlFlags&WINFILE_RDONLY) ||
      !mainFile->zPath || !walFile->zPath || strcmp(mainFile->zPath,route->mainPath) ||
      !(readerShm=mainFile->pShm) || !(shm=readerShm->pShmNode) ) return FALSE;
  n = strlen(route->auxStem);
  if( n>(size_t)route->authorizedVfs->mxPathname ||
      n>0x7fffffffU-9U || route->authorizedVfs->mxPathname<9 ||
      n+8U>(size_t)route->authorizedVfs->mxPathname ) return FALSE;
  cap = n+9U;
  name = sqlite3_malloc64((sqlite3_uint64)cap);
  if( !name ) return FALSE;
  if( sqlite3UddlSidecarPath(route->auxStem,UDDL_IMAGE_WAL,name,cap)!=SQLITE_OK ||
      strcmp(walFile->zPath,name) ||
      sqlite3UddlSidecarPath(route->auxStem,UDDL_IMAGE_SHM,name,cap)!=SQLITE_OK ){
    sqlite3_free(name);
    return FALSE;
  }
  sqlite3_mutex_enter(shm->mutex);
  /* Use the backing file, not the mapping handle. Add no query/update to the
  ** filesystem namespace and do not borrow a writable SHM generation. */
  if( shm->isReadonly && !shm->isUnlocked && shm->zFilename &&
      strcmp(shm->zFilename,name)==0 &&
      uddlWinObserveWalFiles(mainFile->h,walFile->h,shm->hSharedShm,&seen) &&
      uddlWinSameObject(&seen.mainFile,&route->expected->mainFile) &&
      uddlWinSameObject(&seen.walFile,&route->expected->walFile) &&
      uddlWinSameObject(&seen.shmFile,&route->expected->shmFile) &&
      /* Ordinary local Win32 volumes can use a separate handle for byte
      ** locks. Its SQLite-recorded mode must be read-only, and the live
      ** handle must refer to the same physical SHM object as the mapping. */
      (shm->bUseSharedLockHandle ||
       (readerShm->bReadonly && readerShm->hShm!=shm->hSharedShm &&
        uddlWinObserveFile(readerShm->hShm,&locking) &&
        uddlWinWalFileFactsUsable(&locking) &&
        uddlWinSameObject(&locking,&seen.shmFile))) ){
    *result = seen;
    ok = TRUE;
  }
  sqlite3_mutex_leave(shm->mutex);
  sqlite3_free(name);
  return ok;
}

#endif
