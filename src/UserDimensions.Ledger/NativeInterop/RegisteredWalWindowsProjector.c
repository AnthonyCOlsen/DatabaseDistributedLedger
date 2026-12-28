/* Private Win64 Ledger projector. This translation unit is distinct from
** the public reader and is not selected by a shipping package. */
#if !defined(_M_X64) || !defined(UDDL_WIN_REGISTERED_WAL)
# error "Use the private x64 registered WAL projector build"
#endif
#define UDDL_WIN_OWNER_COMPONENT 1
#define UDDL_WIN_STAGE_INGRESS_COMPONENT 1
#define UDDL_WIN_STEM_COMPONENT_CHECK 1
#define UDDL_WIN_ISSUED_STAGE_COMPONENT 1
#define UDDL_WIN_SHM_COMPONENT_CHECK 1
#include "sqlite3.c"
#include "WindowsStageMain.inc"

/* The admission owner retains this exact connection across appends. TLS
** is installed only during one synchronous call. No thread affinity across
** requests, public open flags, caller paths or credential decisions. */
typedef struct UddlWinLive {
  UddlStageMain main;
  volatile LONG busy;
  int poisoned;
} UddlWinLive;
typedef int (__cdecl *UddlLiveAction)(sqlite3*);

static int uddlLiveHealthy(UddlStageMain *s){
  return s->db && s->files.live && s->trace.opening==s->db &&
         !s->trace.uncertain && !s->trace.closed && !s->files.operation &&
         !s->files.shm.operationRc && !s->files.shm.observeRc &&
         !s->files.shm.cleanupRc && !s->files.deletion;
}

/* The managed issuer separately observes the registered names and the
** authenticated installation. Verify their binding to the real pager
** handles before copying any page. No digest of the main file substitutes
** for this snapshot while a WAL exists. */
__declspec(dllexport) int __cdecl uddlWinLivePages(
  UddlWinLive *owner, sqlite3 *db, int preview, const char *mainId,
  const char *walId, const char *shmId, void **pages, sqlite3_int64 *size
){
  UddlStageMain *s;
  UddlStageFiles *f;
  UddlWinWalFileFacts now;
  Pager *p;
  int rc=SQLITE_CANTOPEN;
  if( !pages || !size ) return SQLITE_MISUSE;
  *pages=0; *size=0;
  if( !owner || (preview!=0 && preview!=1) ) return SQLITE_MISUSE;
  s=&owner->main;
  f=&s->files;
  if( uddlMainTrace!=&s->trace || !uddlLiveHealthy(s) || db!=s->db ) return rc;
  sqlite3_mutex_enter(db->mutex);
  if( db->nDb!=2 || !db->aDb || db->aDb[0].pBt!=s->tree ||
      db->pVfs!=s->vfs || db->publicationManaged || db->autoCommit ) goto leave;
  sqlite3BtreeEnter(s->tree);
  p=sqlite3BtreePager(s->tree);
  if( sqlite3BtreeTxnState(s->tree)==SQLITE_TXN_NONE ||
      (preview && sqlite3BtreeTxnState(s->tree)!=SQLITE_TXN_WRITE) ||
      !uddlIssuedPager(p) || !uddlStageHeld(&s->trace,p) ||
      !uddlWinObserveWriterPager(p,&now) ||
      !uddlStageFile(&s->original,&now.mainFile,s->trace.handle,mainId) ||
      !uddlStageFile(&f->wal.facts,&now.walFile,f->wal.handle,walId) ||
      !uddlStageFile(&f->pin.file,&now.shmFile,f->mapping,shmId) ||
      !p->zFilename || strcmp(p->zFilename,s->path) ||
      !f->wal.file->zPath || strcmp(f->wal.file->zPath,f->view.wal) ||
      uddlWinMatchesCompanion(&f->view,s->trace.slot,UDDL_WIN_LIVE,
                              UDDL_IMAGE_WAL,p->zWal,f->scratch,f->cap) ||
      uddlWinMatchesCompanion(&f->view,s->trace.slot,UDDL_WIN_LIVE,
                              UDDL_IMAGE_JOURNAL,p->zJournal,f->scratch,f->cap) ||
      uddlWinMatchesCompanion(&f->view,s->trace.slot,UDDL_WIN_LIVE,
        UDDL_IMAGE_SHM,s->trace.slot->pShm->pShmNode->zFilename,f->scratch,f->cap)
  ) goto done;
  rc=uddlCopyWalPages(s->tree,p,preview,pages,size);
done:
  sqlite3BtreeLeave(s->tree);
leave:
  sqlite3_mutex_leave(db->mutex);
  return rc;
}

/* Only an explicit checkpoint under the exclusive replacement fence can
** authorize last-close deletion. A normal shutdown preserves the pair.
** In either mode SQLite's return code alone cannot prove handle release. */
__declspec(dllexport) int __cdecl uddlWinLiveClose(UddlWinLive *owner,int drained){
  UddlStageMain *s;
  UddlStageFiles *f;
  int rc=SQLITE_OK;
  if( !owner || uddlMainTrace || (drained!=0 && drained!=1) ||
      InterlockedCompareExchange(&owner->busy,1,0) ) return SQLITE_MISUSE;
  s=&owner->main;
  f=&s->files;
  if( drained && (owner->poisoned || !uddlLiveHealthy(s) ||
                  !sqlite3_get_autocommit(s->db)) ) return SQLITE_IOERR_CLOSE;
  s->trace.drained=drained;
  uddlMainTrace=&s->trace;
  if( s->db ) rc=uddlCloseWalSession(s->db,drained);
  if( rc==SQLITE_OK ) s->db=0;
  if( rc==SQLITE_OK ) rc=uddlStageClosure(&s->trace);
  if( rc==SQLITE_OK && drained ) rc=uddlIssuedRemaining(s);
  if( rc==SQLITE_OK && !drained ){
    if( f->deletion || f->walRemoval.attempted || f->shmRemoval.attempted ||
        (f->walRemoval.anchor && !uddlReleaseRemovalHandle(&f->walRemoval.anchor)) ||
        (f->shmRemoval.anchor && !uddlReleaseRemovalHandle(&f->shmRemoval.anchor)) )
      rc=SQLITE_IOERR_CLOSE;
  }
  uddlMainTrace=0;
  if( rc==SQLITE_OK ){
    uddlFreeStageFiles(f);
    sqlite3_free(s->path);
    sqlite3_free(owner);
  }
  return rc;
}

__declspec(dllexport) int __cdecl uddlWinLiveOpen(
  HANDLE mainPin,HANDLE walPin,HANDLE shmPin,const UddlStageKey *key,
  const UddlStageRoute *route,UddlWinLive **out
){
  UddlWinLive *owner;
  UddlStageMain *s;
  sqlite3_vfs *vfs;
  int rc;
  if( !out ) return SQLITE_MISUSE;
  *out=0;
  if( uddlMainTrace || !key || !route || !route->registeredMain || route->leaf ||
      (!!walPin!=!!shmPin) ) return SQLITE_CANTOPEN;
  vfs=sqlite3_vfs_find(0);
  if( !vfs || vfs->pAppData!=&winAppData || winAppData.bNoLock ||
      vfs->xOpen!=winOpen || vfs->xAccess!=winAccess || vfs->xDelete!=winDelete ||
      vfs->szOsFile!=(int)sizeof(winFile) ) return SQLITE_CANTOPEN;
  owner=(UddlWinLive*)sqlite3MallocZero(sizeof(*owner));
  if( !owner ) return SQLITE_NOMEM;
  /* From here the managed lifetime must call close even on ordinary error. */
  *out=owner;
  s=&owner->main;
  s->trace.files=&s->files;
  s->vfs=vfs;
  s->key=*key;
  s->files.live=1;
  s->path=sqlite3_mprintf("%s",route->registeredMain);
  if( !s->path ) return SQLITE_NOMEM;
  if( !sqlite3UddlStoredMainName(mainPin) || !uddlWinObserveFile(mainPin,&s->original) ||
      !uddlWinWalFileFactsUsable(&s->original) ||
      s->original.length<100 || s->original.length>67108864 ) return SQLITE_CANTOPEN;
  if( walPin ){
    UddlWinWalFileFacts existing;
    if( !uddlWinObserveWalFiles(mainPin,walPin,shmPin,&existing) ||
        !uddlWinSameObject(&existing.mainFile,&s->original) ) return SQLITE_CANTOPEN;
    s->files.priorWal=existing.walFile;
    s->files.priorShm=existing.shmFile;
    s->files.reopen=1;
  }
  rc=uddlBindStageFiles(s,route);
  if( rc!=SQLITE_OK ) return rc;
  if( !uddlIssuedAbsent(s->files.view.journal) ||
      (!walPin && (!uddlIssuedAbsent(s->files.view.wal) ||
                   !uddlIssuedAbsent(s->files.view.shm))) ) return SQLITE_CANTOPEN;
  uddlMainTrace=&s->trace;
  rc=sqlite3_open_v2(s->path,&s->db,SQLITE_OPEN_READWRITE |
    SQLITE_OPEN_PRIVATECACHE | SQLITE_OPEN_FULLMUTEX |
    SQLITE_OPEN_NOFOLLOW | SQLITE_OPEN_EXRESCODE,0);
  s->trace.filename=0;
  if( rc==SQLITE_OK && s->trace.opening!=s->db ) rc=SQLITE_CANTOPEN;
  /* The managed SafeFileHandle remains pinned for this call only. The
  ** pager owns its own handle after the independent comparison. */
  if( rc==SQLITE_OK ){
    s->pin=mainPin;
    rc=uddlVerifyStageMain(s);
    s->pin=0;
  }
  if( rc==SQLITE_OK ) rc=uddlConfigureWalSession(s->db,0);
  if( rc==SQLITE_OK && (!uddlLiveHealthy(s) || !s->files.mapping ||
      !s->files.wal.opened || sqlite3_db_readonly(s->db,"main")!=0) ) rc=SQLITE_CANTOPEN;
  uddlMainTrace=0;
  owner->poisoned=(rc!=SQLITE_OK);
  return rc;
}

/* The serialized Ledger owner invokes only its own shared transaction code.
** Reentrancy, concurrent use and continued use after failure are refused. */
__declspec(dllexport) int __cdecl uddlWinLiveVisit(UddlWinLive *owner,UddlLiveAction action){
  UddlStageMain *s;
  int rc;
  if( !owner || !action || uddlMainTrace ||
      InterlockedCompareExchange(&owner->busy,1,0) ) return SQLITE_MISUSE;
  s=&owner->main;
  if( owner->poisoned || !uddlLiveHealthy(s) || !sqlite3_get_autocommit(s->db) ){
    rc=SQLITE_IOERR;
  }else{
    uddlMainTrace=&s->trace;
    rc=action(s->db);
    uddlMainTrace=0;
    if( rc==SQLITE_OK && (!uddlLiveHealthy(s) || !sqlite3_get_autocommit(s->db)) )
      rc=SQLITE_IOERR;
  }
  if( rc ) owner->poisoned=1;
  InterlockedExchange(&owner->busy,0);
  return rc;
}
