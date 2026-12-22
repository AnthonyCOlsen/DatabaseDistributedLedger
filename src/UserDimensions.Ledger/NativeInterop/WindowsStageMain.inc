/* Private Windows stage-only continuation. No production dispatch.
** Only the service's existing EnterWriter(...,false) scope may call this.
** This entry neither authorizes a VFS open nor substitutes another library.
** No registration, exported API, routing hook or current package change. */
#if !defined(UDDL_WIN_OWNER_COMPONENT) || !defined(_M_X64) || !SQLITE_THREADSAFE \
 || !defined(SQLITE_ENABLE_UDDL_STEP2A) || !defined(SQLITE_ENABLE_UDDL_NATIVE) \
 || defined(UDDL_WAL_TARGET_WRITER) || defined(UDDL_WAL_TARGET_READER) \
 || defined(UDDL_WAL_PROJECTOR) || defined(UDDL_WAL_READER)
# error "Isolated Windows stage writer component only"
#endif
#include "RegisteredWalWindowsFile.inc"

#include "RegisteredWinImageNames.inc"
typedef struct UddlStageRoute {
  const char *registeredMain,*supportRoot,*leaf,*stem,*wal,*shm,*journal;
} UddlStageRoute;
typedef char UddlRouteSize[sizeof(UddlStageRoute)==7*sizeof(void*) ? 1 : -1];
/* Single fresh private replay stage. No lookup, ACL decision, role switch,
** adoption of an existing name, or independent grant of access. */
typedef struct UddlStageSlot {
  winFile *file;
  HANDLE handle;
  UddlWinFileFacts facts;
  int opened,closed;
} UddlStageSlot;

#ifdef UDDL_WIN_ISSUED_STAGE_COMPONENT
typedef struct UddlRemoval {
  HANDLE anchor,disposition;
  int attempted,removed;
} UddlRemoval;
#endif
struct UddlStageFiles {
#ifdef UDDL_WIN_REGISTERED_WAL
  /* Set only by the private projector, never by a pathname or open flag.
  ** Paired restart pins are independently held during acquisition. */
  int live,reopen;
  UddlWinFileFacts priorWal,priorShm;
#endif
#ifdef UDDL_WIN_ISSUED_STAGE_COMPONENT
  UddlRemoval journalRemoval,walRemoval,shmRemoval;
  int deletion;
#endif
  UddlWinImageView view;
  UddlStageSlot journal,wal;
  UddlWinShmLife life;
  UddlWinShmTrace shm;
  UddlWinShmPin pin;
  UddlWinFileFacts original;
  sqlite3_vfs *vfs;
  HANDLE mapping,locking,refused;
  int operation;
  char *scratch;
  size_t cap;
};

typedef struct UddlStageKey { GUID instance, replay, generation; } UddlStageKey;
typedef char UddlStageKeySize[sizeof(UddlStageKey)==48 ? 1 : -1];
typedef struct UddlStageMain {
  UddlStageKey key;
  HANDLE pin;                     /* borrowed, managed owner retains it */
  UddlWinFileFacts original;
  sqlite3_vfs *vfs;
  sqlite3 *db;                    /* never escapes to a caller */
  Btree *tree;
  char *path;
  UddlMainTrace trace;
  UddlStageFiles files;
} UddlStageMain;

/* Identity check inside the original writer. Neither transaction state
** nor a matched handle can create a writer role. */
static int uddlVerifyStageMain(UddlStageMain *s){
  sqlite3 *db=s->db;
  Pager *pager;
  winFile *file;
  UddlWinFileFacts actual,again;
  int rc=SQLITE_CANTOPEN;
  if( !db || !db->mutex ) return rc;
  sqlite3_mutex_enter(db->mutex);
  if( db->publicationManaged || db->pVfs!=s->vfs || db->nDb!=2 ||
      !db->aDb || !(s->tree=db->aDb[0].pBt) ) goto done;
  sqlite3BtreeEnter(s->tree);
  pager=sqlite3BtreePager(s->tree);
  file=(winFile*)sqlite3PagerFile(pager);
  if( file && s->trace.opened && !s->trace.closed && !s->trace.uncertain &&
      s->trace.slot==file && file->pMethod==&winIoMethod &&
      s->trace.handle==file->h && !file->pShm &&
      file->pVfs==s->vfs && sqlite3PagerVfs(pager)==s->vfs &&
      !(file->ctrlFlags & WINFILE_RDONLY) && !sqlite3BtreeIsReadonly(s->tree) &&
      file->zPath && !strcmp(file->zPath,s->path) &&
      pager->zFilename && !strcmp(pager->zFilename,s->path) &&
      uddlWinObserveFile(file->h,&actual) && uddlWinWalFileFactsUsable(&actual) &&
      actual.length==s->original.length && uddlWinSameObject(&s->original,&actual) &&
      uddlWinObserveFile(s->pin,&again) && uddlWinWalFileFactsUsable(&again) &&
      again.length==s->original.length && uddlWinSameObject(&s->original,&again) )
    rc=SQLITE_OK;
  sqlite3BtreeLeave(s->tree);
done:
  sqlite3_mutex_leave(db->mutex);
  return rc;
}

#ifdef UDDL_WIN_ISSUED_STAGE_COMPONENT
static int uddlAnchor(UddlRemoval*,HANDLE);
#endif
#include "WindowsStageFiles.inc"
#ifdef UDDL_WIN_ISSUED_STAGE_COMPONENT
#include "WindowsStageRoute.inc"
#endif
#include "WindowsStageSession.inc"

/* Dedicated role, never given a caller-owned db or a choice of VFS.
** Exported only by the separate private registered projector.
** A nonzero held pointer is only an unresolved custody receipt. */
#ifdef UDDL_WIN_REGISTERED_WAL
__declspec(dllexport)
#endif
int __cdecl uddlWinStageSessionCycle(HANDLE pin,const char *activeMain,
  const UddlStageKey *key,const UddlStageRoute *route,UddlApplyStage apply,
  UddlStageMain **held,int *closeCode){
  UddlStageMain *s;
  int rc=SQLITE_CANTOPEN,sessionStarted=0;
  sqlite3_vfs *vfs;
  if( !held || !closeCode ) return SQLITE_MISUSE;
  *held=0;
  *closeCode=SQLITE_OK;
  if( !route || !apply || !key || !activeMain || !*activeMain || uddlMainTrace ) return rc;
  vfs=sqlite3_vfs_find(0);
  if( !vfs || vfs->pAppData!=&winAppData || winAppData.bNoLock ||
      vfs->xOpen!=winOpen || vfs->xAccess!=winAccess ||
      vfs->xDelete!=winDelete || vfs->szOsFile!=(int)sizeof(winFile) ) return rc;
  s=(UddlStageMain*)sqlite3MallocZero(sizeof(*s));
  if( !s ) return SQLITE_NOMEM;
  s->key=*key;
  s->pin=pin;
  s->vfs=vfs;
  s->path=sqlite3_mprintf("%s",activeMain);
  if( !s->path ){ rc=SQLITE_NOMEM; goto finish; }
  if( !uddlWinObserveFile(pin,&s->original) ||
      !uddlWinWalFileFactsUsable(&s->original) || s->original.length!=0 )
    goto finish;
  rc=uddlBindStageFiles(s,route);
  if( rc!=SQLITE_OK ) goto finish;
  uddlMainTrace=&s->trace;
  rc=sqlite3_open_v2(s->path,&s->db,SQLITE_OPEN_READWRITE |
     SQLITE_OPEN_PRIVATECACHE | SQLITE_OPEN_FULLMUTEX |
     SQLITE_OPEN_NOFOLLOW | SQLITE_OPEN_EXRESCODE,0);
#ifdef UDDL_WIN_ISSUED_STAGE_COMPONENT
  s->trace.filename=0;
  if( rc==SQLITE_OK && s->trace.opening!=s->db ) rc=SQLITE_CANTOPEN;
#endif
  if( rc==SQLITE_OK ) rc=uddlVerifyStageMain(s);
  if( rc==SQLITE_OK ){
    sessionStarted=1;
    rc=uddlStageContinue(s,route,apply);
  }
  if( s->db ){
#ifdef UDDL_WIN_ISSUED_STAGE_COMPONENT
    s->trace.drained=sessionStarted && rc==SQLITE_OK;
#endif
    /* The callback succeeds only after the original explicit drain. */
    *closeCode=sessionStarted ? uddlCloseWalSession(s->db,rc==SQLITE_OK)
                              : sqlite3_close(s->db);
    if( *closeCode==SQLITE_OK ){
      s->tree=0;
      s->db=0;
    }
  }
  uddlMainTrace=0;
  if( rc==SQLITE_OK && s->files.operation ) rc=s->files.operation;
  if( rc==SQLITE_OK && s->files.shm.operationRc ) rc=s->files.shm.operationRc;
  if( uddlStageClosure(&s->trace) ){
    if( *closeCode==SQLITE_OK ) *closeCode=SQLITE_IOERR_CLOSE;
  }
#ifdef UDDL_WIN_ISSUED_STAGE_COMPONENT
  /* WAL close and SHM purge can both discard the result of removal.
  ** Keep the original owner even if all handles were closed successfully. */
  if( uddlIssuedRemaining(s) ){
    if( rc==SQLITE_OK ) rc=s->files.deletion;
    *held=s;
    return rc;
  }
#endif
  if( *closeCode!=SQLITE_OK ){
    *held=s;
    return rc;
  }
finish:
  uddlFreeStageFiles(&s->files);
  sqlite3_free(s->path);
  sqlite3_free(s);
  return rc;
}
