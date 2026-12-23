/* Private Windows replay seed only. The synchronous owner installs the
** trace before open and keeps its pins and admission until cleanup. */
static int uddlIssuedActive(void){ return uddlMainTrace!=0; }

#define UDDL_STAGE_OPEN (SQLITE_OPEN_READWRITE | SQLITE_OPEN_PRIVATECACHE | \
                         SQLITE_OPEN_NOFOLLOW | SQLITE_OPEN_EXRESCODE)

static int uddlIssuedMain(sqlite3 *db,const char *raw,const char *parsed,
                          const char *vfsName,int flags){
  UddlMainTrace *t=uddlMainTrace;
  if( !t || t->opening || vfsName || raw!=t->files->view.mainName ||
      flags!=UDDL_STAGE_OPEN || !parsed || strcmp(raw,parsed) ||
      db->pVfs!=t->files->vfs ) return 0;
  t->opening=db;
  t->filename=parsed;
  return 1;
}
static int uddlIssuedBtree(sqlite3 *db,sqlite3_vfs *vfs,const char *z,int flags){
  UddlMainTrace *t=uddlMainTrace;
  return t && t->opening==db && z && t->filename==z && !t->opened &&
         flags==(UDDL_STAGE_OPEN|SQLITE_OPEN_MAIN_DB) &&
         vfs==t->files->vfs && !strcmp(z,t->files->view.mainName);
}
/* Borrow only the immutable route already supplied by this stage's owner.
** The pager copies both companion names before this open scope ends. */
static const char *uddlIssuedAux(sqlite3_vfs *vfs,const char *input,const char *full){
  UddlMainTrace *t=uddlMainTrace;
  if( !t || !t->files || !t->opening || t->opened || t->uncertain ||
      t->filename!=input || t->files->vfs!=vfs ||
#ifdef UDDL_WIN_REGISTERED_WAL
      t->files->view.purpose!=(t->files->live ? UDDL_WIN_LIVE : UDDL_WIN_STAGE) ||
#else
      t->files->view.purpose!=UDDL_WIN_STAGE ||
#endif
      !full || strcmp(full,t->files->view.mainName) ) return 0;
  return t->files->view.auxStem;
}
#ifdef UDDL_WIN_REGISTERED_WAL
static int uddlIssuedLive(void){
  return uddlMainTrace && uddlMainTrace->files->live;
}
#endif
static int uddlIssuedPager(Pager *p){
  UddlMainTrace *t=uddlMainTrace;
  return t && t->opened && !t->closed && !t->uncertain &&
         sqlite3PagerFile(p)==(sqlite3_file*)t->slot &&
         sqlite3PagerVfs(p)==t->files->vfs && t->slot->h==t->handle;
}

/* Keep the actual packed pager pointer through the single xOpen. The
** existing winOpen plan still verifies the VFS, flags, names and order. */
static int uddlIssuedOpen(sqlite3_vfs *v,const char *z,sqlite3_file *id,
                          int flags,int *out){
  UddlMainTrace *t=uddlMainTrace;
  DWORD mode;
  int rc;
  id->pMethods=0;
  if( out ) *out=0;
  if( !t->opening || t->dispatch || !z || v!=t->files->vfs ||
      v->xOpen!=winOpen ) return uddlStageRefuse();
  if( flags & SQLITE_OPEN_MAIN_DB ){
    if( !t->filename || flags!=(UDDL_STAGE_OPEN|SQLITE_OPEN_MAIN_DB) ) return uddlStageRefuse();
    flags &= ~(SQLITE_OPEN_PRIVATECACHE|SQLITE_OPEN_EXRESCODE);
  }
  if( uddlStageOpenPlan(v,z,flags,&mode) ) return SQLITE_CANTOPEN;
  t->dispatch=id;
  t->packed=z;
  t->openFlags=flags;
  rc=v->xOpen(v,z,id,flags,out);
  t->dispatch=0;
  t->packed=0;
  if( rc && !t->files->operation ) t->files->operation=rc;
  return rc;
}
#undef UDDL_STAGE_OPEN

/* Keep the original file object alive across SQLite's close -> delete
** interval. This non-inheritable reference requests no data or deletion
** access and does not change the sharing of any SQLite handle. */
static int uddlAnchor(UddlRemoval *r,HANDLE h){
  HANDLE anchor=ReOpenFile(h,0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,0);
  if( anchor==INVALID_HANDLE_VALUE ) return 0;
  r->anchor=anchor;
  return 1;
}

static int uddlDeleteError(UddlStageFiles *f,int rc){
  if( !f->deletion ) f->deletion=rc;
  if( !f->operation ) f->operation=rc;
  return rc;
}

static int uddlReleaseRemovalHandle(HANDLE *handle){
  if( !osCloseHandle(*handle) ){
    uddlMainTrace->uncertain=1;
    return 0;
  }
  *handle=0;
  return 1;
}

/* A zero-length sidecar still exists. winAccess(EXISTS) does not give
** this guarantee. Failure to locate the parent is not proof either. */
static int uddlIssuedAbsent(const char *name){
  LPWSTR z=winConvertFromUtf8Filename(name);
  WIN32_FILE_ATTRIBUTE_DATA attrs;
  int gone;
  if( !z ) return 0;
  gone=!osGetFileAttributesExW(z,GetFileExInfoStandard,&attrs) &&
       osGetLastError()==ERROR_FILE_NOT_FOUND;
  sqlite3_free(z);
  return gone;
}

/* Use only a sidecar held by this writer since creation or verified reopen. Take disposition on the
** very handle compared with its acquisition facts. Never delete by name
** after closing the comparison handle. No sweep, retry or main removal. */
static int uddlRemoveIssued(sqlite3_vfs *v,const char *name,int syncDir){
  UddlMainTrace *t=uddlMainTrace;
  UddlStageFiles *f=t->files;
  UddlImageCompanion kind;
  UddlRemoval *r;
  const UddlWinFileFacts *owned;
  UddlWinFileFacts now;
  FILE_DISPOSITION_INFO dispose;
  LPWSTR z;
  HANDLE h;
  int set=0;
  if( !name || name!=t->removing || v!=f->vfs || !t->opened || t->closed ||
      t->uncertain || t->slot->h!=t->handle || f->deletion ||
      (syncDir!=0 && syncDir!=1) ) goto refused;
  t->removing=0;
  if( t->fromSweep ){
    if( !t->drained || !f->mapping || f->life.phase!=UDDL_SHM_RELEASED ||
        f->shm.observeRc || f->shm.cleanupRc || f->shm.failed || f->shm.missing ||
        !(f->shm.seen & UDDL_CLEAN_FILE) ||
        (!!f->locking != !!(f->shm.seen & UDDL_CLEAN_LOCK)) ) goto refused;
    r=&f->shmRemoval;
    kind=UDDL_IMAGE_SHM;
    owned=&f->pin.file;
  }else if( !strcmp(name,f->view.journal) ){
    if( !f->journal.opened || !f->journal.closed || f->wal.opened ) goto refused;
    r=&f->journalRemoval;
    kind=UDDL_IMAGE_JOURNAL;
    owned=&f->journal.facts;
  }else{
    if( !t->drained || !f->wal.opened || !f->wal.closed ) goto refused;
    r=&f->walRemoval;
    kind=UDDL_IMAGE_WAL;
    owned=&f->wal.facts;
  }
  if( r->attempted || !r->anchor ||
      uddlWinMatchesCompanion(&f->view,t->slot,f->view.purpose,kind,
                              name,f->scratch,f->cap) ) goto refused;
  r->attempted=1;
  z=winConvertFromUtf8Filename(name);
  if( !z ) return uddlDeleteError(f,SQLITE_IOERR_NOMEM);
  h=osCreateFileW(z,FILE_READ_ATTRIBUTES|DELETE,0,NULL,OPEN_EXISTING,
                  FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  sqlite3_free(z);
  if( h==INVALID_HANDLE_VALUE ) goto refused;
  r->disposition=h;
  if( uddlWinObserveFile(h,&now) && uddlWinWalFileFactsUsable(&now) &&
      uddlWinSameObject(owned,&now) && uddlReleaseRemovalHandle(&r->anchor) ){
    dispose.DeleteFile=TRUE;
    set=SetFileInformationByHandle(h,FileDispositionInfo,&dispose,sizeof(dispose));
  }
  if( !uddlReleaseRemovalHandle(&r->disposition) || !set ||
      !uddlIssuedAbsent(name) ) goto refused;
  r->removed=1;
  return SQLITE_OK;
refused:
  return uddlDeleteError(f,SQLITE_IOERR_DELETE);
}

/* Both SQLite call paths can discard xDelete errors. Preserve the first
** independently even if the Win32 callback cannot be reached. */
static int uddlIssuedDelete(sqlite3_vfs *v,const char *name,int syncDir){
  UddlMainTrace *t=uddlMainTrace;
  UddlStageFiles *f=t->files;
  int rc;
  if( !name || v!=f->vfs || v->xDelete!=winDelete || t->removing ||
      t->fromSweep || (strcmp(name,f->view.wal) && strcmp(name,f->view.journal)) )
    return uddlDeleteError(f,SQLITE_IOERR_DELETE);
  t->removing=name;
  rc=v->xDelete(v,name,syncDir);
  t->removing=0;
  return rc==SQLITE_OK ? rc : uddlDeleteError(f,rc);
}

static void uddlIssuedSweep(UddlWinShmTrace *departing,sqlite3_vfs *v,const char *name){
  UddlMainTrace *t=uddlMainTrace;
  UddlStageFiles *f=t->files;
  int rc;
  if( departing!=&f->shm || t->removing || t->fromSweep || !name ||
      v!=f->vfs || v->xDelete!=winDelete || strcmp(name,f->view.shm) ){
    uddlDeleteError(f,SQLITE_IOERR_DELETE);
    return;
  }
  t->removing=name;
  t->fromSweep=1;
  rc=winDelete(v,name,0);
  t->fromSweep=0;
  t->removing=0;
  if( rc ) uddlDeleteError(f,rc);
}

/* Record disposition, handle closure and final namespace absence
** separately. Retain the owner if SQLite skipped any required cleanup.
** No filesystem mutation here, including on failed transactions. */
static int uddlIssuedRemaining(UddlStageMain *s){
  UddlStageFiles *f=&s->files;
  if( f->deletion ) return f->deletion;
  if( (f->journal.opened && !f->journalRemoval.removed) ||
      (f->wal.opened && !f->walRemoval.removed) ||
      (f->mapping && !f->shmRemoval.removed) ||
      (s->trace.opened && (!uddlIssuedAbsent(f->view.journal) ||
                           !uddlIssuedAbsent(f->view.wal) ||
                           !uddlIssuedAbsent(f->view.shm))) )
    return uddlDeleteError(f,SQLITE_IOERR_DELETE);
  return SQLITE_OK;
}
