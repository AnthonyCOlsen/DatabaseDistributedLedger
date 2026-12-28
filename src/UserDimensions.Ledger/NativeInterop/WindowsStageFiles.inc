static void uddlFreeStageFiles(UddlStageFiles *f){
  sqlite3_free((void*)f->view.registeredMain);
  sqlite3_free((void*)f->view.supportRoot);
  sqlite3_free((void*)f->view.auxStem);
  sqlite3_free((void*)f->view.wal);
  sqlite3_free((void*)f->view.shm);
  sqlite3_free((void*)f->view.journal);
  sqlite3_free(f->scratch);
}

static int uddlStageRender(UddlStageFiles *f,UddlImageCompanion kind,
                           const char *expected){
  int rc=sqlite3UddlSidecarPath(f->view.auxStem,kind,f->scratch,f->cap);
  return uddlWinResolved(rc,expected,f->scratch,f->cap,f->vfs->mxPathname);
}

/* Copy the already approved route before open. No pointers into transient
** marshalling storage are retained after the synchronous private call. */
static int uddlBindStageFiles(UddlStageMain *s,const UddlStageRoute *r){
  UddlStageFiles *f=&s->files;
  UddlWinImageView *v=&f->view;
  int limit=s->vfs->mxPathname;
  if( limit<=0 || (size_t)limit>=SQLITE_MAX_ALLOCATION_SIZE ||
      !uddlWinBytes(r->registeredMain,limit) || !uddlWinBytes(r->supportRoot,limit) ||
      !uddlWinBytes(r->stem,limit) ||
      !uddlWinBytes(r->wal,limit) || !uddlWinBytes(r->shm,limit) ||
      !uddlWinBytes(r->journal,limit) ) return SQLITE_CANTOPEN;
  {
    const char *leaf=strrchr(r->registeredMain,'\\');
    size_t n=leaf ? strlen(leaf+1) : 0;
    if( n<=5 || strcmp(leaf+1+n-5,".DLDB") ) return SQLITE_CANTOPEN;
  }
#ifdef UDDL_WIN_REGISTERED_WAL
  if( f->live ){
    if( r->leaf || !uddlWinEqual(s->path,r->registeredMain,limit) ||
        uddlWinEqual(s->path,r->stem,limit) ) return SQLITE_CANTOPEN;
  }else
#endif
  if( !uddlWinEqual(s->path,r->stem,limit) ||
      uddlWinEqual(s->path,r->registeredMain,limit) ) return SQLITE_CANTOPEN;
  f->cap=(size_t)limit+1;
  f->vfs=s->vfs;
  f->original=s->original;
  v->purpose=UDDL_WIN_STAGE;
#ifdef UDDL_WIN_REGISTERED_WAL
  if( f->live ) v->purpose=UDDL_WIN_LIVE;
#endif
  v->mainName=s->path;
  v->registeredMain=sqlite3_mprintf("%s",r->registeredMain);
  v->supportRoot=sqlite3_mprintf("%s",r->supportRoot);
  v->auxStem=sqlite3_mprintf("%s",r->stem);
  v->wal=sqlite3_mprintf("%s",r->wal);
  v->shm=sqlite3_mprintf("%s",r->shm);
  v->journal=sqlite3_mprintf("%s",r->journal);
  f->scratch=(char*)sqlite3_malloc64(f->cap);
  if( !v->registeredMain || !v->supportRoot || !v->auxStem || !v->wal ||
      !v->shm || !v->journal || !f->scratch ) return SQLITE_NOMEM;
  if( uddlStageRender(f,UDDL_IMAGE_JOURNAL,v->journal) ||
      uddlStageRender(f,UDDL_IMAGE_WAL,v->wal) ||
      uddlStageRender(f,UDDL_IMAGE_SHM,v->shm) ) return SQLITE_CANTOPEN;
  memcpy(f->pin.generation,&s->key.generation,sizeof(f->pin.generation));
  f->shm.life=&f->life;
  f->shm.pin=&f->pin;
  s->trace.files=f;
  return SQLITE_OK;
}

static int uddlStageRefuse(void){
  UddlStageFiles *f=uddlMainTrace->files;
  if( !f->operation ) f->operation=SQLITE_CANTOPEN;
  return SQLITE_CANTOPEN;
}
static void uddlStageRefusedDelete(void){
  if( uddlMainTrace && !uddlMainTrace->files->operation )
    uddlMainTrace->files->operation=SQLITE_IOERR_DELETE;
}
static void uddlStageRefusedClose(HANDLE h,int ok){
  if( !ok ){
    uddlMainTrace->uncertain=1;
    if( !uddlMainTrace->files->refused ) uddlMainTrace->files->refused=h;
  }
}
static int uddlStageAccess(sqlite3_vfs *vfs,const char *path){
  UddlMainTrace *t=uddlMainTrace;
  UddlStageFiles *f=t->files;
  const UddlWinImageView *v=&f->view;
  if( t->closed || t->uncertain || vfs!=f->vfs || !path ||
      (strcmp(path,v->mainName) && strcmp(path,v->journal) &&
       strcmp(path,v->wal) && strcmp(path,v->shm)) ) return uddlStageRefuse();
  return SQLITE_OK;
}

/* Require the real packed pager name to agree with the resolved map.
** Never replace a packed zPath with a temporary C string. No read-only
** fallback, anonymous file, pre-existing sidecar or repeated acquisition. */
static int uddlStageOpenPlan(sqlite3_vfs *vfs,const char *path,int flags,DWORD *mode){
  UddlMainTrace *t=uddlMainTrace;
  UddlStageFiles *f=t->files;
  UddlImageCompanion kind;
  if( uddlStageAccess(vfs,path) || f->operation ) return uddlStageRefuse();
  flags &= ~SQLITE_OPEN_NOFOLLOW;
  if( flags==(SQLITE_OPEN_READWRITE|SQLITE_OPEN_MAIN_DB) && !t->opened &&
      !strcmp(f->view.mainName,path) ){
    *mode=OPEN_EXISTING;
    return SQLITE_OK;
  }
  if( !t->opened || !t->slot || t->slot->h!=t->handle ) return uddlStageRefuse();
  if( flags==(SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE|SQLITE_OPEN_MAIN_JOURNAL)
      && f->view.purpose==UDDL_WIN_STAGE && !f->journal.opened &&
      !f->wal.opened ) kind=UDDL_IMAGE_JOURNAL;
  else if( flags==(SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE|SQLITE_OPEN_WAL)
           && !f->wal.opened && f->journal.opened==f->journal.closed ) kind=UDDL_IMAGE_WAL;
  else return uddlStageRefuse();
  if( uddlWinMatchesCompanion(&f->view,t->slot,f->view.purpose,kind,
                              path,f->scratch,f->cap) ) return uddlStageRefuse();
  *mode=CREATE_NEW;
#ifdef UDDL_WIN_REGISTERED_WAL
  if( f->live && f->reopen ) *mode=OPEN_EXISTING;
#endif
  return SQLITE_OK;
}

static int uddlWriterPart(const UddlStageFiles *f,HANDLE h,UddlWinFileFacts *now,int shm){
#ifdef UDDL_WIN_REGISTERED_WAL
  if( f->live && f->reopen ){
    return uddlWinObserveFile(h,now) && uddlWinWalFileFactsUsable(now) &&
           uddlWinSameObject(now,shm ? &f->priorShm : &f->priorWal);
  }
#else
  UNUSED_PARAMETER(shm);
#endif
  return uddlWinObserveFile(h,now) && uddlWinWalFileFactsUsable(now) &&
         now->length==0 && now->volume==f->original.volume &&
         !uddlWinSameObject(now,&f->original);
}

static int uddlRecordMainOpen(winFile *file,int flags){
  UddlMainTrace *t=uddlMainTrace;
  UddlStageFiles *f=t->files;
  UddlStageSlot *slot;
  UddlWinFileFacts now;
  if( file->pVfs!=f->vfs || file->pMethod!=&winIoMethod ||
      (file->ctrlFlags & WINFILE_RDONLY) ) return uddlStageRefuse();
  if( flags & SQLITE_OPEN_MAIN_DB ){
    if( t->opened || !uddlWinObserveFile(file->h,&now) ||
        !uddlWinWalFileFactsUsable(&now) || now.length!=f->original.length ||
        !uddlWinSameObject(&now,&f->original) ) return uddlStageRefuse();
    t->opened=1;
    t->slot=file;
    t->handle=file->h;
    f->view.owner=file;
    f->shm.owner=file;
    file->pUddlShm=&f->shm;
    return SQLITE_OK;
  }
  slot=(flags&SQLITE_OPEN_WAL) ? &f->wal : &f->journal;
  if( slot->opened || !uddlWriterPart(f,file->h,&now,0) ||
      (f->mapping && uddlWinSameObject(&now,&f->pin.file)) ) return uddlStageRefuse();
#ifdef UDDL_WIN_ISSUED_STAGE_COMPONENT
  if( !uddlAnchor(slot==&f->wal ? &f->walRemoval : &f->journalRemoval,
                  file->h) ) return uddlStageRefuse();
#endif
  slot->facts=now;
  slot->file=file;
  slot->handle=file->h;
  slot->opened=1;
  return SQLITE_OK;
}

static void uddlRecordMainClose(winFile *file,int ok){
  UddlMainTrace *t=uddlMainTrace;
  UddlStageFiles *f;
  UddlStageSlot *slot;
  if( !t ) return;
  f=t->files;
  if( !ok ){ t->uncertain=1; return; }
  if( file==t->slot && t->opened && !t->closed && file->h==t->handle ){
    t->closed=1;
    return;
  }
  slot=(file==f->wal.file && !f->wal.closed) ? &f->wal : &f->journal;
  if( !slot->opened || slot->closed || slot->file!=file || slot->handle!=file->h )
    t->uncertain=1;
  else { slot->closed=1; slot->file=0; }
}

static int uddlStageAcquireShm(winFile *file,winShmNode **out){
  UddlMainTrace *t=uddlMainTrace;
  UddlStageFiles *f=t->files;
  if( !t->opened || t->closed || t->uncertain || file!=t->slot ||
      file->h!=t->handle || file->pUddlShm!=&f->shm || f->mapping ||
      f->life.phase!=UDDL_SHM_EMPTY || f->operation ) return uddlStageRefuse();
  return uddlWinNewShmName(&f->view,file,f->view.purpose,out);
}

#ifdef UDDL_WIN_REGISTERED_WAL
static DWORD uddlWriterShmDisposition(int locking){
  UddlStageFiles *f=uddlMainTrace->files;
  return locking || (f->live && f->reopen) ? OPEN_EXISTING : CREATE_NEW;
}
#endif
static int uddlStageShmPlan(const char *name,int locking,int readonly){
  UddlMainTrace *t=uddlMainTrace;
  UddlStageFiles *f=t->files;
  if( readonly || !t->opened || t->closed || t->uncertain || f->operation ||
      (locking ? (!f->mapping || f->locking) : !!f->mapping) ||
      uddlWinMatchesCompanion(&f->view,t->slot,f->view.purpose,UDDL_IMAGE_SHM,
                              name,f->scratch,f->cap) ) return uddlStageRefuse();
  return SQLITE_OK;
}

static int uddlStageShmOpened(HANDLE h,int locking){
  UddlStageFiles *f=uddlMainTrace->files;
  if( locking ){
    if( f->mapping==h || !uddlWinShmMatch(h,&f->pin) ) return uddlStageRefuse();
    f->locking=h;
  }else{
    UddlWinFileFacts now;
    if( !uddlWriterPart(f,h,&now,1) ||
        (f->wal.opened && !f->wal.closed && uddlWinSameObject(&f->wal.facts,&now)) )
      return uddlStageRefuse();
#ifdef UDDL_WIN_ISSUED_STAGE_COMPONENT
    if( !uddlAnchor(&f->shmRemoval,h) ) return uddlStageRefuse();
#endif
    f->mapping=h;
    f->pin.file=now;
  }
  return SQLITE_OK;
}

/* Only compare the already held pager files. The observed set must agree
** with exclusive acquisition, node attachment and the issuer's main pin. */
static int uddlStageHeld(const UddlMainTrace *t,Pager *pager){
  const UddlStageFiles *f=t->files;
  winShm *shm;
  if( !t->opened || t->closed || t->uncertain || f->operation ||
      f->shm.observeRc || f->shm.cleanupRc || f->shm.missing ||
      f->life.phase!=UDDL_SHM_ATTACHED || f->life.mapping!=f->mapping ||
      !f->wal.opened || f->wal.closed || f->journal.opened!=f->journal.closed ||
      sqlite3PagerJrnlFile(pager)!=(sqlite3_file*)f->wal.file ||
      f->wal.file->h!=f->wal.handle || !(shm=t->slot->pShm) ||
      f->life.node!=shm->pShmNode || f->shm.ref.connection!=shm ||
      (!f->life.shared && f->locking!=shm->hShm) ||
      (f->life.shared && f->locking) ) return 0;
  return 1;
}

/* SQLite may report successful close even if a nested VFS close failed. */
static int uddlStageClosure(const UddlMainTrace *t){
  const UddlStageFiles *f=t->files;
  if( t->uncertain || t->opened!=t->closed ||
      f->journal.opened!=f->journal.closed || f->wal.opened!=f->wal.closed ||
      f->shm.observeRc || f->shm.cleanupRc || f->shm.failed || f->shm.missing ||
      f->life.firstError || f->life.refs || f->life.pendingSection ||
      (f->mapping && (f->life.phase!=UDDL_SHM_RELEASED ||
        !(f->shm.seen & UDDL_CLEAN_FILE) ||
        (!!f->locking != !!(f->shm.seen & UDDL_CLEAN_LOCK)))) ||
      (!f->mapping && f->life.phase!=UDDL_SHM_EMPTY) ) return SQLITE_IOERR_CLOSE;
  return SQLITE_OK;
}
