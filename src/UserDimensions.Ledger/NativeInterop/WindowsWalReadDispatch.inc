/* Private registered Win32 reader. Only sqlite3OsOpen may dispatch the
** actual packed pager name. Consume the exact request before doing I/O.
** No URI, shared VFS grant, writable retry, or path reconstruction here. */
typedef struct UddlReadScope {
  UddlWinReaderShmRoute route;
  sqlite3_file *dispatch;
  const char *packed;
  int flags;
  int mainOpened,walOpened;
} UddlReadScope;
static __declspec(thread) UddlReadScope *uddlReadScope;

static int uddlWinReadConsume(sqlite3_vfs *v,const char *z,sqlite3_file *id,int flags){
  UddlReadScope *s=uddlReadScope;
  if( !s || !id || !z || s->dispatch!=id || s->packed!=z || s->flags!=flags ||
      v!=s->route.vfs || !uddlWalAllowed(v,z,flags) ) return 0;
  s->dispatch=0;
  return 1;
}

static int uddlWinReadDispatch(sqlite3_vfs *v,const char *z,sqlite3_file *id,
                               int flags,int *out){
  UddlReadScope *s=uddlReadScope;
  UddlWinReaderShmRoute *copy=0;
  UddlWinFileFacts now;
  winFile *file=(winFile*)id;
  int mainFile=(flags & SQLITE_OPEN_MAIN_DB)!=0;
  int rc;
  id->pMethods=0;
  if( out ) *out=0;
  if( !s || s->dispatch || !uddlWalAllowed(v,z,flags) ||
      v!=s->route.vfs || v->xOpen!=winOpen ||
      (mainFile ? s->mainOpened : (!s->mainOpened || s->walOpened)) )
    return SQLITE_CANTOPEN;
  if( mainFile ){
    size_t bytes=strlen(s->route.auxStem)+1;
    copy=sqlite3_malloc64(sizeof(*copy)+bytes);
    if( !copy ) return SQLITE_NOMEM;
    *copy=s->route;
    memcpy(copy+1,s->route.auxStem,bytes);
    copy->auxStem=(const char*)(copy+1);
  }
  s->dispatch=id; s->packed=z; s->flags=flags;
  rc=v->xOpen(v,z,id,flags,out);
  s->dispatch=0; s->packed=0;
  if( rc==SQLITE_OK ){
    if( file->pMethod!=&winIoMethod || file->pVfs!=v ||
        !(file->ctrlFlags&WINFILE_RDONLY) || (mainFile && !sqlite3UddlStoredMainName(file->h)) ||
        !uddlWinObserveFile(file->h,&now) || !uddlWinWalFileFactsUsable(&now) ||
        !uddlWinSameObject(&now,mainFile ? &s->route.expected.mainFile :
                                           &s->route.expected.walFile) ){
      rc=winClose(id);
      id->pMethods=0;
      if( out ) *out=0;
      if( rc==SQLITE_OK ) rc=SQLITE_CANTOPEN;
    }else if( mainFile ){
      file->pUddlReaderShm=copy; /* owned until this main winClose */
      copy=0;
      s->mainOpened=1;
    }else{
      s->walOpened=1;
    }
  }
  sqlite3_free(copy);
  return rc;
}
