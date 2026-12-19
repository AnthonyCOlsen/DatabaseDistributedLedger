/* Private, pinned Ledger projector only. No change to the public C API. */
#define UDDL_WAL_TARGET_WRITER 1
#include "sqlite3.c"

static int writerFile(int fd,const char *path,int empty){
  struct stat a,b;
  int flags=fcntl(fd,F_GETFL);
  return flags>=0 && (flags&O_ACCMODE)==O_RDWR && !fstat(fd,&a) &&
    !lstat(path,&b) && S_ISREG(a.st_mode) && a.st_nlink==1 &&
    a.st_uid==geteuid() && !(a.st_mode&0022) && a.st_dev==b.st_dev &&
    a.st_ino==b.st_ino && (empty<0 || (a.st_size==0)==empty);
}

/* Only a new, private, zero-length stage may initialize WAL mode. A live
** open must already be marked WAL. The namespace and installation proof
** have separately been checked by the serialized service owner. */
int uddlLedgerWalOpen(const char *path,sqlite3 **out,int seed){
  sqlite3 *db=0;
  sqlite3_stmt *s=0;
  int rc;
  size_t n;
  *out=0;
  if( !path || path[0]!='/' || uddlWriterPath || !geteuid() ||
      (seed!=0 && seed!=1) ) return SQLITE_CANTOPEN;
  n=strlen(path);
  if( seed ? (n<6 || strcmp(path+n-6,".stage")) :
             (n<5 || sqlite3_stricmp(path+n-5,".DLDB")) ) return SQLITE_CANTOPEN;
  uddlWriterSeed=seed;
  uddlWriterPath=path;
  rc=sqlite3_open_v2(path,&db,SQLITE_OPEN_READWRITE|SQLITE_OPEN_PRIVATECACHE|
      SQLITE_OPEN_FULLMUTEX|SQLITE_OPEN_NOFOLLOW|SQLITE_OPEN_EXRESCODE,0);
  if( rc==SQLITE_OK ){
    unixFile *f=(unixFile*)sqlite3PagerFile(sqlite3BtreePager(db->aDb[0].pBt));
    if( db->publicationManaged || db->pVfs!=uddlWriterUnix ||
        !f || f->pMethod!=&posixIoMethods || !writerFile(f->h,path,seed) ||
        sqlite3_db_readonly(db,"main")!=0 ) rc=SQLITE_CANTOPEN;
  }
  if( rc==SQLITE_OK ) rc=sqlite3_db_config(db,SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,1,0);
  if( rc==SQLITE_OK ) rc=sqlite3_exec(db,
      "PRAGMA synchronous=FULL;PRAGMA cache_spill=OFF;PRAGMA trusted_schema=OFF;",0,0,0);
  if( rc==SQLITE_OK ) rc=sqlite3_prepare_v2(db,
      seed ? "PRAGMA journal_mode=WAL" : "PRAGMA journal_mode",-1,&s,0);
  if( rc==SQLITE_OK ){
    if( sqlite3_step(s)!=SQLITE_ROW || !sqlite3_column_text(s,0) ||
        strcmp((const char*)sqlite3_column_text(s,0),"wal") ||
        sqlite3_step(s)!=SQLITE_DONE ) rc=SQLITE_CANTOPEN;
    if( sqlite3_finalize(s)!=SQLITE_OK && rc==SQLITE_OK ) rc=SQLITE_IOERR;
  }
  /* Touch the schema B-tree while the scoped WAL open is active. Even an
  ** empty stage needs this read. Aggregates are not authorized by the fork. */
  if( rc==SQLITE_OK ) rc=sqlite3_exec(db,
      "BEGIN;SELECT rootpage FROM sqlite_schema LIMIT 1;COMMIT;",0,0,0);
  if( rc==SQLITE_OK ) *out=db;
  else if( db ) sqlite3_close(db);
  uddlWriterSeed=0;
  uddlWriterPath=0;
  return rc;
}

/* Close after an explicit drain only. An unverified/uncertain connection
** is closed without last-close checkpoint or sidecar cleanup. */
int uddlLedgerWalClose(sqlite3 *db,int drained){
  int rc;
  char *path;
  if( !db || uddlWriterPath ) return SQLITE_MISUSE;
  path=sqlite3_mprintf("%s",sqlite3_db_filename(db,"main"));
  if( !path ) return SQLITE_NOMEM;
  uddlWriterPath=path;
  rc=sqlite3_db_config(db,SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,!drained,0);
  if( rc==SQLITE_OK ) rc=sqlite3_close(db);
  uddlWriterPath=0;
  sqlite3_free(path);
  return rc;
}

/* Use the transaction's pager, including frames which have not checkpointed.
** The caller supplies an active transaction. Preview uses SQLite's own WAL
** page-one counter function on a scratch copy only, never the live page.
** Require exact post-commit reread, even after a successful COMMIT. */
int uddlLedgerWalPages(sqlite3 *db,int preview,void **out,sqlite3_int64 *size){
  int rc=SQLITE_IOERR, bytes;
  Btree *bt;
  Pager *pager;
  Pgno i,pages;
  u8 *copy=0;
  unixFile *mainFile,*wal;
  unixShmNode *shm;
  const char *path;
  char *side;
  *out=0; *size=0;
  if( !db || !geteuid() || db->nDb!=2 || db->publicationManaged ||
      db->pVfs!=uddlWriterUnix || sqlite3_get_autocommit(db) ) return SQLITE_MISUSE;
  sqlite3_mutex_enter(db->mutex);
  bt=db->aDb[0].pBt;
  sqlite3BtreeEnter(bt);
  pager=sqlite3BtreePager(bt);
  mainFile=(unixFile*)sqlite3PagerFile(pager);
  wal=(unixFile*)sqlite3PagerJrnlFile(pager);
  path=sqlite3BtreeGetFilename(bt);
  if( !path || !pagerUseWal(pager) || !mainFile || !wal || !wal->pMethod ||
      mainFile->pMethod!=&posixIoMethods || !mainFile->pShm ||
      !(shm=mainFile->pShm->pShmNode) || shm->isReadonly || shm->isUnlocked ||
      !writerFile(mainFile->h,path,0) ||
      (preview && sqlite3BtreeTxnState(bt)!=SQLITE_TXN_WRITE) ) goto finish;
  side=sqlite3_mprintf("%s-wal",path);
  if( !side ){ rc=SQLITE_NOMEM; goto finish; }
  i=writerFile(wal->h,side,-1);
  memcpy(side+strlen(path),"-shm",5);
  i=i && writerFile(shm->hShm,side,-1);
  sqlite3_free(side);
  if( !i ) goto finish;
  pages=sqlite3BtreeLastPage(bt);
  bytes=sqlite3BtreeGetPageSize(bt);
  if( !pages || (i64)pages*bytes>67108864 ){ rc=SQLITE_TOOBIG; goto finish; }
  copy=sqlite3_malloc64((i64)bytes*pages);
  if( !copy ){ rc=SQLITE_NOMEM; goto finish; }
  for(i=1; i<=pages; i++){
    DbPage *p=0;
    rc=sqlite3PagerGet(pager,i,&p,0);
    if( rc!=SQLITE_OK ) goto finish;
    memcpy(copy+(i-1)*bytes,sqlite3PagerGetData(p),bytes);
    if( preview && i==1 && (p->flags&PGHDR_DIRTY) ){
      PgHdr scratch=*p;
      scratch.pData=copy;
      pager_write_changecounter(&scratch);
    }
    sqlite3PagerUnref(p);
  }
  if( memcmp(copy,"UDDL database 1",16) || copy[18]!=2 || copy[19]!=2 ){
    rc=SQLITE_NOTADB; goto finish;
  }
  *out=copy; *size=(i64)bytes*pages; copy=0;
finish:
  sqlite3_free(copy);
  sqlite3BtreeLeave(bt);
  sqlite3_mutex_leave(db->mutex);
  return rc;
}
