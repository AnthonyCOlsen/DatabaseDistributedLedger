/* Linux-only disposable build. The two libraries have disjoint roles.
** Include the exact generated fork, with all normal UDDL switches enabled. */
#if !defined(__linux__) || !defined(SQLITE_ENABLE_UDDL_NATIVE) || !defined(SQLITE_ENABLE_UDDL_STEP2A)
# error "Linux managed fork required"
#endif
#if defined(UDDL_WAL_READER)==defined(UDDL_WAL_PROJECTOR)
# error "Select exactly one role"
#endif
#define PILOT_FILE "/work/case/db.DLDB.pilot"
static _Thread_local int pilotOpening;
#define PILOT_MAIN(z,f) (pilotOpening && (z) && PILOT_PATH(z) && \
  ((f)&SQLITE_OPEN_MAIN_DB)!=0 && ((f)&7)==PILOT_MODE)
#ifdef UDDL_WAL_READER
# define PILOT_PATH(z) (!strcmp((z),PILOT_FILE))
# define PILOT_MODE SQLITE_OPEN_READONLY
# define PILOT_SIDECAR(z,f) (pilotOpening && (z) && !strcmp((z),PILOT_FILE "-wal") && \
    ((f)&SQLITE_OPEN_WAL) && ((f)&7)==SQLITE_OPEN_READONLY)
#else
# define PILOT_MODE SQLITE_OPEN_READWRITE
# define PILOT_B "/work/case/private/wal-pilot-B.sqlite"
# define PILOT_REFRESH "/work/case/private/wal-pilot-B-cut.sqlite"
# define PILOT_NAME(z,s) (!strcmp((z),PILOT_FILE s) || !strcmp((z),PILOT_B s) || !strcmp((z),PILOT_REFRESH s))
# define PILOT_PATH(z) PILOT_NAME(z,"")
# define PILOT_SIDECAR(z,f) ((z) && (((f)&SQLITE_OPEN_WAL && PILOT_NAME(z,"-wal")) || \
    ((f)&SQLITE_OPEN_MAIN_JOURNAL && PILOT_NAME(z,"-journal"))))
# define PILOT_DELETE(z) ((z) && (PILOT_NAME(z,"-journal") || PILOT_NAME(z,"-wal")))
#endif
#include "sqlite3.c"

#ifdef UDDL_WAL_READER
/* A .NET-hosted test loads this SO directly. Use the three real managed ABI
** functions from that host. No mock admission replies or production exports. */
static void pilotBindOnce(void){
  uddlHostResult = SQLITE_OK;
  uddlWarningAddress = (void*)uddlLogWarning;
}
int bindPilot(UddlManagedInvoke invoke, UddlManagedInvoke log, UddlManagedInvoke hash){
  if( !invoke || !log || !hash || uddlManagedInvoke ) return SQLITE_MISUSE;
  uddlManagedInvoke = invoke;
  uddlManagedLog = log;
  uddlManagedImageHash = hash;
  return pthread_once(&uddlHostOnce,pilotBindOnce);
}
/* Observe actual open file descriptions without reopening or closing any
** live SQLite path. A separate open/close could release process locks. */
static int pilotReadFd(int fd, const char *name){
  struct stat held, named;
  int mode = fd>=0 ? fcntl(fd,F_GETFL) : -1;
  return mode>=0 && (mode & O_ACCMODE)==O_RDONLY &&
    fstat(fd,&held)==0 && lstat(name,&named)==0 && S_ISREG(named.st_mode) &&
    held.st_dev==named.st_dev && held.st_ino==named.st_ino;
}
static int pilotReadFiles(sqlite3 *db){
  Pager *pager = sqlite3BtreePager(db->aDb[0].pBt);
  unixFile *mainFile = (unixFile*)sqlite3PagerFile(pager);
  unixFile *wal = (unixFile*)sqlite3PagerJrnlFile(pager);
  unixShmNode *node = mainFile && mainFile->pShm ? mainFile->pShm->pShmNode : 0;
  return node && node->isReadonly && !node->isUnlocked && wal && wal->pMethod &&
    pilotReadFd(mainFile->h,PILOT_FILE) && pilotReadFd(wal->h,PILOT_FILE "-wal") &&
    pilotReadFd(node->hShm,PILOT_FILE "-shm");
}
int pilotPinned(sqlite3 *db){
  return db && db->pUddlProjectionFence && db->uddlProjectionLeaseActive
      && db->publicationManaged==3 && db->uddlConnection>0 && db->uddlIdentityKnown
      && sqlite3_db_readonly(db,"main")==1 && sqlite3_txn_state(db,"main")==SQLITE_TXN_READ
      && !sqlite3_get_autocommit(db) && sqlite3_db_filename(db,"main")!=0
      && !strcmp(sqlite3_db_filename(db,"main"),PILOT_FILE) && pilotReadFiles(db);
}
#else
int openPilotWriter(const char *path,sqlite3 **db,int flags,const char *vfs){
  int rc;
  if( pilotOpening || !path || !PILOT_PATH(path) || (flags&7)!=SQLITE_OPEN_READWRITE || vfs )
    return SQLITE_CANTOPEN;
  pilotOpening = 1;
  rc = sqlite3_open_v2(path,db,flags,vfs);
  pilotOpening = 0;
  return rc;
}
#endif
