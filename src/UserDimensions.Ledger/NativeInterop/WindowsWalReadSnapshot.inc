/* The private grant supplies the exact role-ordered physical identities.
** Named observations alone never authorize B-tree or SHM access. */
#include "WindowsRegisteredReaderFacts.inc"

static int uddlReadKey(HANDLE h,const u8 *key,UddlWinFileFacts *facts){
  BY_HANDLE_FILE_INFORMATION info;
  DWORD part[5];
  int i;
  if( !uddlWinObserveFile(h,facts) || !uddlWinWalFileFactsUsable(facts) ||
      !GetFileInformationByHandle(h,&info) ) return 0;
  part[0]=info.dwVolumeSerialNumber;
  part[1]=info.nFileIndexHigh; part[2]=info.nFileIndexLow;
  part[3]=info.ftCreationTime.dwHighDateTime;
  part[4]=info.ftCreationTime.dwLowDateTime;
  for(i=0;i<5;i++){
    if( sqlite3Get4byte(key+4*i)!=part[i] ) return 0;
  }
  return 1;
}

static int uddlReadNamed(const char *z,const u8 *key,UddlWinFileFacts *facts){
  LPWSTR name=winConvertFromUtf8Filename(z);
  HANDLE h;
  int ok;
  if( !name ) return 0;
  h=osCreateFileW(name,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
                  0,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,0);
  sqlite3_free(name);
  if( h==INVALID_HANDLE_VALUE ) return 0;
  ok=uddlReadKey(h,key,facts);
  return osCloseHandle(h) && ok;
}

/* Match the previously verified physical fence as well as its current
** name. FILE_SHARE_READ keeps replacement exclusive until final close. */
static int uddlFenceStillNamed(sqlite3 *db){
  LPWSTR z;
  HANDLE h;
  UddlWinFileFacts pin,named;
  int ok;
  if( db->uddlWalBound!=1 || !db->pUddlProjectionFence || !db->zUddlProjectionFence ||
      !uddlWinObserveFile((HANDLE)db->pUddlProjectionFence,&pin) ||
      !uddlWinWalFileFactsUsable(&pin) ) return 0;
  z=winConvertFromUtf8Filename(db->zUddlProjectionFence);
  if( !z ) return 0;
  h=osCreateFileW(z,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,0,
                  OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,0);
  sqlite3_free(z);
  if( h==INVALID_HANDLE_VALUE ) return 0;
  ok=uddlWinObserveFile(h,&named) && uddlWinWalFileFactsUsable(&named) &&
     uddlWinSameObject(&pin,&named);
  return osCloseHandle(h) && ok;
}

static int uddlReadNames(sqlite3 *db,const char *stem,UddlWinWalFileFacts *facts){
  char *other;
  size_t cap;
  int ok;
  if( !db->uddlWalBound || !uddlFenceStillNamed(db) ||
      !uddlReadNamed(db->zUddlProjectionPath,db->uddlWalObjects,&facts->mainFile) )
    return 0;
  cap=strlen(stem)+9;
  if( cap>(size_t)db->pVfs->mxPathname+1 ) return 0;
  other=sqlite3_malloc64(cap);
  if( !other ) return 0;
  ok=sqlite3UddlSidecarPath(stem,UDDL_IMAGE_WAL,other,cap)==SQLITE_OK &&
     uddlReadNamed(other,db->uddlWalObjects+20,&facts->walFile) &&
     sqlite3UddlSidecarPath(stem,UDDL_IMAGE_SHM,other,cap)==SQLITE_OK &&
     uddlReadNamed(other,db->uddlWalObjects+40,&facts->shmFile);
  sqlite3_free(other);
  return ok && facts->mainFile.volume==facts->walFile.volume &&
      facts->mainFile.volume==facts->shmFile.volume &&
      !uddlWinSameObject(&facts->mainFile,&facts->walFile) &&
      !uddlWinSameObject(&facts->mainFile,&facts->shmFile) &&
      !uddlWinSameObject(&facts->walFile,&facts->shmFile);
}

static int uddlWalReadSet(Btree *bt){
  sqlite3 *db=bt->db;
  winFile *file=(winFile*)sqlite3PagerFile(sqlite3BtreePager(bt));
  const UddlWinReaderShmRoute *r;
  UddlWinRegisteredReaderRoute route;
  UddlWinWalFileFacts seen,named;
  if( !file || file->pMethod!=&winIoMethod || !db || !db->uddlWalBound ||
      !(r=file->pUddlReaderShm) || r->vfs!=uddlWalVfs ||
      memcmp(r->generation,db->uddlWalGeneration,16) ||
      !uddlReadNames(db,r->auxStem,&named) ) return 0;
  route.mainPath=db->zUddlProjectionPath;
  route.auxStem=r->auxStem;
  route.authorizedVfs=r->vfs;
  route.expected=&r->expected;
  return uddlWinObserveRegisteredReader(bt,&route,&seen) &&
         uddlWinSameObject(&named.mainFile,&seen.mainFile) &&
         uddlWinSameObject(&named.walFile,&seen.walFile) &&
         uddlWinSameObject(&named.shmFile,&seen.shmFile);
}

static int uddlPilotOpen(sqlite3*,const char*,const u8[64]);
static int uddlWinSnapshot(sqlite3 *db,const char *path,const u8 expected[64]){
  UddlReadScope scope;
  const char *mainPath=db->zUddlProjectionPath;
  const char *leaf;
  char *stem;
  size_t n;
  int rc=SQLITE_CANTOPEN;
  if( uddlReadScope || !db->uddlWalBound || !mainPath || strcmp(mainPath,path) ||
      db->pVfs!=uddlWalVfs || !db->pVfs || db->pVfs->xOpen!=winOpen ||
      db->pVfs->pAppData!=&winAppData || winAppData.bNoLock ||
      !(leaf=strrchr(mainPath,'\\')) || strlen(leaf+1)<=5 ) return rc;
  n=strlen(mainPath);
  if( n>128000 || sqlite3_stricmp(mainPath+n-5,".DLDB") ) return rc;
  /* Same registered stem as RegisteredImagePaths.Live. Match all three
  ** names against the writer's identities before entering sqlite3BtreeOpen. */
  stem=sqlite3_mprintf("%.*s%s",(int)n-5,mainPath,leaf);
  if( !stem ) return SQLITE_NOMEM;
  memset(&scope,0,sizeof(scope));
  scope.route.auxStem=stem;
  scope.route.vfs=db->pVfs;
  memcpy(scope.route.generation,db->uddlWalGeneration,16);
  if( uddlReadNames(db,stem,&scope.route.expected) ){
    scope.route.shm=scope.route.expected.shmFile;
    uddlReadScope=&scope;
    uddlWalOpening=mainPath;
    uddlAuxStem=stem;
    rc=uddlPilotOpen(db,path,expected);
    uddlWalOpening=0;
    uddlAuxStem=0;
    uddlReadScope=0;
  }
  sqlite3_free(stem);
  return rc;
}
