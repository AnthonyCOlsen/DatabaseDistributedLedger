/* Isolated Linux VFS-level controls. Synthetic blank files only. This is
** neither a grant producer nor a substitute for authenticated OPEN testing.
** Build in its own executable with the exact candidate amalgamation. */
#include "sqlite3.c"
#include <sys/wait.h>

#ifndef UDDL_WAL_TARGET_READER
# error Registered reader build required
#endif

#define REQUIRE(expr) do { if( !(expr) ){ \
  fprintf(stderr,"target reader check failed at line %d: %s\n",__LINE__,#expr); \
  return 1; \
} } while(0)

static int checkReader(const char *path, const char *wal, const char *shm, int phase){
  sqlite3_vfs *vfs;
  sqlite3_file *db, *log;
  sqlite3_filename filename;
  const char *walname;
  const int flags = SQLITE_OPEN_MAIN_DB | SQLITE_OPEN_READONLY |
                    SQLITE_OPEN_PRIVATECACHE | SQLITE_OPEN_NOFOLLOW;
  const int walFlags = SQLITE_OPEN_WAL | SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE;
  int out = 0, rc;
  void volatile *map = 0;
  struct stat st;

  REQUIRE(sqlite3_initialize()==SQLITE_OK);
  vfs = sqlite3_vfs_find("unix");
  REQUIRE(vfs && vfs==uddlWalUnix);
  filename = sqlite3_create_filename(path,"",wal,0,0);
  REQUIRE(filename);
  walname = sqlite3_filename_wal(filename);
  REQUIRE(walname && !strcmp(walname,wal));
  db = calloc(1,vfs->szOsFile);
  log = calloc(1,vfs->szOsFile);
  REQUIRE(db && log);
  REQUIRE(sqlite3OsOpen(vfs,filename,db,flags,&out)==SQLITE_CANTOPEN);
  /* Scope just the same private VFS filter as a native reader. The
  ** integration gate additionally requires the managed proof and digest. */
  uddlWalOpening = path;
  REQUIRE(!uddlWalAllowed(sqlite3_vfs_find("unix-none"),path,flags));
  REQUIRE(!uddlWalAllowed(vfs,path,flags|SQLITE_OPEN_READWRITE));
  REQUIRE(!uddlWalAllowed(vfs,path,flags|SQLITE_OPEN_DELETEONCLOSE));
  REQUIRE(!uddlWalAllowed(vfs,path,flags|SQLITE_OPEN_CREATE));
  REQUIRE(!uddlWalAllowed(vfs,wal,flags));
  REQUIRE(!uddlWalAllowed(vfs,shm,SQLITE_OPEN_WAL|SQLITE_OPEN_READONLY));
  REQUIRE(!uddlWalName(shm,"-wal") && uddlWalName(shm,"-shm"));
  REQUIRE(sqlite3OsOpen(vfs,filename,db,flags,&out)==SQLITE_OK);
  REQUIRE((out&7)==SQLITE_OPEN_READONLY && db->pMethods==&posixIoMethods);
  REQUIRE(lstat(path,&st)==0);
  REQUIRE(uddlWalReadFd(((unixFile*)db)->h,path,st.st_uid,st.st_dev));
  REQUIRE(!uddlWalReadFd(((unixFile*)db)->h,shm,st.st_uid,st.st_dev));
  rc = sqlite3OsOpen(vfs,walname,log,walFlags,&out);
  if( phase==0 ){
    REQUIRE(rc==SQLITE_CANTOPEN && !log->pMethods);
    REQUIRE(db->pMethods->xShmMap(db,0,32768,1,&map)==SQLITE_CANTOPEN && !map);
    REQUIRE(lstat(wal,&st)<0 && errno==ENOENT);
    REQUIRE(lstat(shm,&st)<0 && errno==ENOENT);
  }else{
    unixShmNode *node;
    REQUIRE(rc==SQLITE_OK && (out&7)==SQLITE_OPEN_READONLY);
    REQUIRE(uddlWalReadFd(((unixFile*)log)->h,wal,st.st_uid,st.st_dev));
    rc = db->pMethods->xShmMap(db,0,32768,1,&map);
    REQUIRE(((unixFile*)db)->pShm);
    node = ((unixFile*)db)->pShm->pShmNode;
    REQUIRE(node && node->isReadonly && uddlWalReadFd(node->hShm,shm,st.st_uid,st.st_dev));
    if( phase==1 ){
      REQUIRE(rc==SQLITE_READONLY_CANTINIT && !map);
    }else{
      REQUIRE(rc==SQLITE_READONLY && map && !node->isUnlocked);
      REQUIRE(db->pMethods->xShmMap(db,1,32768,1,&map)==SQLITE_READONLY_CANTINIT && !map);
    }
    REQUIRE(db->pMethods->xShmUnmap(db,1)==SQLITE_OK);
    REQUIRE(lstat(shm,&st)==0 && st.st_size==32768);
    sqlite3OsClose(log);
  }
  uddlWalOpening = 0;
  REQUIRE(!uddlWalAllowed(vfs,path,flags));
  sqlite3OsClose(db);
  free(log);
  free(db);
  sqlite3_free_filename(filename);
  REQUIRE(sqlite3_shutdown()==SQLITE_OK);
  return 0;
}

int main(void){
  char dir[384], path[420], wal[430], shm[430];
  int fd, phase;
  struct flock lock = {0};
  REQUIRE(geteuid()!=0 && getcwd(dir,sizeof(dir)));
  snprintf(path,sizeof(path),"%s/blank.DLDB",dir);
  snprintf(wal,sizeof(wal),"%s-wal",path);
  snprintf(shm,sizeof(shm),"%s-shm",path);
  fd = open(path,O_EXCL|O_CREAT|O_RDWR|O_NOFOLLOW,0600);
  REQUIRE(fd>=0 && close(fd)==0);
  for(phase=0; phase<=2; phase++){
    int status;
    pid_t child;
    if( phase==1 ){
      fd = open(wal,O_EXCL|O_CREAT|O_RDWR|O_NOFOLLOW,0600);
      REQUIRE(fd>=0 && close(fd)==0);
      fd = open(shm,O_EXCL|O_CREAT|O_RDWR|O_NOFOLLOW,0600);
      REQUIRE(fd>=0 && ftruncate(fd,32768)==0);
    }
    if( phase==2 ){
      /* Simulate only a different process holding the SHM lifetime lock. */
      lock.l_type = F_RDLCK;
      lock.l_whence = SEEK_SET;
      lock.l_start = UNIX_SHM_DMS;
      lock.l_len = 1;
      REQUIRE(fcntl(fd,F_SETLK,&lock)==0);
    }
    child = fork();
    REQUIRE(child>=0);
    if( !child ){
      if( phase ) REQUIRE(close(fd)==0);
      _exit(checkReader(path,wal,shm,phase));
    }
    REQUIRE(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
    puts(phase==0 ? "PASS missing WAL and SHM never created" :
         phase==1 ? "PASS refused SHM without initial owner" :
                    "PASS read-only SQLite descriptors, no SHM growth or deletion");
    fflush(stdout);
  }
  REQUIRE(close(fd)==0);
  return 0;
}
