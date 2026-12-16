/* Synthetic Developer regression. No managed COMMIT, service or signing. */
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "sqlite3.h"

static int checks, failures, extensionCalls, openCalls, deleteCalls, managedLogs;
static void guardLog(void *unused,int code,const char *message){
  (void)unused;
  if( code==SQLITE_AUTH && strstr(message,"UDDL: unsupported managed SQL") )
    ++managedLogs;
}
static sqlite3_vfs observer;
static sqlite3_vfs *originalVfs;
static int check(const char *name, int ok){
  ++checks;
  if( !ok ) ++failures;
  printf("%s %s\n",ok ? "PASS" : "FAIL",name);
  return ok;
}
static int expect(const char *name, int actual, int wanted){
  printf("RESULT %s rc=%d expected=%d\n",name,actual,wanted);
  return check(name,actual==wanted);
}
static int sql(sqlite3 *db, const char *text){
  char *error=0;
  int rc=sqlite3_exec(db,text,0,0,&error);
  if( error ) printf("SQL rc=%d message=%s\n",rc,error);
  sqlite3_free(error);
  return rc;
}
static void closeDb(sqlite3 **db){
  if( *db ){
    expect("close handle",sqlite3_close(*db),SQLITE_OK);
    *db=0;
  }
}
static void join(wchar_t *out, const wchar_t *root, const wchar_t *name){
  swprintf(out,512,L"%ls\\%ls",root,name);
}
static int utf8(const wchar_t *wide, char *out, int size){
  return WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,wide,-1,
                            out,size,0,0)!=0;
}
static int absent(const wchar_t *path){
  DWORD attr=GetFileAttributesW(path);
  return attr==INVALID_FILE_ATTRIBUTES && GetLastError()==ERROR_FILE_NOT_FOUND;
}
static int writeFixture(const wchar_t *path, const unsigned char *bytes,
                        sqlite3_int64 n){
  FILE *f=_wfopen(path,L"wbx");
  int ok;
  if( !f ) return 0;
  ok=fwrite(bytes,1,(size_t)n,f)==(size_t)n;
  if( fclose(f)!=0 ) ok=0;
  return ok;
}
static int exactFile(const wchar_t *path, const unsigned char *bytes,
                     sqlite3_int64 n){
  FILE *f=_wfopen(path,L"rb");
  unsigned char chunk[4096];
  sqlite3_int64 pos=0;
  int ok=1;
  if( !f ) return 0;
  while( pos<n ){
    size_t count=(size_t)((n-pos)>4096 ? 4096 : n-pos);
    if( fread(chunk,1,count,f)!=count
     || memcmp(chunk,bytes+(size_t)pos,count)!=0 ){
      ok=0;
      break;
    }
    pos+=(sqlite3_int64)count;
  }
  if( ok && fgetc(f)!=EOF ) ok=0;
  if( ferror(f) ) ok=0;
  fclose(f);
  return ok;
}
static int scalar(sqlite3 *db,const char *text){
  sqlite3_stmt *s=0;
  int value=-1;
  if( sqlite3_prepare_v2(db,text,-1,&s,0)==SQLITE_OK
   && sqlite3_step(s)==SQLITE_ROW ) value=sqlite3_column_int(s,0);
  sqlite3_finalize(s);
  return value;
}
static unsigned char *copyImage(const unsigned char *image,sqlite3_int64 n){
  unsigned char *copy=sqlite3_malloc64((sqlite3_uint64)n);
  if( copy ) memcpy(copy,image,(size_t)n);
  return copy;
}
static int extensionInit(sqlite3 *db,char **error,
                         const struct sqlite3_api_routines *api){
  (void)db; (void)error; (void)api;
  ++extensionCalls;
  return SQLITE_OK;
}
static int observedOpen(sqlite3_vfs *vfs,const char *path,sqlite3_file *file,
                        int flags,int *outFlags){
  (void)vfs;
  ++openCalls;
  return originalVfs->xOpen(originalVfs,path,file,flags,outFlags);
}
static int observedDelete(sqlite3_vfs *vfs,const char *path,int syncDir){
  (void)vfs;
  ++deleteCalls;
  return originalVfs->xDelete(originalVfs,path,syncDir);
}
static void memoryControls(const unsigned char *image,sqlite3_int64 n){
  sqlite3 *db=0,*dest=0;
  sqlite3_blob *blob=0;
  sqlite3_backup *backup=0;
  unsigned char value[2]={0x12,0x34},*copy=0;
  if( !expect("memory open",sqlite3_open(":memory:",&db),SQLITE_OK) ){
    closeDb(&db);
    return;
  }
  expect("memory transaction/savepoint/rollback",sql(db,
    "CREATE TABLE t(v BLOB); BEGIN; INSERT INTO t VALUES(x'0000');"
    "SAVEPOINT a; INSERT INTO t VALUES(x'0000');"
    "ROLLBACK TO a; RELEASE a; COMMIT;"),SQLITE_OK);
  check("one retained memory row",scalar(db,"SELECT NOT EXISTS(SELECT 1 FROM t WHERE rowid!=1) AND EXISTS(SELECT 1 FROM t WHERE rowid=1)")==1);
  if( expect("memory writable blob",
       sqlite3_blob_open(db,"main","t","v",1,1,&blob),SQLITE_OK) ){
    expect("memory blob write",sqlite3_blob_write(blob,value,2,0),SQLITE_OK);
    expect("memory blob close",sqlite3_blob_close(blob),SQLITE_OK);
  }
  check("memory blob exact value",scalar(db,"SELECT v=x'1234' FROM t")==1);
  if( expect("memory backup destination open",sqlite3_open(":memory:",&dest),SQLITE_OK) ){
    backup=sqlite3_backup_init(dest,"main",db,"main");
    if( check("memory backup init",backup!=0) ){
      expect("memory backup step",sqlite3_backup_step(backup,-1),SQLITE_DONE);
      expect("memory backup finish",sqlite3_backup_finish(backup),SQLITE_OK);
      check("memory backup exact value",scalar(dest,"SELECT v=x'1234' FROM t")==1);
    }
  }
  closeDb(&dest);
  closeDb(&db);
  if( expect("deserialize destination open",sqlite3_open(":memory:",&db),SQLITE_OK) ){
    copy=copyImage(image,n);
    if( check("deserialize copy allocated",copy!=0) ){
      expect("memory deserialize",sqlite3_deserialize(db,"main",copy,n,n,
        SQLITE_DESERIALIZE_FREEONCLOSE|SQLITE_DESERIALIZE_RESIZEABLE),SQLITE_OK);
      check("deserialized schema",scalar(db,
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='items')")==1);
    }
  }
  closeDb(&db);
}

#ifdef EXPECT_UDDL
static void deniedOpen(const char *label,const char *path,int flags){
  sqlite3 *db=0;
  expect(label,sqlite3_open_v2(path,&db,flags,0),SQLITE_CANTOPEN);
  closeDb(&db);
}
static void guardedTests(const wchar_t *root,const wchar_t *plain,
                         const unsigned char *image,sqlite3_int64 n){
  wchar_t missing[512],projection[512],side[540];
  char plain8[1600],missing8[1600],projection8[1600],uri[1800],pid[32];
  unsigned char *managedImage=copyImage(image,n),*copy;
  unsigned char row[16]={1};
  sqlite3 *db=0,*source=0;
  sqlite3_stmt *stmt=0;
  sqlite3_backup *backup;
  sqlite3_blob *blob=0;
  sqlite3_file *file;
  int flags,i,rc;
  char *command,*error=0;
  const wchar_t *suffix[]={L"-journal",L"-wal",L"-shm"};
  const char *unsupported[]={
    "INSERT INTO items VALUES(randomblob(16))",
    "CREATE TRIGGER t AFTER INSERT ON items BEGIN DELETE FROM items; END",
    "CREATE TRIGGER t BEFORE UPDATE ON items BEGIN DELETE FROM items; END",
    "CREATE TRIGGER t AFTER DELETE ON items BEGIN DELETE FROM items; END",
    "CREATE TEMP TRIGGER t AFTER INSERT ON items BEGIN DELETE FROM items; END",
    "CREATE TRIGGER t INSTEAD OF INSERT ON items BEGIN SELECT 1; END",
    "DROP TRIGGER t",
    "CREATE PROCEDURE p AS SELECT 1", "CALL p()", "EXEC p",
    "CREATE FUNCTION f() RETURNS INTEGER BEGIN RETURN 1; END",
    "SELECT abs(-1)", "SELECT coalesce(NULL,1)", "SELECT count(*) FROM items",
    "SELECT row_number() OVER () FROM items", "SELECT * FROM json_each('[1]')",
    "PRAGMA journal_mode=WAL","VACUUM","SELECT load_extension('not-a-library')"
  };
  join(missing,root,L"must-not-exist.db");
  join(projection,root,L"fixture.DLDB");
  if( !utf8(plain,plain8,sizeof(plain8)) || !utf8(missing,missing8,sizeof(missing8))
   || !utf8(projection,projection8,sizeof(projection8)) ){
    check("fixture UTF8 paths",0); sqlite3_free(managedImage); return;
  }
  deniedOpen("plain read-only denied",plain8,SQLITE_OPEN_READONLY);
  deniedOpen("plain read-write denied",plain8,SQLITE_OPEN_READWRITE);
  deniedOpen("plain create denied",missing8,SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE);
  expect("UTF16 open denied",sqlite3_open16(plain,&db),SQLITE_CANTOPEN);
  closeDb(&db);
  sqlite3_snprintf(sizeof(uri),uri,"file:%s?mode=rw",plain8);
  for(i=5;uri[i];++i) if(uri[i]=='\\') uri[i]='/';
  deniedOpen("URI disk open denied",uri,SQLITE_OPEN_READWRITE|SQLITE_OPEN_URI);
  check("denied open preserves absence",absent(missing));
  check("denied opens preserve bytes",exactFile(plain,image,n));
  originalVfs=sqlite3_vfs_find(0);
  if( check("built-in VFS available",originalVfs!=0) ){
    file=sqlite3_malloc64((sqlite3_uint64)originalVfs->szOsFile);
    if( check("VFS test handle allocated",file!=0) ){
      memset(file,0,(size_t)originalVfs->szOsFile); flags=-1;
      expect("direct built-in open denied",
        originalVfs->xOpen(originalVfs,missing8,file,
          SQLITE_OPEN_MAIN_DB|SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE,&flags),
        SQLITE_CANTOPEN);
      check("failed VFS open has no methods",file->pMethods==0);
      check("failed VFS open clears flags",flags==0);
      if( file->pMethods ) file->pMethods->xClose(file);
      sqlite3_free(file);
    }
    expect("direct built-in delete denied",
      originalVfs->xDelete(originalVfs,plain8,0),SQLITE_IOERR_DELETE);
    check("direct VFS operations preserve bytes",exactFile(plain,image,n));
    check("direct VFS operations preserve absence",absent(missing));
    observer=*originalVfs; observer.zName="uddl-guard-observer"; observer.pNext=0;
    observer.xOpen=observedOpen; observer.xDelete=observedDelete;
    expect("observer register",sqlite3_vfs_register(&observer,0),SQLITE_OK);
    if( expect("observed memory open",sqlite3_open_v2(":memory:",&db,
        SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE,observer.zName),SQLITE_OK) ){
      expect("observed memory schema",sql(db,"CREATE TABLE scratch(v);"),SQLITE_OK);
      command=sqlite3_mprintf("ATTACH %Q AS blocked",missing8);
      if( check("ATTACH SQL allocated",command!=0) ){
        expect("disk ATTACH denied",sql(db,command),SQLITE_AUTH);
        sqlite3_free(command);
      }
      command=sqlite3_mprintf("VACUUM INTO %Q",missing8);
      if( check("VACUUM SQL allocated",command!=0) ){
        expect("disk VACUUM INTO denied",sql(db,command),SQLITE_AUTH);
        sqlite3_free(command);
      }
      check("no delegated VFS open",openCalls==0);
      check("no delegated VFS delete",deleteCalls==0);
    }
    closeDb(&db);
    expect("observer unregister",sqlite3_vfs_unregister(&observer),SQLITE_OK);
    check("ATTACH/VACUUM preserves absence",absent(missing));
  }
  expect("automatic extension rejected",
    sqlite3_auto_extension((void(*)(void))extensionInit),SQLITE_AUTH);
  if( expect("extension control open",sqlite3_open(":memory:",&db),SQLITE_OK) ){
    sqlite3_enable_load_extension(db,1);
    expect("dynamic extension rejected",
      sqlite3_load_extension(db,"not-a-library",0,&error),SQLITE_AUTH);
    sqlite3_free(error);
    check("automatic extension not invoked",extensionCalls==0);
  }
  closeDb(&db); sqlite3_reset_auto_extension();
  if( !check("managed image allocated",managedImage!=0) ) return;
  memcpy(managedImage,"UDDL database 1",16);
  if( !check("write managed fixture",writeFixture(projection,managedImage,n)) ){
    sqlite3_free(managedImage); return;
  }
  sqlite3_snprintf(sizeof(pid),pid,"%lu",(unsigned long)GetCurrentProcessId());
  check("projection environment",SetEnvironmentVariableW(L"UDDL_PROJECTION",projection)!=0);
  check("pipe environment",SetEnvironmentVariableA("UDDL_LOCAL_PIPE",
    "uddl-step2a-11111111111111111111111111111111")!=0);
  check("server environment",SetEnvironmentVariableA("UDDL_SERVER_PID",pid)!=0);
  check("instance environment",SetEnvironmentVariableA("UDDL_INSTANCE",
    "22222222222222222222222222222222")!=0);
  check("event environment",SetEnvironmentVariableA("UDDL_EVENT_ID",
    "33333333333333333333333333333333")!=0);
  if( expect("managed projection loader",
      sqlite3_open_v2(projection8,&db,SQLITE_OPEN_READWRITE,0),SQLITE_OK) ){
    if( expect("managed backup source open",sqlite3_open(":memory:",&source),SQLITE_OK) ){
      backup=sqlite3_backup_init(db,"main",source,"main");
      check("managed backup destination rejected",backup==0);
      expect("managed backup error",sqlite3_errcode(db),SQLITE_AUTH);
      if( backup ) sqlite3_backup_finish(backup);
    }
    closeDb(&source);
    expect("managed writable BLOB rejected",
      sqlite3_blob_open(db,"main","items","row_guid",1,1,&blob),SQLITE_AUTH);
    check("managed BLOB has no handle",blob==0);
    if( blob ) sqlite3_blob_close(blob);
    copy=copyImage(image,n);
    if( check("managed deserialize copy allocated",copy!=0) ){
      /* FREEONCLOSE transfers allocation ownership even on failure. */
      expect("managed deserialize rejected",sqlite3_deserialize(db,"main",copy,n,n,
        SQLITE_DESERIALIZE_FREEONCLOSE|SQLITE_DESERIALIZE_RESIZEABLE),SQLITE_AUTH);
    }
    file=0;
    expect("managed file-control rejected",
      sqlite3_file_control(db,"main",SQLITE_FCNTL_FILE_POINTER,&file),SQLITE_AUTH);
    check("managed file-control exposes no pointer",file==0);
    expect("managed BEGIN",sql(db,"BEGIN"),SQLITE_OK);
    rc=sqlite3_prepare_v2(db,"INSERT INTO items(row_guid) VALUES(?1)",-1,&stmt,0);
    if( expect("managed INSERT prepare",rc,SQLITE_OK) ){
      expect("managed INSERT bind",sqlite3_bind_blob(stmt,1,row,16,SQLITE_STATIC),SQLITE_OK);
      expect("managed INSERT step",sqlite3_step(stmt),SQLITE_DONE);
      check("managed INSERT provisional",sqlite3_get_autocommit(db)==0);
      expect("managed INSERT finalize",sqlite3_finalize(stmt),SQLITE_OK); stmt=0;
      expect("managed ROLLBACK",sql(db,"ROLLBACK"),SQLITE_OK);
      check("managed rollback autocommit",sqlite3_get_autocommit(db)==1);
    }
    closeDb(&db);
    for(i=0;i<(int)(sizeof(unsupported)/sizeof(unsupported[0]));++i){
      if( expect("fresh managed SQL handle",
          sqlite3_open_v2(projection8,&db,SQLITE_OPEN_READWRITE,0),SQLITE_OK) ){
        int beforeLog=managedLogs;
        expect("unsupported managed SQL",sql(db,unsupported[i]),SQLITE_AUTH);
        check("managed denial reaches native log",managedLogs>beforeLog);
      }
      closeDb(&db);
    }
  }
  sqlite3_finalize(stmt); closeDb(&db);
  check("managed projection bytes unchanged",exactFile(projection,managedImage,n));
  for(i=0;i<3;++i){
    swprintf(side,540,L"%ls%ls",projection,suffix[i]);
    check("managed sidecar absent",absent(side));
  }
  check("ordinary fixture unchanged",exactFile(plain,image,n));
  check("denied destination still absent",absent(missing));
  sqlite3_free(managedImage);
}
#else
static void ordinaryTests(const wchar_t *root){
  wchar_t path[512]; char path8[1600]; sqlite3 *db=0;
  join(path,root,L"ordinary-control.db");
  if( !check("ordinary UTF8 path",utf8(path,path8,sizeof(path8))) ) return;
  originalVfs=sqlite3_vfs_find(0);
  if( !check("control VFS available",originalVfs!=0) ) return;
  observer=*originalVfs; observer.zName="uddl-guard-observer"; observer.pNext=0;
  observer.xOpen=observedOpen; observer.xDelete=observedDelete;
  expect("control observer register",sqlite3_vfs_register(&observer,0),SQLITE_OK);
  if( expect("ordinary file open",sqlite3_open_v2(path8,&db,
      SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE,observer.zName),SQLITE_OK) ){
    expect("ordinary file transaction",sql(db,
      "CREATE TABLE t(v); BEGIN; INSERT INTO t VALUES(7); COMMIT;"),SQLITE_OK);
    expect("ordinary WAL mode",sql(db,"PRAGMA journal_mode=WAL;"),SQLITE_OK);
    expect("ordinary WAL write",sql(db,"INSERT INTO t VALUES(8);"),SQLITE_OK);
  }
  closeDb(&db);
  if( expect("ordinary file reopen",
      sqlite3_open_v2(path8,&db,SQLITE_OPEN_READONLY,0),SQLITE_OK) )
    check("ordinary readback",scalar(db,"SELECT sum(v) FROM t")==15);
  closeDb(&db);
  check("observer positive open count",openCalls>0);
  check("observer positive delete count",deleteCalls>0);
  expect("control observer unregister",sqlite3_vfs_unregister(&observer),SQLITE_OK);
}
#endif

int wmain(int argc,wchar_t **argv){
  wchar_t root[512],plain[512]; sqlite3 *db=0;
  sqlite3_int64 n=0; unsigned char *image=0; DWORD length;
  if( argc!=2 ){
    fprintf(stderr,"usage: storage-guard.exe NEW_ABSOLUTE_DISPOSABLE_DIRECTORY\n");
    return 2;
  }
  length=GetFullPathNameW(argv[1],512,root,0);
  if( !length || length>=380 || wcscmp(root,argv[1])!=0
   || root[1]!=L':' || root[2]!=L'\\' || !CreateDirectoryW(root,0) ){
    fprintf(stderr,"Require a new absolute local fixture directory; existing paths refused.\n");
    return 2;
  }
  expect("configure storage error-log callback",
    sqlite3_config(SQLITE_CONFIG_LOG,guardLog,0),SQLITE_OK);
  printf("SQLite %s source=%s mode=%s\n",sqlite3_libversion(),sqlite3_sourceid(),
#ifdef EXPECT_UDDL
         "UDDL strict"
#else
         "ordinary control"
#endif
  );
  if( expect("fixture memory open",sqlite3_open(":memory:",&db),SQLITE_OK) ){
    expect("fixture memory schema",sql(db,
      "CREATE TABLE items(row_guid BLOB PRIMARY KEY) WITHOUT ROWID"),SQLITE_OK);
    image=sqlite3_serialize(db,"main",&n,0);
    check("fixture serialization",image!=0 && n>=100 && n<=1048576);
  }
  closeDb(&db);
  if( !image ) return 1;
  join(plain,root,L"existing.db");
  if( !check("write ordinary fixture",writeFixture(plain,image,n)) ){
    sqlite3_free(image); return 1;
  }
  memoryControls(image,n);
#ifdef EXPECT_UDDL
  guardedTests(root,plain,image,n);
#else
  ordinaryTests(root);
#endif
  sqlite3_free(image);
  printf("SUMMARY checks=%d failures=%d\n",checks,failures);
  return failures ? 1 : 0;
}
