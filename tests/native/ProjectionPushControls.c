/* Standalone Windows component test only. Include the unmodified fork built
** with UDDL_NATIVE=1. The fixture supplies a private in-memory handle and
** synthetic ABI framing. Admission is decided in the calling test process
** by the actual authenticated managed projection session. */
#include "sqlite3.c"
#include <stdio.h>
typedef int (__cdecl *CheckSession)(const unsigned char*, unsigned char*);
static CheckSession check;
static int retiredPrepare;
static int prepares, steps, refusals, acquired, released, retired, interrupted, aborted;
static int capture(const void *input,int length,void *warning,int kind){
  const char *json;
  if( kind || length<=8 ) return SQLITE_OK;
  json=(const char*)input+8;
  if( strstr(json,"\"event\":\"CONNECTION_RETIRED\"") ) retired++;
  if( strstr(json,"READER_INTERRUPTED") ) interrupted++;
  if( strstr(json,"SQL_ADMISSION_DECIDED") ){
    if( strstr(json,"REFUSE_RETIRED") ){
      aborted++;
      if( strstr(json,"\"operation\":\"PREPARE\"") &&
          strstr(json,"\"diagnostic\":\"REPLAY_CONNECTION_RETIRED\"") ) retiredPrepare++;
    }
    if( strstr(json,"\"disposition\":\"ADMIT\"") ){
      if( strstr(json,"\"operation\":\"PREPARE\"") ) prepares++;
      if( strstr(json,"\"operation\":\"FIRST_STEP\"") ) steps++;
    }else if( strstr(json,"\"native_primary\":5") ) refusals++;
  }
  return SQLITE_OK;
}
static int bridge(const void *input,int length,void *result,int capacity){
  const u8 *in=(const u8*)input;
  u8 *out=(u8*)result;
  memset(out,0,capacity);
  memcpy(out,"UDDLNR01",8);
  memcpy(out+20,in+12,8);
  if( in[8]==10 ){
    memcpy(out+56,"CONNECTION_CLOSED",17);
  }else if( length==64 && capacity>=232 && in[8]==UDDL_ACQUIRE_PROJECTION ){
    int resultCode=check(in+48,out+168);
    if( resultCode ){
      out[8]=(u8)resultCode;
      strcpy((char*)out+56,resultCode==SQLITE_ABORT ? "REPLAY_REOPEN_REQUIRED" : "READ_BARRIER_UNAVAILABLE");
      return resultCode;
    }
    acquired++;
    strcpy((char*)out+56,"PROJECTION_LEASE_ACQUIRED");
    memset(out+136,1,16);
    memcpy(out+152,in+48,16);

  }else if( length==64 && capacity>=232 && in[8]==UDDL_RELEASE_PROJECTION ){
    released++;
    strcpy((char*)out+56,"PROJECTION_LEASE_RELEASED");
    memcpy(out+136,in+32,32);
  }else return SQLITE_MISUSE;
  return SQLITE_OK;
}
static BOOL CALLBACK testHost(PINIT_ONCE once,PVOID parameter,PVOID *context){
  uddlManagedInvoke=bridge;
  uddlManagedLog=capture;
  uddlHostResult=SQLITE_OK;
  return TRUE;
}
#define REQUIRE(x) if(!(x)){rc=__LINE__;goto done;}
/* Synthetic one-row image with the real generation map supplied by
** ProjectionIdentityMap.Encode. No installed client or signer is used. */
__declspec(dllexport) int __cdecl TestImage(u8 *out,int cap,const u8 *map,int len,int value){
  sqlite3 *db=0;
  sqlite3_stmt *stmt=0;
  sqlite3_int64 size=0;
  u8 *data=0;
  int rc=0;
  REQUIRE(sqlite3_open(":memory:",&db)==SQLITE_OK);
  REQUIRE(sqlite3_exec(db,"CREATE TABLE sample(v INTEGER);"
    "PRAGMA writable_schema=ON; CREATE TABLE sqlite_uddl_identity(value BLOB NOT NULL);"
    "PRAGMA writable_schema=OFF;",0,0,0)==SQLITE_OK);
  REQUIRE(sqlite3_prepare_v2(db,"INSERT INTO sample VALUES(?)",-1,&stmt,0)==SQLITE_OK);
  REQUIRE(sqlite3_bind_int(stmt,1,value)==SQLITE_OK && sqlite3_step(stmt)==SQLITE_DONE);
  sqlite3_finalize(stmt); stmt=0;
  REQUIRE(sqlite3_prepare_v2(db,"INSERT INTO sqlite_uddl_identity VALUES(?)",-1,&stmt,0)==SQLITE_OK);
  REQUIRE(sqlite3_bind_blob(stmt,1,map,len,SQLITE_STATIC)==SQLITE_OK && sqlite3_step(stmt)==SQLITE_DONE);
  data=sqlite3_serialize(db,"main",&size,0);
  REQUIRE(data && size>=100 && size<=cap);
  memcpy(out,data,(size_t)size);
  memcpy(out,"UDDL database 1",16);
done:
  sqlite3_free(data);
  if(stmt)sqlite3_finalize(stmt);
  if(db)sqlite3_close(db);
  return rc ? -rc : (int)size;
}

__declspec(dllexport) int __cdecl ProjectionControl(
    const char *fence,const char *path,const u8 *identity,const u8 *generation,
    const u8 *hash,CheckSession callback,int mode){
  sqlite3 *db=0;
  sqlite3_stmt *stmt=0;
  int rc=0,load,finalCode;
  sqlite3_stmt *denied=0;
  int fault=mode==7 || mode==8;
  const char *sql="SELECT v FROM sample";
  check=callback;
  REQUIRE(InitOnceExecuteOnce(&uddlHostOnce,testHost,0,0));
  REQUIRE(sqlite3_open(":memory:",&db)==SQLITE_OK);
  db->pUddlOperationMutex=sqlite3MutexAlloc(SQLITE_MUTEX_RECURSIVE);
  REQUIRE(db->pUddlOperationMutex);
  db->zUddlProjectionFence=sqlite3DbStrDup(db,fence);
  db->zUddlProjectionPath=sqlite3DbStrDup(db,path);
  REQUIRE(db->zUddlProjectionFence && db->zUddlProjectionPath);
  db->publicationManaged=2;
  db->uddlConnection=1;
  db->uddlIdentityKnown=1;
  memcpy(db->uddlIdentity,identity,144);
  memcpy(db->uddlProjectionGeneration,generation,16);
  memcpy(db->uddlProjectionHash,hash,64);
  sqlite3_mutex_enter(db->mutex);
  load=uddlOpenProjectionFence(db);
  if(!load)load=uddlProjectionImage(db,path,hash,0);
  if(!load)load=uddlCaptureProjection(db,generation);
  sqlite3_mutex_leave(db->mutex);
  if(load)fprintf(stderr,"load rc=%d\n",load);
  REQUIRE(load==SQLITE_OK && uddlCloseProjectionFence(db)==SQLITE_OK);
  db->publicationManaged=3;
  REQUIRE(sqlite3_prepare_v2(db,sql,-1,&stmt,0)==SQLITE_OK);
  REQUIRE(sqlite3_step(stmt)==SQLITE_ROW && sqlite3_column_int(stmt,0)==(mode==5 ? 84 : 42));
  REQUIRE(sqlite3_step(stmt)==SQLITE_DONE);
  finalCode=sqlite3_finalize(stmt); stmt=0;
  REQUIRE(finalCode==SQLITE_OK);
  REQUIRE(prepares==1 && steps==1 && acquired>=2 && acquired==released);
  REQUIRE(!db->pUddlProjectionFence);
  if(mode==5)goto done;
  if(mode==1) REQUIRE(sqlite3_prepare_v2(db,sql,-1,&stmt,0)==SQLITE_OK);
  if(mode==2 || mode==6){
    REQUIRE(sqlite3_prepare_v2(db,"SELECT v FROM sample UNION ALL SELECT 99",-1,&stmt,0)==SQLITE_OK);
    REQUIRE(sqlite3_step(stmt)==SQLITE_ROW && sqlite3_column_int(stmt,0)==42);
    REQUIRE(db->pUddlProjectionFence);
  }
  if(fault){
    /* This process holds only the isolated component connection. No change
    ** to OS limits. Refuse an existing SQLite budget rather than relax it. */
    sqlite3_int64 used,cap,prior,seen;
    int stepCode,extended,before,after;
    REQUIRE(sqlite3_prepare_v2(db,
      "SELECT v FROM sample UNION ALL SELECT v || ?1 FROM sample",
      -1,&stmt,0)==SQLITE_OK);
    /* No application SQL functions. A bound zero blob stays compact until
    ** OP_Concat expands its right operand in the second SELECT. */
    REQUIRE(sqlite3_bind_zeroblob(stmt,1,4194304)==SQLITE_OK);
    REQUIRE(sqlite3_stmt_readonly(stmt) && sqlite3_step(stmt)==SQLITE_ROW);
    REQUIRE(sqlite3_column_int(stmt,0)==42 && sqlite3_stmt_busy(stmt));
    REQUIRE(sqlite3_get_autocommit(db) && sqlite3_txn_state(db,"main")==SQLITE_TXN_READ);
    REQUIRE(db->pUddlProjectionFence && !db->uddlProjectionRetired);
    REQUIRE(sqlite3_hard_heap_limit64(-1)==0 && sqlite3_soft_heap_limit64(-1)==0);
    used=sqlite3_memory_used();
    REQUIRE(used>0 && used<3*1024*1024);
    cap=used+1024*1024;
    before=sqlite3_stmt_status(stmt,SQLITE_STMTSTATUS_VM_STEP,0);
    prior=sqlite3_hard_heap_limit64(cap);
    stepCode=sqlite3_step(stmt);
    extended=sqlite3_extended_errcode(db);
    seen=sqlite3_hard_heap_limit64(prior);
    sqlite3_soft_heap_limit64(0);
    after=sqlite3_stmt_status(stmt,SQLITE_STMTSTATUS_VM_STEP,0);
    REQUIRE(prior==0 && seen==cap && sqlite3_hard_heap_limit64(-1)==0 &&
            sqlite3_soft_heap_limit64(-1)==0);
    REQUIRE(stepCode==SQLITE_NOMEM && extended==stepCode && after>before);
    REQUIRE(sqlite3_get_autocommit(db) && sqlite3_txn_state(db,"main")==SQLITE_TXN_NONE);
    REQUIRE(!sqlite3_stmt_busy(stmt) && !db->pUddlProjectionFence && acquired==released);
    REQUIRE(!retired && !interrupted && !db->uddlProjectionRetired && !sqlite3UddlHasRequest(db));
    puts("NATIVE_NOMEM_READY");
  }else{
    puts("NATIVE_READY");
  }
  fflush(stdout);
  REQUIRE(getchar()=='x');
  if(fault){
    int cleanupCode,closeCode;
    /* A separate, genuinely denied prepare observes the pushed retirement
    ** before cleanup. Never step the failed statement a second time. */
    REQUIRE(sqlite3_prepare_v2(db,sql,-1,&denied,0)==SQLITE_ABORT && !denied);
    REQUIRE(db->uddlProjectionRetired && retired==1 && aborted==1 && !interrupted);
    REQUIRE(sqlite3_extended_errcode(db)==SQLITE_ABORT && retiredPrepare==1);
    if(mode==7){
      cleanupCode=sqlite3_reset(stmt);
      REQUIRE(!sqlite3_stmt_busy(stmt));
    }else{
      cleanupCode=sqlite3_finalize(stmt); stmt=0;
    }
    REQUIRE(cleanupCode==SQLITE_NOMEM && sqlite3_extended_errcode(db)==cleanupCode);
    REQUIRE(sqlite3_get_autocommit(db) && sqlite3_txn_state(db,"main")==SQLITE_TXN_NONE);
    if(stmt){
      finalCode=sqlite3_finalize(stmt); stmt=0;
      REQUIRE(finalCode==SQLITE_OK);
    }
    REQUIRE(!sqlite3_next_stmt(db,0) && db->uddlProjectionRetired &&
            !db->pUddlProjectionFence && acquired==released && !sqlite3UddlHasRequest(db));
    closeCode=sqlite3_close(db);
    db=0; /* Never probe or retry after the terminal close attempt. */
    REQUIRE(closeCode==SQLITE_OK);
    puts(mode==7 ? "NOMEM_RESET_CLOSED" : "NOMEM_FINALIZE_CLOSED");
    fflush(stdout);
    return 0;
  }
  if(mode==1 || mode==2){
    int expected=mode==2 ? SQLITE_INTERRUPT : SQLITE_ABORT;
    REQUIRE(sqlite3_step(stmt)==expected);
    REQUIRE(retired==1 && interrupted==(mode==2) && aborted==(mode==1));
    REQUIRE(sqlite3_reset(stmt)==expected);
    REQUIRE(sqlite3_step(stmt)==SQLITE_ABORT);
    REQUIRE(sqlite3_finalize(stmt)==SQLITE_ABORT);
    stmt=0;
  }else if(mode==3){
    REQUIRE(sqlite3_prepare_v2(db,sql,-1,&stmt,0)==SQLITE_BUSY && !stmt);
    REQUIRE(sqlite3_prepare_v2(db,sql,-1,&stmt,0)==SQLITE_BUSY && !stmt);
    REQUIRE(refusals==2 && !retired && !interrupted && !db->uddlProjectionRetired);
  }else if(mode==4 || mode==6){
    if(mode==4)REQUIRE(sqlite3_prepare_v2(db,sql,-1,&stmt,0)==SQLITE_OK);
    REQUIRE(sqlite3_step(stmt)==SQLITE_ROW && sqlite3_column_int(stmt,0)==(mode==4 ? 84 : 99));
    REQUIRE(sqlite3_step(stmt)==SQLITE_DONE);
    REQUIRE(sqlite3_finalize(stmt)==SQLITE_OK);
    stmt=0;
    REQUIRE(!retired && !interrupted && !db->uddlProjectionRetired);
  }else{
    REQUIRE(sqlite3_prepare_v2(db,sql,-1,&stmt,0)==SQLITE_ABORT && !stmt);
    REQUIRE(retired==1 && aborted==1 && db->uddlProjectionRetired);
  }
  REQUIRE(!db->pUddlProjectionFence);
done:
  if(denied)sqlite3_finalize(denied);
  if(rc && db)fprintf(stderr,"component line=%d rc=%d msg=%s prepare=%d step=%d refused=%d retired=%d interrupt=%d aborted=%d\n",rc,sqlite3_errcode(db),sqlite3_errmsg(db),prepares,steps,refusals,retired,interrupted,aborted);
  if(stmt)sqlite3_finalize(stmt);
  if(db)sqlite3_close(db);
  return rc;
}
