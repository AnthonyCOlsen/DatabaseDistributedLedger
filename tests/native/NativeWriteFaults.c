/* Standalone native component test. One process, one private writable
** memdb, one INSERT under observation. Never link this into the package. */
#include "sqlite3.c"
#include <stdio.h>

#if !defined(SQLITE_ENABLE_UDDL_NATIVE) || !defined(SQLITE_ENABLE_UDDL_STEP2A) \
 || defined(SQLITE_UNTESTABLE) || defined(SQLITE_OMIT_DESERIALIZE)
# error Requires the testable UDDL native amalgamation with deserialize
#endif

enum { PAGE_BYTES=4096, SMALL_CAP=4*PAGE_BYTES, LARGE_CAP=256*PAGE_BYTES };
static const unsigned char payload[16*PAGE_BYTES] = { 7, 0, 255 };
static const unsigned char seedBlobs[][3] = {{0,1,255}, {2,0,3}, {4,5,0}};
static const char *const seedLabels[] = {"red","green","blue"};

static struct {
  Pager *pager;
  MemFile *file;
  sqlite3_int64 limit;
  int inject, installed, armed, points, fired, valid;
  u32 initialWrites, requiredPages;
} probe;

/* FAULT_INSTALL calls back with 0 at installation. Observe the unmodified
** pager at 400 without making a reentrant database call. Only IOERR asks
** SQLite to fault. FULL must come from the real resizable store. */
static int observeCommit(int id){
  if( id==0 ){
    probe.installed++;
    return 73;
  }
  if( id==400 ){
    const Pager *p = probe.pager;
    const MemStore *s = probe.file->pStore;
    probe.points++;
    probe.initialWrites = p->aStat[PAGER_STAT_WRITE];
    probe.requiredPages = p->dbSize;
    probe.valid = probe.armed && probe.points==1
      && p->fd==&probe.file->base && p->fd->pMethods==&memdb_io_methods
      && p->fd->pMethods->xWrite==memdbWrite && p->memVfs && !p->tempFile
      && p->eState==PAGER_WRITER_CACHEMOD && p->errCode==SQLITE_OK
      && p->journalMode==PAGER_JOURNALMODE_MEMORY
      && p->pageSize==PAGE_BYTES && p->dbSize<=p->mxPgno
      && p->dbOrigSize==2 && p->dbSize>SMALL_CAP/PAGE_BYTES
      && (sqlite3_int64)p->dbSize*PAGE_BYTES<=LARGE_CAP
      && !p->aStat[PAGER_STAT_SPILL] && !s->zFName && !s->nMmap
      && s->mFlags==(SQLITE_DESERIALIZE_FREEONCLOSE|SQLITE_DESERIALIZE_RESIZEABLE)
      && s->sz==2*PAGE_BYTES && s->szAlloc==s->sz && s->szMax==probe.limit;
    if( probe.inject && probe.valid ){
      probe.fired++;
      return 1;
    }
  }
  return 0;
}

static int privateOnly(sqlite3 *db){
  return db->publicationManaged==0 && !db->pUddlFrozen
      && !db->uddlCaptureAttempted && !db->uddlRequest && db->nDb==2;
}

/* Read the surviving transaction using another statement on the live handle.
** Preserve the typed baseline from DeveloperTests/installed/client.c. */
static int readback(sqlite3 *db, int count){
  sqlite3_stmt *q = 0;
  int i, ok = sqlite3_prepare_v2(db,
    "SELECT i,t,v FROM samples ORDER BY i",-1,&q,0)==SQLITE_OK;
  for(i=0; ok && i<count; i++){
    const unsigned char *text;
    const void *bytes;
    const char *label = i<3 ? seedLabels[i] : (i==3 ? "four" : "five");
    int n = i<3 ? 3 : (int)sizeof(payload);
    ok = sqlite3_step(q)==SQLITE_ROW && sqlite3_column_type(q,0)==SQLITE_INTEGER
      && sqlite3_column_int(q,0)==i+1 && sqlite3_column_type(q,1)==SQLITE_TEXT
      && sqlite3_column_type(q,2)==SQLITE_BLOB;
    if( !ok ) break;
    text = sqlite3_column_text(q,1);
    bytes = sqlite3_column_blob(q,2);
    ok = text && !strcmp((const char*)text,label) && bytes
      && sqlite3_column_bytes(q,2)==n
      && !memcmp(bytes, i<3 ? seedBlobs[i] : payload, n);
  }
  if( ok ) ok = sqlite3_step(q)==SQLITE_DONE;
  return sqlite3_finalize(q)==SQLITE_OK && ok;
}

static int reportError(sqlite3 *db, const char *op, int rc, int expected){
  int primary = sqlite3_errcode(db);
  int extended = sqlite3_extended_errcode(db);
  printf("%s rc=%d primary=%d extended=%d\n",op,rc,primary,extended);
  return rc==expected && primary==expected && extended==expected;
}

#define REQUIRE(x) do { if( !(x) ){ \
  fprintf(stderr,"HOLD check=%d\n",__LINE__); goto cleanup; \
} } while(0)

int main(int argc, char **argv){
  sqlite3 *db = 0;
  sqlite3_stmt *st = 0;
  unsigned char *image = 0;
  unsigned char original[2*PAGE_BYTES];
  sqlite3_int64 n = 0;
  MemStore *store;
  int expected, unread, reset, first, rc, origin, passed = 0;
  int hook = 0, finalRc = -1, resetRc = -1, stepRc = -1;
  u32 writes;
  if( argc!=3 ) return 2;
  if( !strcmp(argv[1],"ioerr") ) expected = SQLITE_IOERR;
  else if( !strcmp(argv[1],"full") ) expected = SQLITE_FULL;
  else if( !strcmp(argv[1],"ok") ) expected = SQLITE_OK;
  else return 2;
  if( !strcmp(argv[2],"step-reset") ){ unread=0; reset=1; }
  else if( !strcmp(argv[2],"step-finalize") ){ unread=0; reset=0; }
  else if( !strcmp(argv[2],"unread-reset") ){ unread=1; reset=1; }
  else if( !strcmp(argv[2],"unread-finalize") ){ unread=1; reset=0; }
  else return 2;

  probe.inject = expected==SQLITE_IOERR;
  probe.limit = expected==SQLITE_FULL ? SMALL_CAP : LARGE_CAP;
  REQUIRE(sqlite3_config(SQLITE_CONFIG_MEMDB_MAXSIZE,probe.limit)==SQLITE_OK);
  REQUIRE(sqlite3_initialize()==SQLITE_OK);
  REQUIRE(sqlite3_open_v2(":memory:",&db,
    SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE,0)==SQLITE_OK);
  REQUIRE(privateOnly(db));
  REQUIRE(sqlite3_exec(db,
    "PRAGMA page_size=4096;"
    "CREATE TABLE samples(i INTEGER,t TEXT,v BLOB);"
    "INSERT INTO samples VALUES(1,'red',x'0001ff'),"
    "(2,'green',x'020003'),(3,'blue',x'040500');",0,0,0)==SQLITE_OK);
  image = sqlite3_serialize(db,"main",&n,0);
  REQUIRE(image && n==sizeof(original));
  memcpy(original,image,sizeof(original));
  rc = sqlite3_deserialize(db,"main",image,n,n,
    SQLITE_DESERIALIZE_FREEONCLOSE|SQLITE_DESERIALIZE_RESIZEABLE);
  image = 0; /* FREEONCLOSE also transfers ownership on failure. */
  REQUIRE(rc==SQLITE_OK && privateOnly(db) && !sqlite3_db_readonly(db,"main"));
  REQUIRE(readback(db,3) && sqlite3_get_autocommit(db));
  probe.file = memdbFromDbSchema(db,"main");
  REQUIRE(probe.file && probe.file->pStore);
  store = probe.file->pStore;
  probe.pager = sqlite3BtreePager(db->aDb[0].pBt);
  REQUIRE(probe.pager && store->szMax==probe.limit);
  REQUIRE(sqlite3_prepare_v2(db,
    "INSERT INTO samples VALUES(4,'four',?1),(5,'five',?1) RETURNING i",
    -1,&st,0)==SQLITE_OK);
  REQUIRE(!sqlite3_stmt_readonly(st));
  REQUIRE(sqlite3_bind_blob(st,1,payload,sizeof(payload),SQLITE_STATIC)==SQLITE_OK);
  rc = sqlite3_test_control(SQLITE_TESTCTRL_FAULT_INSTALL,observeCommit);
  hook = 1;
  REQUIRE(rc==73 && probe.installed==1);
  REQUIRE(sqlite3_step(st)==SQLITE_ROW && sqlite3_column_type(st,0)==SQLITE_INTEGER);
  first = sqlite3_column_int(st,0);
  REQUIRE(first==4 || first==5);
  if( !unread ){
    REQUIRE(sqlite3_step(st)==SQLITE_ROW && sqlite3_column_type(st,0)==SQLITE_INTEGER);
    REQUIRE(sqlite3_column_int(st,0)==9-first);
  }
  REQUIRE(!probe.points && sqlite3_stmt_busy(st) && sqlite3_get_autocommit(db));
  REQUIRE(sqlite3_txn_state(db,"main")==SQLITE_TXN_WRITE && privateOnly(db));
  REQUIRE(sqlite3_txn_state(db,"temp")==SQLITE_TXN_NONE);
  probe.armed = 1;
  if( !unread ){
    stepRc = sqlite3_step(st);
    REQUIRE(expected ? reportError(db,"step",stepRc,expected) : stepRc==SQLITE_DONE);
    REQUIRE(!sqlite3_stmt_busy(st) && sqlite3_next_stmt(db,0)==st);
    REQUIRE(probe.points==1 && sqlite3_get_autocommit(db));
    REQUIRE(sqlite3_txn_state(db,"main")==SQLITE_TXN_NONE);
  }
  if( reset ){
    resetRc = sqlite3_reset(st);
    REQUIRE(expected ? reportError(db,"reset",resetRc,expected) : resetRc==SQLITE_OK);
    REQUIRE(probe.points==1 && sqlite3_next_stmt(db,0)==st && !sqlite3_stmt_busy(st));
    REQUIRE(sqlite3_get_autocommit(db) && sqlite3_txn_state(db,"main")==SQLITE_TXN_NONE);
  }
  finalRc = sqlite3_finalize(st);
  st = 0;
  REQUIRE((!reset && expected) ? reportError(db,"finalize",finalRc,expected) : finalRc==SQLITE_OK);
  probe.armed = 0;
  REQUIRE(!sqlite3_next_stmt(db,0) && sqlite3_get_autocommit(db));
  REQUIRE(sqlite3_txn_state(db,"main")==SQLITE_TXN_NONE && privateOnly(db));
  REQUIRE(probe.points==1 && probe.valid && probe.fired==probe.inject);
  REQUIRE(memdbFromDbSchema(db,"main")==probe.file && probe.file->pStore==store);
  writes = probe.pager->aStat[PAGER_STAT_WRITE] - probe.initialWrites;
  printf("phase400=%d injected=%d pages=%u writes=%u allocation=%lld limit=%lld\n",
    probe.points,probe.fired,probe.requiredPages,writes,store->szAlloc,store->szMax);
  /* pager_write_pagelist counts the failing xWrite too. Pages 1..4 fit,
  ** 5 crosses the cap. Allocation growth survives the rollback truncate.
  ** A page-count refusal or a non-resizable buffer cannot satisfy this. */
  if( expected==SQLITE_FULL ){
    origin = writes==5 && store->szAlloc==SMALL_CAP && !store->nMmap;
  }else if( expected==SQLITE_IOERR ){
    origin = !writes && store->szAlloc==sizeof(original);
  }else{
    origin = writes>5 && store->sz>SMALL_CAP;
  }
  REQUIRE(origin && store->szMax==probe.limit && !probe.pager->aStat[PAGER_STAT_SPILL]);
  if( expected ){
    REQUIRE(store->sz==sizeof(original) && !memcmp(original,store->aData,sizeof(original)));
  }
  REQUIRE(readback(db,expected ? 3 : 5) && privateOnly(db) && probe.points==1);
  passed = 1;

cleanup:
  probe.armed = 0;
  if( hook && sqlite3_test_control(SQLITE_TESTCTRL_FAULT_INSTALL,(int(*)(int))0)!=0 )
    passed = 0;
  if( st ) finalRc = sqlite3_finalize(st);
  if( image ) sqlite3_free(image);
  rc = db ? sqlite3_close(db) : -1;
  printf("terminal_step=%d reset=%d finalize=%d close=%d\n",stepRc,resetRc,finalRc,rc);
  if( rc!=SQLITE_OK ) passed = 0;
  if( rc==SQLITE_OK && sqlite3_shutdown()!=SQLITE_OK ) passed = 0;
  if( passed ) printf("PASS %s %s PRIVATE_MEMDB NO_PUBLICATION\n",argv[1],argv[2]);
  return passed ? 0 : 1;
}
