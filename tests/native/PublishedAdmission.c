/* Isolated predicate controls. Include the native amalgamation, no service. */
#include "sqlite3.c"
#include <stdio.h>
#define REQUIRE(x) do { if( !(x) ){ fprintf(stderr,"line %d\n",__LINE__); return 1; } } while(0)
int main(void){
  sqlite3 db={0};
  UddlEventBatch batch={0};
  UddlImage unsettled={0};
  u8 *r=db.uddlLast;
  const u32 complete=SQLITE_UDDL_POSSIBLE_SUBMISSION|SQLITE_UDDL_NATIVE_RESULT_KNOWN|
    SQLITE_UDDL_PREPARATION_CONFIRMED|SQLITE_UDDL_ACCEPTANCE_CONFIRMED|
    SQLITE_UDDL_PUBLICATION_COMPLETE|SQLITE_UDDL_FRESH_OBSERVATION;
  db.publicationManaged=3;
  db.uddlConnection=11;
  db.uddlRequest=12;
  db.uddlCaptureAttempted=db.uddlIdentityKnown=db.autoCommit=1;
  db.uddlDiagnosticKnown=db.uddlDiagnosticStored=1;
  db.pUddlFrozen=&batch;
  db.uddlLocalState=2;
  batch.request[0]=1;
  memcpy(r,"UDDLNR01",8);
  uddlPutLittle(r+20,11,8);
  uddlPutLittle(r+28,12,8);
  memcpy(r+36,batch.request,16);
  uddlPutLittle(r+16,complete,4);
  REQUIRE(sqlite3UddlHasRequest(&db) && !uddlMayRetire(&db)); /* lost return */
  db.uddlCommitDelivered=1;
  REQUIRE(uddlMayRetire(&db));
  uddlPutLittle(r+16,complete & ~SQLITE_UDDL_PUBLICATION_COMPLETE,4);
  REQUIRE(!uddlMayRetire(&db)); /* partial */
  uddlPutLittle(r+16,complete,4);
  db.uddlCleanupRc=SQLITE_IOERR;
  REQUIRE(!uddlMayRetire(&db));
  db.uddlCleanupRc=0;
  db.uddlDiagnosticStored=0;
  REQUIRE(!uddlMayRetire(&db));
  db.uddlDiagnosticStored=1;
  db.pUddlFrozenImage=&unsettled; /* No successful pager completion. */
  REQUIRE(!uddlMayRetire(&db));
  db.pUddlFrozenImage=0;
  db.autoCommit=0;
  REQUIRE(!uddlMayRetire(&db));
  db.autoCommit=1;
  r[36]++;
  REQUIRE(!uddlMayRetire(&db));
  puts("PASS retirement predicate only");
  return 0;
}
