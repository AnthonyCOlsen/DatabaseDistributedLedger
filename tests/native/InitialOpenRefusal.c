/* Windows x64 test only. Include each arm's own WAL reader amalgamation.
** Exercise sqlite3_open_v2 and sqlite3_errmsg with a synthetic bridge.
** No installed host, actual database, SQL or managed callback. */
#include "sqlite3.c"
#include <stdio.h>
#include <stdlib.h>

#if !defined(_WIN64) || !defined(UDDL_PROJECTION_NATIVE) || !defined(UDDL_WAL_TARGET_READER)
# error Requires the Windows WAL reader
#endif
#ifndef EXPECT_REFUSAL
# error Specify EXPECT_REFUSAL=0 (stock) or 1 (corrected)
#endif
#define CHECK(x) do{ if(!(x)){fprintf(stderr,"FAIL %d\n",__LINE__);exit(2);} }while(0)
#define GENERIC "UDDL: native target unavailable"
#define TRAILER "; EVENT_LOG_PERSISTENCE_FAILED publication_state=UNKNOWN next_action=WAIT_REPAIR"
#define MAXCODE "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
#define PROJECTOR "UDDL: PROJECTOR_UNAVAILABLE. Close the failed handle and open a fresh connection when the projection is ready."

enum Kind { REFUSED, NO_HOST, EMPTY, INVALID, PADDED, NO_NUL, WRONG_RC, NO_CODE,
            OTHER_RC, LATER, MEMORY };
static const struct Case {
  enum Kind kind;
  const char *token;
  int rc;
  int logRc;
} cases[] = {
  {REFUSED, "AUTHENTICATION_FAILED", 14, 0},
  {REFUSED, "UNLISTED_7", 14, 10},
  {REFUSED, MAXCODE, 14, 13},
  {NO_HOST, "", 14, 0},
  {EMPTY, "", 10, 0},
  {INVALID, "BAD-CODE", 10, 0},
  {PADDED, "BAD", 10, 0},
  {NO_NUL, "", 10, 0},
  {WRONG_RC, "AUTHENTICATION_FAILED", 10, 0},
  {NO_CODE, "", 10, 0},
  {OTHER_RC, "NATIVE_ADAPTER_FAILURE", 1, 0},
  {LATER, "PROJECTOR_UNAVAILABLE", 14, 0},
  {MEMORY, "", 0, 0},
  {REFUSED, "IDENTITY_MISMATCH", 14, 0},
  {NO_HOST, "", 14, 0}
};
static const struct Case *sample;
static int calls, admissions, warnings, closes;

static int __cdecl bridge(const void *input,int n,void *output,int cap){
  const u8 *in = (const u8*)input;
  u8 *out = (u8*)output;
  int op, rc;
  CHECK(n>=32 && cap>=136 && !memcmp(in,"UDDLNA01",8));
  op = (int)uddlGetLittle(in+8,4);
  memset(out,0,cap);
  memcpy(out,"UDDLNR01",8);
  if( op==10 ){
    CHECK(uddlGetLittle(in+12,8)==7);
    closes++;
    uddlPutLittle(out+20,7,8);
    strcpy((char*)out+56,"CONNECTION_CLOSED");
    return SQLITE_OK;
  }
  calls++;
  if( op==1 && sample->kind==LATER ){
    uddlPutLittle(out+20,7,8);
    strcpy((char*)out+56,"CONNECTION_BOUND");
    return SQLITE_OK;
  }
  CHECK(op==(sample->kind==LATER ? 11 : 1));
  rc = sample->kind==OTHER_RC ? SQLITE_ERROR : SQLITE_CANTOPEN;
  out[8] = (u8)rc;
  strcpy((char*)out+56,sample->token);
  switch( sample->kind ){
    case EMPTY: memset(out,0,136); break;
    case INVALID: break;
    case PADDED: out[135] = 'X'; break;
    case NO_NUL: memset(out+56,'A',80); break;
    case WRONG_RC: out[8] = SQLITE_BUSY; break;
    case REFUSED:
      /* Poison flags and handle must never be adopted on operation 1 failure. */
      uddlPutLittle(out+16,SQLITE_UDDL_PUBLICATION_COMPLETE,4);
      uddlPutLittle(out+20,99,8);
      break;
    default: break;
  }
  return rc;
}

static int __cdecl capture(const void *packet,int n,void *unused,int mode){
  if( mode==0 ){
    CHECK(packet && n>8);
    if( strstr((const char*)packet+8,"SQL_ADMISSION_DECIDED") ){
      CHECK(strstr((const char*)packet+8,"REFUSE_OTHER"));
      admissions++;
      return sample->logRc;
    }
  }
  return SQLITE_OK;
}
static BOOL CALLBACK testHost(PINIT_ONCE once,PVOID arg,PVOID *context){
  uddlManagedInvoke = bridge;
  uddlManagedLog = capture;
  return TRUE;
}
static void notice(void *arg,int rc,const char *text){
  if( !strcmp(text,"EVENT_LOG_PERSISTENCE_FAILED") ){
    CHECK(rc==SQLITE_IOERR);
    warnings++;
  }
}
static void releaseTestHandle(sqlite3 *db){
  /* After grading only, retire the simulated failed sink. An unbound sick
  ** handle has no operation pin to reset this latch on close. */
  db->uddlLogFailure = 0;
  CHECK(sqlite3_close(db)==SQLITE_OK);
}
int main(void){
  sqlite3 *held = 0;
  char prior[384] = "";
  unsigned i;
  CHECK(strlen(MAXCODE)==79);
  CHECK(sqlite3_config(SQLITE_CONFIG_LOG,notice,(void*)0)==SQLITE_OK);
  CHECK(InitOnceExecuteOnce(&uddlHostOnce,testHost,0,0));
  for(i=0; i<sizeof(cases)/sizeof(cases[0]); i++){
    sqlite3 *db = 0;
    char expected[384] = GENERIC;
    int rc;
    sample = &cases[i];
    calls = admissions = warnings = 0;
    uddlHostResult = sample->kind==NO_HOST ? SQLITE_CANTOPEN : SQLITE_OK;
    if( sample->kind==MEMORY ){
      rc = sqlite3_open(":memory:",&db);
      strcpy(expected,"not an error");
    }else{
      rc = sqlite3_open_v2("Synthetic.DLDB",&db,SQLITE_OPEN_READONLY,0);
      if( sample->kind==LATER ) strcpy(expected,PROJECTOR);
      if( EXPECT_REFUSAL && sample->kind==REFUSED ){
        sprintf(expected,"UDDL: initial open refused (%s)",sample->token);
      }
    }
    CHECK(db && rc==sample->rc && sqlite3_errcode(db)==rc);
    CHECK(sqlite3_extended_errcode(db)==rc);
    CHECK(calls==(sample->kind==NO_HOST || !rc ? 0 : sample->kind==LATER ? 2 : 1));
    CHECK(admissions==(rc!=0) && warnings==(sample->logRc!=0));
    CHECK(db->uddlLogFailure==sample->logRc);
    CHECK(!uddlGetLittle(db->uddlLast+16,4));
    CHECK(db->uddlConnection==(sample->kind==LATER ? 7 : 0));
    CHECK(db->publicationManaged==(sample->kind==LATER ? 3 : rc ? 2 : 0));
    if( sample->kind!=LATER ) CHECK(!db->uddlLast[56]);
    if( sample->logRc ) strcat(expected,TRAILER);
    CHECK(!strcmp(sqlite3_errmsg(db),expected));
    if( held ){
      CHECK(!strcmp(sqlite3_errmsg(held),prior));
      releaseTestHandle(held);
    }
    printf("%u|%d|%d|%d|%d|%d|%s\n",i+1,rc,calls,admissions,
           db->uddlLogFailure,warnings,sqlite3_errmsg(db));
    strcpy(prior,expected);
    held = db;
  }
  releaseTestHandle(held);
  CHECK(closes==1);
  return sqlite3_shutdown()!=SQLITE_OK;
}
