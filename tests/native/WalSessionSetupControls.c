/* Isolated call-sequence test: all SQLite APIs are fakes. No files opened. */
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include <stdarg.h>
#include <sqlite3.h>
struct sqlite3 { int unused; };
struct sqlite3_stmt { int unused; };
static sqlite3_stmt stmt;
static int calln, fail_at, bad_value, seed_expected, final_failure, mismatch, expected_no_ckpt;
static void expect(int ok){ if(!ok) mismatch=1; }
int sqlite3_db_config(sqlite3 *db,int op,...){
  va_list args; int no_ckpt; (void)db;
  va_start(args,op); no_ckpt=va_arg(args,int); va_end(args);
  expect(++calln==1 && op==SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE && no_ckpt==expected_no_ckpt);
  return fail_at==1 ? SQLITE_ERROR:SQLITE_OK;
}
int sqlite3_exec(sqlite3 *db,const char *sql,int(*cb)(void*,int,char**,char**),void *arg,char **err){
  (void)db; (void)cb; (void)arg; (void)err;
  ++calln;
  if(calln==2) expect(!strcmp(sql,"PRAGMA synchronous=FULL;PRAGMA cache_spill=OFF;PRAGMA trusted_schema=OFF;"));
  else expect(calln==7 && !strcmp(sql,"BEGIN;SELECT rootpage FROM sqlite_schema LIMIT 1;COMMIT;"));
  return fail_at==calln ? SQLITE_ERROR:SQLITE_OK;
}
int sqlite3_prepare_v2(sqlite3 *db,const char *sql,int len,sqlite3_stmt **out,const char **tail){
  (void)db; (void)tail;
  expect(++calln==3 && len==-1 && !strcmp(sql,seed_expected?"PRAGMA journal_mode=WAL":"PRAGMA journal_mode"));
  if(fail_at==3) return SQLITE_ERROR;
  *out=&stmt; return SQLITE_OK;
}
int sqlite3_step(sqlite3_stmt *s){
  expect(s==&stmt);
  ++calln;
  if(fail_at==calln) return SQLITE_ERROR;
  return calln==4?SQLITE_ROW:SQLITE_DONE;
}
const unsigned char *sqlite3_column_text(sqlite3_stmt *s,int i){
  expect(s==&stmt && calln==4 && i==0);
  return bad_value==1?0:bad_value==2?(const unsigned char*)"delete":(const unsigned char*)"wal";
}
int sqlite3_finalize(sqlite3_stmt *s){
  expect(s==&stmt && (calln==4 || calln==5));
  ++calln;
  return final_failure?SQLITE_ERROR:SQLITE_OK;
}
int sqlite3_close(sqlite3 *db){ (void)db; expect(++calln==2); return fail_at==2 ? SQLITE_BUSY:SQLITE_OK; }
#include "RegisteredWalSession.inc"
static int run(int seed,int fail,int value,int final,int result,int calls){
  sqlite3 db={0};
  int rc;
  calln=mismatch=0; seed_expected=seed; fail_at=fail; bad_value=value; final_failure=final;
  expected_no_ckpt=1;
  rc=uddlConfigureWalSession(&db,seed);
  if(rc!=result || calln!=calls || mismatch){
    printf("FAIL seed=%d fail=%d value=%d final=%d rc=%d calls=%d mismatch=%d\n",seed,fail,value,final,rc,calln,mismatch);
    return 1;
  }
  return 0;
}
static int run_close(int drained,int fail,int result,int calls){
  sqlite3 db={0}; int rc;
  calln=mismatch=0; fail_at=fail; expected_no_ckpt=!drained;
  rc=uddlCloseWalSession(&db,drained);
  if(rc!=result || calln!=calls || mismatch){
    printf("FAIL close drained=%d fail=%d rc=%d calls=%d mismatch=%d\n",drained,fail,rc,calln,mismatch);
    return 1;
  }
  return 0;
}

int main(void){
  int failed=0;
  failed+=run(0,0,0,0,SQLITE_OK,7);
  failed+=run(1,0,0,0,SQLITE_OK,7);
  failed+=run(0,1,0,0,SQLITE_ERROR,1);
  failed+=run(0,2,0,0,SQLITE_ERROR,2);
  failed+=run(0,3,0,0,SQLITE_ERROR,3);
  failed+=run(0,4,0,0,SQLITE_CANTOPEN,5);
  failed+=run(0,0,1,0,SQLITE_CANTOPEN,5);
  failed+=run(0,0,2,0,SQLITE_CANTOPEN,5);
  failed+=run(0,5,0,0,SQLITE_CANTOPEN,6);
  failed+=run(0,0,0,1,SQLITE_IOERR,6);
  failed+=run(0,7,0,0,SQLITE_ERROR,7);
  failed+=run_close(0,0,SQLITE_OK,2);
  failed+=run_close(1,0,SQLITE_OK,2);
  failed+=run_close(1,1,SQLITE_ERROR,1);
  failed+=run_close(0,2,SQLITE_BUSY,2);
  printf("WAL session call-sequence mock: %d/15 passed\n",15-failed);
  return failed?1:0;
}
