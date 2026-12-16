/* Synthetic public-API function guard regression. Memory databases only. */
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "sqlite3.h"

static int checks, failures, logEvents, blockEvents, triggerEvents, logFailure;
static int scalarCalls, stepCalls, finalCalls, valueCalls, inverseCalls;
static FILE *exceptionLog;

static void check(const char *name, int ok){
  ++checks;
  if( !ok ) ++failures;
  printf("%s %s\n",ok ? "PASS" : "FAIL",name);
}
static void errorLog(void *unused,int code,const char *message){
  (void)unused;
  ++logEvents;
  if( code==SQLITE_AUTH && strstr(message,"SQL functions are unsupported") )
    ++blockEvents;
  if( code==SQLITE_AUTH && strstr(message,"SQL triggers are unsupported") )
    ++triggerEvents;
  if( fprintf(exceptionLog,"code=%d message=%s\n",code,message)<0 )
    logFailure=1;
}
static void scalarFunction(sqlite3_context *c,int n,sqlite3_value **v){
  (void)n; (void)v; ++scalarCalls; sqlite3_result_int(c,1);
}
static void aggregateStep(sqlite3_context *c,int n,sqlite3_value **v){
  int *state;
  (void)n; (void)v; ++stepCalls;
  state=(int*)sqlite3_aggregate_context(c,sizeof(int));
  if( state ) ++*state;
  else sqlite3_result_error_nomem(c);
}
static void aggregateFinal(sqlite3_context *c){
  int *state=(int*)sqlite3_aggregate_context(c,0);
  ++finalCalls; sqlite3_result_int(c,state ? *state : 0);
}
static void windowValue(sqlite3_context *c){
  int *state=(int*)sqlite3_aggregate_context(c,0);
  ++valueCalls; sqlite3_result_int(c,state ? *state : 0);
}
static void windowInverse(sqlite3_context *c,int n,sqlite3_value **v){
  int *state;
  (void)n; (void)v; ++inverseCalls;
  state=(int*)sqlite3_aggregate_context(c,0);
  if( state ) --*state;
}
static int callbackCount(void){
  return scalarCalls+stepCalls+finalCalls+valueCalls+inverseCalls;
}
/* Modes: v2, v3, UTF16-v2, exec, legacy prepare, legacy UTF16. */
static int execute(sqlite3 *db,const char *sql,int mode){
  sqlite3_stmt *stmt=0;
  int rc,finalRc;
  wchar_t wide[1024];
  char *error=0;
  if( mode==3 ){
    rc=sqlite3_exec(db,sql,0,0,&error);
    if( error ) printf("ERROR %s\n",error);
    sqlite3_free(error);
    return rc;
  }
  if( mode==2 || mode==5 ){
    if( !MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,sql,-1,wide,1024) )
      return SQLITE_MISUSE;
    rc=mode==5 ? sqlite3_prepare16(db,wide,-1,&stmt,0)
               : sqlite3_prepare16_v2(db,wide,-1,&stmt,0);
  }else if( mode==4 ){
    rc=sqlite3_prepare(db,sql,-1,&stmt,0);
  }else if( mode==1 ){
    rc=sqlite3_prepare_v3(db,sql,-1,SQLITE_PREPARE_PERSISTENT,&stmt,0);
  }else{
    rc=sqlite3_prepare_v2(db,sql,-1,&stmt,0);
  }
  if( rc==SQLITE_OK ){
    do { rc=sqlite3_step(stmt); } while( rc==SQLITE_ROW );
    if( rc==SQLITE_DONE ) rc=SQLITE_OK;
  }
  if( rc!=SQLITE_OK ) printf("ERROR %s\n",sqlite3_errmsg(db));
  finalRc=sqlite3_finalize(stmt);
  return rc==SQLITE_OK ? finalRc : rc;
}
static void functionCase(sqlite3 *db,const char *name,const char *sql,int mode){
  int beforeLog=blockEvents,beforeCallbacks=callbackCount();
  int rc=execute(db,sql,mode);
  printf("RESULT %s mode=%d rc=%d logDelta=%d callbackDelta=%d\n",
         name,mode,rc,blockEvents-beforeLog,callbackCount()-beforeCallbacks);
#ifdef EXPECT_UDDL
  check(name,rc==SQLITE_AUTH);
  check("rejection reaches configured exception log",blockEvents>beforeLog);
  check("rejected call invokes no application function",callbackCount()==beforeCallbacks);
#else
  check(name,rc==SQLITE_OK);
  check("control has no function-block event",blockEvents==beforeLog);
#endif
}
/* Use valid definitions and exercise each trigger in the ordinary build. */
static void triggerCases(void){
  static const struct { const char *definition, *mutation; } cases[]={
    {"CREATE TRIGGER tr BEFORE INSERT ON source BEGIN INSERT INTO effects VALUES(1); END",
     "INSERT INTO source VALUES(2)"},
    {"CREATE TRIGGER tr AFTER UPDATE ON source BEGIN INSERT INTO effects VALUES(1); END",
     "UPDATE source SET v=2"},
    {"CREATE TRIGGER tr AFTER DELETE ON source BEGIN INSERT INTO effects VALUES(1); END",
     "DELETE FROM source"},
    {"CREATE TEMP TRIGGER tr AFTER INSERT ON source BEGIN INSERT INTO effects VALUES(1); END",
     "INSERT INTO source VALUES(2)"},
    {"CREATE TRIGGER tr INSTEAD OF INSERT ON source_view BEGIN INSERT INTO effects VALUES(1); END",
     "INSERT INTO source_view VALUES(2)"}
  };
  int i;
  for(i=0;i<(int)(sizeof(cases)/sizeof(cases[0]));i++){
    sqlite3 *db=0;
    int before,rc=sqlite3_open(":memory:",&db);
    check("trigger isolated memory connection",rc==SQLITE_OK);
    if( rc==SQLITE_OK ){
      rc=execute(db,
        "CREATE TABLE source(v); INSERT INTO source VALUES(1);"
        "CREATE TABLE effects(v); CREATE VIEW source_view AS SELECT v FROM source;",3);
      check("trigger fixture",rc==SQLITE_OK);
    }
    if( rc==SQLITE_OK ){
      before=triggerEvents;
      rc=execute(db,cases[i].definition,i%4);
      printf("RESULT trigger-form=%d rc=%d logDelta=%d\n",i,rc,triggerEvents-before);
#ifdef EXPECT_UDDL
      check("UDDL trigger definition rejected",rc==SQLITE_AUTH);
      check("UDDL trigger rejection logged",triggerEvents>before);
#else
      check("ordinary trigger definition",rc==SQLITE_OK);
      check("no trigger rejection logged",triggerEvents==before);
      if( rc==SQLITE_OK ){
        sqlite3_stmt *s=0;
        check("ordinary trigger invocation",execute(db,cases[i].mutation,3)==SQLITE_OK);
        rc=sqlite3_prepare_v2(db,"SELECT v FROM effects",-1,&s,0);
        check("trigger effect prepare",rc==SQLITE_OK);
        if( rc==SQLITE_OK ){
          rc=sqlite3_step(s);
          check("ordinary trigger effect observed",rc==SQLITE_ROW);
          if( rc==SQLITE_ROW ){
            check("ordinary trigger exact value",sqlite3_column_int(s,0)==1);
            check("one ordinary trigger effect",sqlite3_step(s)==SQLITE_DONE);
          }
        }
        check("trigger effect finalize",sqlite3_finalize(s)==SQLITE_OK);
      }
#endif
    }
    check("close trigger fixture",sqlite3_close(db)==SQLITE_OK);
  }
}
static void procedureCases(sqlite3 *db){
  static const char *forms[]={
    "CREATE PROCEDURE p AS SELECT 1", "CALL p()", "EXEC p",
    "CREATE FUNCTION f() RETURNS INTEGER BEGIN RETURN 1; END"
  };
  int i;
  for(i=0;i<(int)(sizeof(forms)/sizeof(forms[0]));i++){
    int before=logEvents;
    int rc=execute(db,forms[i],i);
    printf("RESULT unsupported-procedure-form=%d rc=%d logDelta=%d\n",i,rc,logEvents-before);
    check("native procedure/function-definition syntax unsupported",rc==SQLITE_ERROR);
    check("unsupported syntax logged",logEvents>before);
  }
}
int wmain(int argc,wchar_t **argv){
  wchar_t path[1024];
  DWORD n;
  sqlite3 *db=0;
  sqlite3_stmt *positive=0;
  int rc,i;
  if( argc!=2 ){
    fprintf(stderr,"usage: function-guard.exe NEW_ABSOLUTE_EXCEPTION_LOG\n");
    return 2;
  }
  n=GetFullPathNameW(argv[1],1024,path,0);
  if( !n || n>=1024 || wcscmp(path,argv[1])!=0
   || path[1]!=L':' || path[2]!=L'\\'
   || !(exceptionLog=_wfopen(path,L"wbx")) ){
    fprintf(stderr,"Require a fresh absolute log file in a disposable existing directory.\n");
    return 2;
  }
  rc=sqlite3_config(SQLITE_CONFIG_LOG,errorLog,0);
  check("configure native exception-log callback",rc==SQLITE_OK);
  if( rc!=SQLITE_OK ){ fclose(exceptionLog); return 1; }
  printf("SQLite %s source=%s mode=%s\n",sqlite3_libversion(),sqlite3_sourceid(),
#ifdef EXPECT_UDDL
         "UDDL functions disabled"
#else
         "ordinary control"
#endif
  );
  rc=sqlite3_open(":memory:",&db);
  check("memory open",rc==SQLITE_OK);
  if( rc!=SQLITE_OK ){
    sqlite3_close(db); fclose(exceptionLog); return 1;
  }
  check("function-free schema and rows",execute(db,
    "CREATE TABLE t(v INTEGER); INSERT INTO t VALUES(1),(2),(3);"
    "CREATE TABLE empty(v INTEGER);",3)==SQLITE_OK);
  check("scalar registration",sqlite3_create_function_v2(db,"uddl_scalar",1,
    SQLITE_UTF8|SQLITE_DETERMINISTIC,0,scalarFunction,0,0,0)==SQLITE_OK);
  check("aggregate registration",sqlite3_create_function_v2(db,"uddl_aggregate",1,
    SQLITE_UTF8,0,0,aggregateStep,aggregateFinal,0)==SQLITE_OK);
  check("window registration",sqlite3_create_window_function(db,"uddl_window",1,
    SQLITE_UTF8,0,aggregateStep,aggregateFinal,windowValue,windowInverse,0)==SQLITE_OK);

  functionCase(db,"builtin scalar length","SELECT length('abc')",0);
  functionCase(db,"builtin scalar abs","SELECT abs(-7)",1);
  functionCase(db,"inline coalesce","SELECT coalesce(NULL,1)",0);
  functionCase(db,"inline ifnull","SELECT ifnull(NULL,1)",0);
  functionCase(db,"inline likely","SELECT likely(1)",0);
  functionCase(db,"aggregate count","SELECT count(*) FROM t",0);
  functionCase(db,"aggregate sum","SELECT sum(v) FROM t",0);
  functionCase(db,"empty aggregate","SELECT count(*) FROM empty",0);
  functionCase(db,"builtin window","SELECT row_number() OVER () FROM t",0);
  functionCase(db,"timestamp keyword","SELECT CURRENT_TIMESTAMP",0);
  functionCase(db,"LIKE operator function","SELECT 'abc' LIKE 'a%'",0);
  functionCase(db,"table-valued JSON function","SELECT * FROM json_each('[1]')",0);
  functionCase(db,"table-valued PRAGMA function","SELECT * FROM pragma_table_info('t')",0);
  functionCase(db,"eponymous function without parentheses","SELECT * FROM json_each",0);
  for(i=0;i<6;i++)
    functionCase(db,"application scalar entry point","SELECT uddl_scalar(1)",i);
  functionCase(db,"application aggregate","SELECT uddl_aggregate(v) FROM t",0);
  functionCase(db,"application empty aggregate","SELECT uddl_aggregate(v) FROM empty",0);
  functionCase(db,"application window",
    "SELECT uddl_window(v) OVER (ORDER BY v ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) FROM t",0);
  functionCase(db,"unused CASE function",
    "SELECT CASE WHEN 0 THEN uddl_scalar(1) ELSE 1 END",0);
  functionCase(db,"function default",
    "CREATE TABLE defaults(v DEFAULT (abs(-2))); INSERT INTO defaults DEFAULT VALUES",3);
  functionCase(db,"function CHECK",
    "CREATE TABLE checked(v CHECK(uddl_scalar(v)>0)); INSERT INTO checked VALUES(1)",3);
  functionCase(db,"generated column function",
    "CREATE TABLE generated(v, x AS (uddl_scalar(v))); INSERT INTO generated(v) VALUES(1)",3);
  functionCase(db,"index expression function","CREATE INDEX ix ON t(uddl_scalar(v))",3);

  functionCase(db,"inline default",
    "CREATE TABLE inline_default(v DEFAULT (coalesce(NULL,1))); INSERT INTO inline_default DEFAULT VALUES",3);
  functionCase(db,"ALTER internal SQL helpers","ALTER TABLE t ADD COLUMN added INTEGER",3);
  check("unrelated constraint keeps its error code",execute(db,
    "CREATE TABLE constrained(v UNIQUE); INSERT INTO constrained VALUES(1); INSERT INTO constrained VALUES(1)",3)==SQLITE_CONSTRAINT);

  rc=sqlite3_prepare_v2(db,"SELECT CAST('12' AS INTEGER)+3",-1,&positive,0);
  check("literal arithmetic and CAST prepare",rc==SQLITE_OK);
  if( rc==SQLITE_OK ){
    check("literal arithmetic and CAST row",sqlite3_step(positive)==SQLITE_ROW);
    check("literal arithmetic and CAST value",sqlite3_column_int(positive,0)==15);
    check("literal arithmetic and CAST complete",sqlite3_step(positive)==SQLITE_DONE);
  }
  check("positive finalize",sqlite3_finalize(positive)==SQLITE_OK);
  procedureCases(db);
  check("close memory handle",sqlite3_close(db)==SQLITE_OK);
  triggerCases();
#ifdef EXPECT_UDDL
  check("no scalar/aggregate/window callback ran",callbackCount()==0);
  check("rejection errors were logged",blockEvents>0);
#else
  check("scalar positive callback control",scalarCalls>0);
  check("aggregate step positive control",stepCalls>0);
  check("aggregate final positive control",finalCalls>0);
  check("window value positive control",valueCalls>0);
  check("window inverse positive control",inverseCalls>0);
  check("no control rejection log",blockEvents==0);
#endif
  check("SQLite shutdown",sqlite3_shutdown()==SQLITE_OK);
  check("exception log flush",fflush(exceptionLog)==0 && !logFailure && !ferror(exceptionLog));
  check("exception log close",fclose(exceptionLog)==0);
  printf("SUMMARY checks=%d failures=%d logEvents=%d blockEvents=%d callbacks=%d\n",
         checks,failures,logEvents,blockEvents,callbackCount());
  return failures ? 1 : 0;
}
