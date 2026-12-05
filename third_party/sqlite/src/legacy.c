/*
** 2001 September 15
**
** The author disclaims copyright to this source code.  In place of
** a legal notice, here is a blessing:
**
**    May you do good and not evil.
**    May you find forgiveness for yourself and forgive others.
**    May you share freely, never taking more than you give.
**
*************************************************************************
** Main file for the SQLite library.  The routines in this file
** implement the programmer interface to the library.  Routines in
** other files are for internal use by SQLite and should not be
** accessed by users of the library.
*/

#include "sqliteInt.h"

#ifdef SQLITE_ENABLE_UDDL_NATIVE
/* exec owns the per-connection operation gate for its whole call. Drop its
** additional db->mutex level around the normal public native entry points,
** so their qualified completion boundary can release the final internal
** database-mutex level for I/O. The operation pin retains db, including when
** a callback calls close_v2. Do not replace finalization with extra step calls:
** unread RETURNING rows must retain SQLite's actual completion semantics. */
static int uddlExecPrepare(
  sqlite3 *db, const char *sql, sqlite3_stmt **stmt, const char **tail
){
  int rc;
  if( db->publicationManaged!=3 )
    return sqlite3_prepare_v2(db,sql,-1,stmt,tail);
  assert( db->uddlUsers>0 && !db->uddlBusy );
  sqlite3_mutex_leave(db->mutex);
  rc=sqlite3_prepare_v2(db,sql,-1,stmt,tail);
  sqlite3_mutex_enter(db->mutex);
  return rc;
}
static int uddlExecStep(sqlite3 *db, sqlite3_stmt *stmt){
  int rc;
  if( db->publicationManaged!=3 ) return sqlite3_step(stmt);
  assert( db->uddlUsers>0 && !db->uddlBusy );
  sqlite3_mutex_leave(db->mutex);
  rc=sqlite3_step(stmt);
  sqlite3_mutex_enter(db->mutex);
  return rc;
}
static int uddlExecFinalize(sqlite3 *db, sqlite3_stmt *stmt, int callerError){
  int rc;
  if( db->publicationManaged!=3 ) return sqlite3VdbeFinalize((Vdbe*)stmt);
  assert( db->uddlUsers>0 && !db->uddlBusy );
  sqlite3_mutex_leave(db->mutex);
  rc=sqlite3_finalize(stmt);
  sqlite3_mutex_enter(db->mutex);
  /* A callback ABORT does not alter retained native effects before finalize.
  ** Record it afterward, independently of publication and cleanup failures. */
  sqlite3UddlRememberNativeError(db,callerError,0);
  if( callerError>0 && (callerError&255)!=SQLITE_ROW
   && (callerError&255)!=SQLITE_DONE ){
    sqlite3UddlRememberNativeError(db,rc,1);
  }
  sqlite3UddlFlushNativeErrors(db);
  return rc;
}
static int uddlExecCallback(
  sqlite3 *db, sqlite3_callback callback, void *arg,
  int nCol, char **values, char **columns
){
  int rc;
  if( db->publicationManaged!=3 ) return callback(arg,nCol,values,columns);
  assert( db->uddlUsers>0 && !db->uddlBusy );
  sqlite3_mutex_leave(db->mutex);
  rc=callback(arg,nCol,values,columns);
  sqlite3_mutex_enter(db->mutex);
  return rc;
}
#else
# define uddlExecPrepare(DB,SQL,STMT,TAIL) sqlite3_prepare_v2(DB,SQL,-1,STMT,TAIL)
# define uddlExecStep(DB,STMT) sqlite3_step(STMT)
# define uddlExecFinalize(DB,STMT,ERR) sqlite3VdbeFinalize((Vdbe*)STMT)
# define uddlExecCallback(DB,CB,ARG,N,VAL,COL) CB(ARG,N,VAL,COL)
#endif

/*
** Execute SQL code.  Return one of the SQLITE_ success/failure
** codes.  Also write an error message into memory obtained from
** malloc() and make *pzErrMsg point to that message.
**
** If the SQL is a query, then for each row in the query result
** the xCallback() function is called.  pArg becomes the first
** argument to xCallback().  If xCallback=NULL then no callback
** is invoked, even for queries.
*/
int sqlite3_exec(
  sqlite3 *db,                /* The database on which the SQL executes */
  const char *zSql,           /* The SQL to be executed */
  sqlite3_callback xCallback, /* Invoke this callback routine */
  void *pArg,                 /* First argument to xCallback() */
  char **pzErrMsg             /* Write error messages here */
){
  int rc = SQLITE_OK;         /* Return code */
  const char *zLeftover;      /* Tail of unprocessed SQL */
  sqlite3_stmt *pStmt = 0;    /* The current SQL statement */
  char **azCols = 0;          /* Names of result columns */
  int callbackIsInit;         /* True if callback data is initialized */

  if( !sqlite3SafetyCheckOk(db) ) return SQLITE_MISUSE_BKPT;
  if( zSql==0 ) zSql = "";

  sqlite3_mutex_enter(db->mutex);
#ifdef SQLITE_ENABLE_UDDL_NATIVE
  rc=sqlite3UddlOperationEnter(db,1);
  if( rc!=SQLITE_OK ){
    if( pzErrMsg ) *pzErrMsg=0;
    sqlite3_mutex_leave(db->mutex);
    return rc;
  }
  if( db->publicationManaged==3 && db->eOpenState!=SQLITE_STATE_OPEN ){
    if( pzErrMsg ) *pzErrMsg=0;
    sqlite3UddlOperationLeave(db);
    sqlite3LeaveMutexAndCloseZombie(db);
    return SQLITE_MISUSE_BKPT;
  }
#endif
  sqlite3Error(db, SQLITE_OK);
  while( rc==SQLITE_OK && zSql[0] ){
    int nCol = 0;
    char **azVals = 0;

    pStmt = 0;
    rc = uddlExecPrepare(db, zSql, &pStmt, &zLeftover);
    assert( rc==SQLITE_OK || pStmt==0 );
    if( rc!=SQLITE_OK ){
      continue;
    }
    if( !pStmt ){
      /* this happens for a comment or white-space */
      zSql = zLeftover;
      continue;
    }
    callbackIsInit = 0;

    while( 1 ){
      int i;
      rc = uddlExecStep(db, pStmt);

      /* Invoke the callback function if required */
      if( xCallback && (SQLITE_ROW==rc || 
          (SQLITE_DONE==rc && !callbackIsInit
                           && db->flags&SQLITE_NullCallback)) ){
        if( !callbackIsInit ){
          nCol = sqlite3_column_count(pStmt);
          azCols = sqlite3DbMallocRaw(db, (2*nCol+1)*sizeof(const char*));
          if( azCols==0 ){
            goto exec_out;
          }
          for(i=0; i<nCol; i++){
            azCols[i] = (char *)sqlite3_column_name(pStmt, i);
            /* sqlite3VdbeSetColName() installs column names as UTF8
            ** strings so there is no way for sqlite3_column_name() to fail. */
            assert( azCols[i]!=0 );
          }
          callbackIsInit = 1;
        }
        if( rc==SQLITE_ROW ){
          azVals = &azCols[nCol];
          for(i=0; i<nCol; i++){
            azVals[i] = (char *)sqlite3_column_text(pStmt, i);
            if( !azVals[i] && sqlite3_column_type(pStmt, i)!=SQLITE_NULL ){
              sqlite3OomFault(db);
              goto exec_out;
            }
          }
          azVals[i] = 0;
        }
        if( uddlExecCallback(db, xCallback, pArg, nCol, azVals, azCols) ){
          /* EVIDENCE-OF: R-38229-40159 If the callback function to
          ** sqlite3_exec() returns non-zero, then sqlite3_exec() will
          ** return SQLITE_ABORT. */
          rc = SQLITE_ABORT;
          uddlExecFinalize(db, pStmt, SQLITE_ABORT);
          pStmt = 0;
          sqlite3Error(db, SQLITE_ABORT);
          goto exec_out;
        }
      }

      if( rc!=SQLITE_ROW ){
        rc = uddlExecFinalize(db, pStmt, SQLITE_OK);
        pStmt = 0;
        zSql = zLeftover;
        while( sqlite3Isspace(zSql[0]) ) zSql++;
        break;
      }
    }

    sqlite3DbFree(db, azCols);
    azCols = 0;
  }

exec_out:
  if( pStmt ){
    uddlExecFinalize(db, pStmt, db->mallocFailed ? SQLITE_NOMEM : rc);
  }
  sqlite3DbFree(db, azCols);

  rc = sqlite3ApiExit(db, rc);
  if( rc!=SQLITE_OK && pzErrMsg ){
    *pzErrMsg = sqlite3DbStrDup(0, sqlite3_errmsg(db));
    if( *pzErrMsg==0 ){
      rc = SQLITE_NOMEM_BKPT;
      sqlite3Error(db, SQLITE_NOMEM);
    }
  }else if( pzErrMsg ){
    *pzErrMsg = 0;
  }

  assert( (rc&db->errMask)==rc );
#ifdef SQLITE_ENABLE_UDDL_NATIVE
  sqlite3UddlOperationLeave(db);
  sqlite3LeaveMutexAndCloseZombie(db);
#else
  sqlite3_mutex_leave(db->mutex);
#endif
  return rc;
}
