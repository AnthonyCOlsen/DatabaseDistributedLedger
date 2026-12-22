/* Shared private WAL session setup. Call only after the platform-specific
** writer open and file checks succeed, while the scoped writer open remains
** active. This function does not acquire authority or open a file. */
static int uddlConfigureWalSession(sqlite3 *db,int seed){
  sqlite3_stmt *s=0;
  int rc=SQLITE_OK;
  if( rc==SQLITE_OK ) rc=sqlite3_db_config(db,SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,1,0);
  if( rc==SQLITE_OK ) rc=sqlite3_exec(db,
      "PRAGMA synchronous=FULL;PRAGMA cache_spill=OFF;PRAGMA trusted_schema=OFF;",0,0,0);
  if( rc==SQLITE_OK ) rc=sqlite3_prepare_v2(db,
      seed ? "PRAGMA journal_mode=WAL" : "PRAGMA journal_mode",-1,&s,0);
  if( rc==SQLITE_OK ){
    if( sqlite3_step(s)!=SQLITE_ROW || !sqlite3_column_text(s,0) ||
        strcmp((const char*)sqlite3_column_text(s,0),"wal") ||
        sqlite3_step(s)!=SQLITE_DONE ) rc=SQLITE_CANTOPEN;
    if( sqlite3_finalize(s)!=SQLITE_OK && rc==SQLITE_OK ) rc=SQLITE_IOERR;
  }
  /* Touch the schema B-tree while the scoped WAL open is active. Even an
  ** empty stage needs this read. Aggregates are not authorized by the fork. */
  if( rc==SQLITE_OK ) rc=sqlite3_exec(db,
      "BEGIN;SELECT rootpage FROM sqlite_schema LIMIT 1;COMMIT;",0,0,0);
  return rc;
}

/* The platform scope stays active until this function returns. Only a
** previously drained connection may permit SQLite's last-close checkpoint. */
static int uddlCloseWalSession(sqlite3 *db,int drained){
  int rc=sqlite3_db_config(db,SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,!drained,0);
  if( rc==SQLITE_OK ) rc=sqlite3_close(db);
  return rc;
}
