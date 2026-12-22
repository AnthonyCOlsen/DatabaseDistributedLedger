/* Shared private WAL pager snapshot copying. Include after sqlite3.c.
** Call only after the platform-specific writer and file checks, while the
** caller holds the connection mutex and has entered its active main B-tree.
** The caller initializes the outputs to zero before any checks. */
static int uddlCopyWalPages(Btree *bt,Pager *pager,int preview,
                            void **out,sqlite3_int64 *size){
  int rc=SQLITE_IOERR, bytes;
  Pgno i,pages;
  u8 *copy=0;
  pages=sqlite3BtreeLastPage(bt);
  bytes=sqlite3BtreeGetPageSize(bt);
  if( !pages || (i64)pages*bytes>67108864 ){ rc=SQLITE_TOOBIG; goto finish; }
  copy=sqlite3_malloc64((i64)bytes*pages);
  if( !copy ){ rc=SQLITE_NOMEM; goto finish; }
  for(i=1; i<=pages; i++){
    DbPage *p=0;
    rc=sqlite3PagerGet(pager,i,&p,0);
    if( rc!=SQLITE_OK ) goto finish;
    memcpy(copy+(i-1)*bytes,sqlite3PagerGetData(p),bytes);
    if( preview && i==1 && (p->flags&PGHDR_DIRTY) ){
      PgHdr scratch=*p;
      scratch.pData=copy;
      pager_write_changecounter(&scratch);
    }
    sqlite3PagerUnref(p);
  }
  if( memcmp(copy,"UDDL database 1",16) || copy[18]!=2 || copy[19]!=2 ){
    rc=SQLITE_NOTADB; goto finish;
  }
  *out=copy; *size=(i64)bytes*pages; copy=0;
finish:
  sqlite3_free(copy);
  return rc;
}
