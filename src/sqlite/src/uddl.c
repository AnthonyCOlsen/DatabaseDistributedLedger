/*
** UDDL private retained-state capture. This is not a projector or publisher.
**
** Read the actual private B-tree after native evaluation has settled. Never
** use a pre-update notification as evidence that a write survived. Physical
** rowids/root pages below are addresses within this capture, NOT ledger GUIDs.
** Identity resolution and event encoding must establish their own bindings.
*/
#include "sqliteInt.h"
#include "vdbeInt.h"

#ifdef SQLITE_ENABLE_UDDL_NATIVE
#define UDDL_CAPTURE_BYTES  (64*1024*1024)
#define UDDL_CAPTURE_TABLES 128
#define UDDL_CAPTURE_COLUMNS 1024
#define UDDL_CAPTURE_ROWS   65536
#define UDDL_SCHEMA_BYTES  (8*1024*1024)

/* All allocations belong exclusively to one image. Account before allocating;
** a failed/incomplete image is destroyed and is never returned as empty. */
static void *uddlImageAlloc(UddlImage *p, sqlite3_uint64 n, int *pRc){
  void *out;
  sqlite3_uint64 limit=p->nLimit ? p->nLimit : UDDL_CAPTURE_BYTES;
  if( *pRc!=SQLITE_OK ) return 0;
  if( n>limit || p->nBytes>limit-n ){
    *pRc=SQLITE_TOOBIG;
    return 0;
  }
  out=sqlite3_malloc64(n);
  if( !out ){
    *pRc=SQLITE_NOMEM;
    return 0;
  }
  memset(out,0,(size_t)n);
  p->nBytes+=n;
  return out;
}

static char *uddlImageString(UddlImage *p, const char *z, int *pRc){
  sqlite3_uint64 n;
  char *out;
  if( !z ) z="";
  n=(sqlite3_uint64)strlen(z)+1;
  out=uddlImageAlloc(p,n,pRc);
  if( out ) memcpy(out,z,(size_t)n);
  return out;
}

void sqlite3UddlImageFree(UddlImage *p){
  UddlTableImage *t, *next;
  if( !p ) return;
  for(t=p->pTables; t; t=next){
    UddlRowImage *row=t->pRows, *nr;
    int i;
    next=t->pNext;
    for(i=0; t->aCol && i<t->nCol; i++){
      sqlite3_free(t->aCol[i].zName);
      sqlite3_free(t->aCol[i].zType);
      sqlite3_free(t->aCol[i].zColl);
      sqlite3_value_free(t->aCol[i].pDefault);
      sqlite3_value_free(t->aCol[i].pMissing);
    }
    while( row ){
      nr=row->pNext;
      sqlite3_free(row->aRecord);
      sqlite3_free(row);
      row=nr;
    }
    sqlite3_free(t->aCol);
    sqlite3_free(t->zName);
    sqlite3_free(t);
  }
  sqlite3_free(p);
}

/* SQLite record varints are not the Protocol 1.03 ULEB encoding. Decode only
** within the supplied range; the generic decoder assumes readable padding. */
static int uddlRecordVarint(const u8 *a, u32 n, u32 *used, u64 *value){
  u64 v=0;
  u32 i;
  for(i=0; i<n && i<9; i++){
    if( i==8 ){
      *value=(v<<8)|a[i];
      *used=9;
      return SQLITE_OK;
    }
    v=(v<<7)|(a[i]&0x7f);
    if( (a[i]&0x80)==0 ){
      *value=v;
      *used=i+1;
      return SQLITE_OK;
    }
  }
  return SQLITE_CORRUPT_BKPT;
}

/* Validate the entire header and data extent even when the requested field
** appears early. Missing trailing fields are not indistinguishable from NULL:
** ADD COLUMN may require a captured, supported constant default. */
static int uddlRecordField(
  const UddlRowImage *row, int nCol, int wanted,
  u32 *serial, u32 *offset, int *found
){
  u64 header, type;
  u32 used, h, data, len;
  int rc, col=0;
  *found=0;
  rc=uddlRecordVarint(row->aRecord,row->nRecord,&used,&header);
  if( rc!=SQLITE_OK ) return rc;
  if( header<used || header>row->nRecord ) return SQLITE_CORRUPT_BKPT;
  h=used;
  data=(u32)header;
  while( h<header ){
    if( col>=nCol ) return SQLITE_CORRUPT_BKPT;
    rc=uddlRecordVarint(row->aRecord+h,(u32)header-h,&used,&type);
    if( rc!=SQLITE_OK ) return rc;
    if( type>0xffffffff || type==10 || type==11 ) return SQLITE_CORRUPT_BKPT;
    h+=used;
    len=sqlite3VdbeSerialTypeLen((u32)type);
    if( len>row->nRecord-data ) return SQLITE_CORRUPT_BKPT;
    if( col==wanted ){
      *found=1;
      *serial=(u32)type;
      *offset=data;
    }
    data+=len;
    col++;
  }
  return data==row->nRecord ? SQLITE_OK : SQLITE_CORRUPT_BKPT;
}

/* Return an owned native value using SQLite's own serial decoder and REAL
** affinity, never a SQL expression evaluator. The caller frees it with
** sqlite3_value_free. NOTFOUND means a trailing default still needs resolution;
** AUTH means the physical-to-column layout has not been qualified here.
** This function neither resolves ledger identities nor encodes signed bytes. */
int sqlite3UddlImageValue(
  const UddlImage *image, const UddlTableImage *table,
  const UddlRowImage *row, int column, sqlite3_value **out
){
  Mem value;
  u32 serial=0, offset=0;
  int found, rc;
  *out=0;
  if( column<0 || column>=table->nCol ) return SQLITE_RANGE;
  if( !table->rowsComplete || table->eTabType!=TABTYP_NORM
   || (table->tabFlags&(TF_WithoutRowid|TF_HasVirtual|TF_HasHidden))!=0
  ) return SQLITE_AUTH;
  if( image->encoding!=SQLITE_UTF8 && image->encoding!=SQLITE_UTF16LE
   && image->encoding!=SQLITE_UTF16BE ) return SQLITE_CORRUPT_BKPT;
  rc=uddlRecordField(row,table->nCol,column,&serial,&offset,&found);
  if( rc!=SQLITE_OK ) return rc;
  memset(&value,0,sizeof(value));
  value.flags=MEM_Null;
  value.enc=image->encoding;
  if( column==table->iPKey ){
    /* The record contains NULL for an INTEGER PRIMARY KEY alias. Its SQL
    ** value is the native integer key, which still is not the ledger row GUID. */
    value.flags=MEM_Int;
    value.u.i=row->rowid;
  }else if( found ){
    sqlite3VdbeSerialGet(row->aRecord+offset,serial,&value);
#ifndef SQLITE_OMIT_FLOATING_POINT
    if( table->aCol[column].affinity==SQLITE_AFF_REAL
     && (value.flags&MEM_Int)!=0 ) sqlite3VdbeMemRealify(&value);
#endif
  }else if( table->aCol[column].hasDefault ){
    if( !table->aCol[column].pMissing ) return SQLITE_NOTFOUND;
    *out=sqlite3_value_dup(table->aCol[column].pMissing);
    return *out ? SQLITE_OK : SQLITE_NOMEM;
  }
  *out=sqlite3_value_dup(&value);
  return *out ? SQLITE_OK : SQLITE_NOMEM;
}

/* Read only. In particular, do not create a statement, invoke a SQL function,
** progress/update callback, change a row, or advance an unfinished VM. */
static int uddlImageRows(sqlite3 *db, UddlImage *image, UddlTableImage *table){
  Btree *bt=db->aDb[0].pBt;
  BtCursor *cur;
  UddlRowImage **tail=&table->pRows;
  i64 previous=0;
  int rc=SQLITE_OK, empty=1, opened=0;
  int nCursor=sqlite3BtreeCursorSize();
  cur=uddlImageAlloc(image,(sqlite3_uint64)nCursor,&rc);
  if( !cur ) return rc;
  sqlite3BtreeCursorZero(cur);
  rc=sqlite3BtreeCursor(bt,table->root,0,0,cur);
  if( rc==SQLITE_OK ){
    opened=1;
    rc=sqlite3BtreeFirst(cur,&empty);
  }
  while( rc==SQLITE_OK && !empty ){
    UddlRowImage *row;
    u32 bytes;
    i64 key;
    if( AtomicLoad(&db->u1.isInterrupted) ){
      rc=SQLITE_INTERRUPT;
      break;
    }
    if( image->nRows>=UDDL_CAPTURE_ROWS ){
      rc=SQLITE_TOOBIG;
      break;
    }
    key=sqlite3BtreeIntegerKey(cur);
    if( table->nRows && key<=previous ){
      rc=SQLITE_CORRUPT_BKPT;
      break;
    }
    bytes=sqlite3BtreePayloadSize(cur);
    if( bytes==0 ){
      rc=SQLITE_CORRUPT_BKPT;
      break;
    }
    row=uddlImageAlloc(image,sizeof(*row),&rc);
    if( !row ) break;
    *tail=row;
    tail=&row->pNext;
    row->rowid=key;
    row->nRecord=bytes;
    row->aRecord=uddlImageAlloc(image,bytes,&rc);
    if( rc!=SQLITE_OK ) break;
    rc=sqlite3BtreePayload(cur,0,bytes,row->aRecord);
    if( rc==SQLITE_OK ){
      u32 serial=0, offset=0;
      int found;
      rc=uddlRecordField(row,table->nCol,-1,&serial,&offset,&found);
    }
    if( rc!=SQLITE_OK ) break;
    previous=key;
    table->nRows++;
    image->nRows++;
    rc=sqlite3BtreeNext(cur,0);
    if( rc==SQLITE_DONE ){
      rc=SQLITE_OK;
      break;
    }
  }
  if( opened ){
    int closeRc=sqlite3BtreeCloseCursor(cur);
    if( rc==SQLITE_OK ) rc=closeRc;
  }
  sqlite3_free(cur);
  image->nBytes-=(sqlite3_uint64)nCursor;
  if( rc==SQLITE_OK ) table->rowsComplete=1;
  return rc;
}

/* Capture only typed literals, optional unary signs and the parser's source
** span wrapper. Never fold a function, arithmetic expression or CAST. Two
** values are needed: declaration bytes and the affinity-adjusted trailing
** field value used by SQLite after ADD COLUMN. Both outlive native schema. */
static int uddlImageDefault(
  sqlite3 *db, UddlImage *image, Table *source, int iCol,
  UddlColumnImage *copy
){
  Expr *expr=sqlite3ColumnExpr(source,&source->aCol[iCol]);
  const Expr *leaf=expr;
  sqlite3_value *value=0;
  sqlite3_uint64 bound=0;
  sqlite3_uint64 limit=image->nLimit ? image->nLimit : UDDL_CAPTURE_BYTES;
  int depth=0, signedLiteral=0, rc;
  if( !expr ) return SQLITE_CORRUPT_BKPT;
  while( leaf && (leaf->op==TK_SPAN || leaf->op==TK_UPLUS
                         || leaf->op==TK_UMINUS) ){
    if( ++depth>32 ) return SQLITE_TOOBIG;
    if( leaf->op!=TK_SPAN ) signedLiteral=1;
    leaf=leaf->pLeft;
  }
  if( !leaf ) return SQLITE_CORRUPT_BKPT;
  if( signedLiteral && leaf->op!=TK_INTEGER && leaf->op!=TK_FLOAT )
    return SQLITE_OK; /* Present, but not a supported typed literal. */
  if( leaf->op!=TK_NULL && leaf->op!=TK_INTEGER && leaf->op!=TK_FLOAT
   && leaf->op!=TK_STRING && leaf->op!=TK_BLOB && leaf->op!=TK_TRUEFALSE
  ) return SQLITE_OK;
  if( !ExprHasProperty(leaf,EP_IntValue) && leaf->u.zToken ){
    bound=(sqlite3_uint64)strlen(leaf->u.zToken);
    if( bound>65536 ) return SQLITE_TOOBIG;
  }
  /* Conservative reservation includes both owned values, the temporary native
  ** value and string conversion/terminators. It is checked before evaluation. */
  bound=4*(bound+sizeof(Mem)+16);
  if( bound>limit || image->nBytes>limit-bound ) return SQLITE_TOOBIG;
  image->nBytes+=bound;
  rc=sqlite3ValueFromExpr(db,expr,SQLITE_UTF8,SQLITE_AFF_BLOB,&value);
  if( rc==SQLITE_OK && !value ) rc=SQLITE_ERROR;
  if( rc==SQLITE_OK ){
    copy->pDefault=sqlite3_value_dup(value);
    if( !copy->pDefault ) rc=SQLITE_NOMEM;
  }
  sqlite3ValueFree(value);
  if( rc!=SQLITE_OK ) return rc;
  value=0;
  rc=sqlite3ValueFromExpr(db,expr,image->encoding,copy->affinity,&value);
  if( rc==SQLITE_OK && !value ) rc=SQLITE_ERROR;
#ifndef SQLITE_OMIT_FLOATING_POINT
  if( rc==SQLITE_OK && copy->affinity==SQLITE_AFF_REAL
   && (value->flags&MEM_Int)!=0 ) sqlite3VdbeMemRealify(value);
#endif
  if( rc==SQLITE_OK ){
    copy->pMissing=sqlite3_value_dup(value);
    if( !copy->pMissing ) rc=SQLITE_NOMEM;
  }
  sqlite3ValueFree(value);
  return rc;
}

static int uddlImageTable(
  sqlite3 *db, UddlImage *image, Table *source, int captureRows
){
  UddlTableImage *table, **at;
  int i, rc=SQLITE_OK;
  if( image->nTables>=UDDL_CAPTURE_TABLES
   || source->nCol<0 || source->nCol>UDDL_CAPTURE_COLUMNS
  ) return SQLITE_TOOBIG;
  table=uddlImageAlloc(image,sizeof(*table),&rc);
  if( !table ) return rc;
  /* Link immediately, including on allocation failure, so one destructor
  ** owns every partial field. Hash iteration order is not an event order. */
  table->pNext=image->pTables;
  image->pTables=table;
  image->nTables++;
  table->zName=uddlImageString(image,source->zName,&rc);
  table->root=source->tnum;
  table->tabFlags=source->tabFlags;
  table->eTabType=source->eTabType;
  table->iPKey=source->iPKey;
  table->nCol=source->nCol;
  table->hasIndex=source->pIndex!=0;
  table->hasCheck=source->pCheck!=0;
  table->hasTrigger=source->pTrigger!=0;
  if( IsOrdinaryTable(source) ){
    table->hasForeignKey=source->u.tab.pFKey!=0;
  }
  if( source->nCol ){
    table->aCol=uddlImageAlloc(image,
        (sqlite3_uint64)source->nCol*sizeof(*table->aCol),&rc);
  }
  for(i=0; rc==SQLITE_OK && i<source->nCol; i++){
    Column *col=&source->aCol[i];
    UddlColumnImage *copy=&table->aCol[i];
    copy->zName=uddlImageString(image,col->zCnName,&rc);
    copy->zType=uddlImageString(image,sqlite3ColumnType(col,""),&rc);
    copy->zColl=uddlImageString(image,sqlite3ColumnColl(col),&rc);
    copy->affinity=col->affinity;
    copy->notNull=col->notNull;
    copy->colFlags=col->colFlags;
    copy->hasDefault=col->iDflt!=0;
    if( rc==SQLITE_OK && copy->hasDefault && IsOrdinaryTable(source)
     && (col->colFlags&COLFLAG_GENERATED)==0 ){
      rc=uddlImageDefault(db,image,source,i,copy);
    }
  }
  if( rc!=SQLITE_OK ) return rc;
  /* Stable local ordering is useful for comparison, but neither this name nor
  ** its order is an identity. Raw catalog records retain exact schema SQL,
  ** including defaults/constraints that may be unrepresentable on the wire. */
  image->pTables=table->pNext;
  at=&image->pTables;
  while( *at && strcmp((*at)->zName,table->zName)<0 ) at=&(*at)->pNext;
  if( *at && strcmp((*at)->zName,table->zName)==0 ){
    table->pNext=image->pTables;
    image->pTables=table;
    return SQLITE_CORRUPT_BKPT;
  }
  table->pNext=*at;
  *at=table;
  if( IsOrdinaryTable(source) && HasRowid(source) ){
    if( table->root<1 ) return SQLITE_CORRUPT_BKPT;
    if( captureRows ) return uddlImageRows(db,image,table);
  }
  /* View/virtual/WITHOUT ROWID state is explicitly NOT an empty row set.
  ** Capturing its catalog entry does not qualify its mutation semantics. */
  return SQLITE_OK;
}

/* The caller holds the connection mutex, at a settled native boundary, and
** owns the private memory database. A successful image is immutable, bounded
** evidence of local retained bytes, not history, GUID mapping or publication.
** Existing read/write transactions remain exactly as acquired by the caller.
*/
/* A completion owner permits inspection of its retained bytes before the
** private B-tree is committed. Never falsify nVdbeWrite, VDBE_HALT_STATE or
** the trace's first actual settlement in order to obtain a capture. */
int sqlite3UddlCaptureAllowed(sqlite3 *db){
  Vdbe *vm=db->pUddlCaptureOwner;
  int i, primary;
  assert( sqlite3_mutex_held(db->mutex) );
  if( db->uddlBusy ) return 0;
  if( !vm ) return db->nVdbeWrite==0;
  if( vm->db!=db || vm->eVdbeState!=VDBE_RUN_STATE || !vm->bIsReader
   || !db->autoCommit || db->nVdbeWrite!=(vm->readOnly==0) ) return 0;
  primary=vm->rc&0xff;
  if( vm->rc!=SQLITE_OK && (vm->errorAction!=OE_Fail
   || primary==SQLITE_NOMEM || primary==SQLITE_IOERR
   || primary==SQLITE_FULL || primary==SQLITE_INTERRUPT) ) return 0;
  for(i=0; i<vm->nCursor; i++) if( vm->apCsr[i] ) return 0;
  return 1;
}
static int uddlTraceSelected(sqlite3 *db, const UddlMutation *entry){
  const Vdbe *vm=db->pUddlCaptureOwner;
  return entry->settled || (vm && sqlite3UddlCaptureAllowed(db)
      && vm->uddlExecution!=0 && entry->execution==vm->uddlExecution);
}

int sqlite3UddlImageCapture(sqlite3 *db, UddlImage **out){
  UddlImage *image=0;
  Btree *bt;
  HashElem *item;
  int rc=SQLITE_OK, began=0;
  *out=0;
  assert( sqlite3_mutex_held(db->mutex) );
  if( db->publicationManaged<2 || !sqlite3UddlCaptureAllowed(db) ){
    return SQLITE_BUSY;
  }
  bt=db->aDb[0].pBt;
  if( !bt || !DbHasProperty(db,0,DB_SchemaLoaded) ) return SQLITE_SCHEMA;
  if( sqlite3BtreeSharable(bt) ) return SQLITE_AUTH;
  image=sqlite3_malloc64(sizeof(*image));
  if( !image ) return SQLITE_NOMEM;
  memset(image,0,sizeof(*image));
  image->nBytes=sizeof(*image);
  sqlite3BtreeEnter(bt);
  if( sqlite3BtreeTxnState(bt)==SQLITE_TXN_NONE ){
    rc=sqlite3BtreeBeginTrans(bt,0,0);
    if( rc==SQLITE_OK ) began=1;
  }
  if( rc==SQLITE_OK ){
    image->schemaCookie=db->aDb[0].pSchema->schema_cookie;
    image->schemaGeneration=db->aDb[0].pSchema->iGeneration;
    image->encoding=db->aDb[0].pSchema->enc;
    for(item=sqliteHashFirst(&db->aDb[0].pSchema->tblHash);
        item && rc==SQLITE_OK; item=sqliteHashNext(item)){
      rc=uddlImageTable(db,image,(Table*)sqliteHashData(item),1);
    }
  }
  if( began ){
    int endRc=sqlite3BtreeCommit(bt); /* End only our own read transaction. */
    if( rc==SQLITE_OK ) rc=endRc;
  }
  sqlite3BtreeLeave(bt);
  if( rc==SQLITE_OK ) *out=image;
  else sqlite3UddlImageFree(image);
  return rc;
}
/* The execution trace is deliberately not a ledger event list. Snapshots plus
** these ordered facts must be reconciled with native statement/transaction/
** savepoint outcomes before choosing retained logical effects. Keeping records
** on the connection means reset/finalize does not erase the lifetime of a row
** that was deleted and recreated with identical bytes and physical rowid. */
int sqlite3UddlTraceReserve(
  Vdbe *vm, int iDb, int kind, u32 root, i64 rowid, int isUpdate,
  UddlMutation **out
){
  sqlite3 *db=vm->db;
  UddlTrace *trace;
  UddlMutation *entry;
  *out=0;
  assert( sqlite3_mutex_held(db->mutex) );
  if( db->publicationManaged!=3 || iDb!=0 ) return SQLITE_OK;
  if( kind<UDDL_TRACE_INSERT || kind>UDDL_TRACE_SCHEMA )
    return SQLITE_INTERNAL;
  trace=db->pUddlTrace;
  /* Main write-transaction admission must establish the matching boundary
  ** before any physical operation can acquire a retained-effects record. */
  if( !trace || !trace->transactionActive ) return SQLITE_INTERNAL;
  if( trace->uncertain ) return SQLITE_ABORT;
  if( trace->nEntry>=65536 ) return SQLITE_TOOBIG;
  if( vm->uddlExecution==0 ){
    if( trace->lastExecution==(u64)-1 ) return SQLITE_TOOBIG;
    vm->uddlExecution=++trace->lastExecution;
  }
  entry=sqlite3_malloc64(sizeof(*entry));
  if( !entry ) goto nomem;
  memset(entry,0,sizeof(*entry));
  entry->execution=vm->uddlExecution;
  entry->kind=(u8)kind;
  entry->root=root;
  entry->rowid=rowid;
  entry->rowidKnown=(u8)(kind==UDDL_TRACE_INSERT || kind==UDDL_TRACE_DELETE);
  entry->isUpdate=(u8)(isUpdate!=0);
  entry->schemaGeneration=db->aDb[0].pSchema->iGeneration;
  entry->primitiveRc=SQLITE_ERROR;
  entry->nativeRc=SQLITE_ERROR;
  if( trace->pLast ) trace->pLast->pNext=entry;
  else trace->pFirst=entry;
  trace->pLast=entry;
  trace->nEntry++;
  if( vm->pUddlLast ) vm->pUddlLast->pStatementNext=entry;
  else vm->pUddlFirst=entry;
  vm->pUddlLast=entry;
  *out=entry;
  return SQLITE_OK;
nomem:
  sqlite3OomFault(db);
  return SQLITE_NOMEM;
}

/* Emit compiler-owned logical DDL boundaries around the actual native work.
** Names are copied as data, never SQL to replay. No marker is emitted for
** ordinary SQLite, schema loading or the separately gated fixture role. */
void sqlite3UddlCodeSchema(
  Parse *pParse, int kind, int iDb, const char *zTable,
  const char *zNew, int iColumn
){
  sqlite3 *db=pParse->db;
  Vdbe *v;
  char *names;
  int nTable, nNew, bytes;
  if( db->publicationManaged!=3 || db->init.busy || IN_SPECIAL_PARSE
   || pParse->nErr ) return;
  if( iDb!=0 || pParse->nested || pParse->uddlSchemaOp
   || kind<UDDL_SCHEMA_CREATE || kind>UDDL_SCHEMA_RENAME_COLUMN
   || !zTable || !zNew ){
    sqlite3ErrorMsg(pParse,"UDDL: unsupported schema operation context");
    pParse->rc=SQLITE_AUTH;
    sqlite3_log(SQLITE_AUTH,"UDDL: unsupported schema operation context");
    return;
  }
  nTable=sqlite3Strlen30(zTable)+1;
  nNew=sqlite3Strlen30(zNew)+1;
  if( nTable>32767 || nNew>32767 ){
    sqlite3ErrorMsg(pParse,"UDDL: schema name bound exceeded");
    pParse->rc=SQLITE_TOOBIG;
    return;
  }
  bytes=nTable+nNew;
  v=sqlite3GetVdbe(pParse);
  if( !v ) return;
  names=sqlite3DbMallocRawNN(db,bytes);
  if( !names ) return;
  memcpy(names,zTable,nTable);
  memcpy(names+nTable,zNew,nNew);
  sqlite3VdbeAddOp4(v,OP_UddlSchema,kind,iDb,iColumn,names,P4_DYNAMIC);
  sqlite3VdbeChangeP5(v,(u16)bytes);
  sqlite3MayAbort(pParse);
  pParse->uddlSchemaOp=(u8)kind;
}

static int uddlCreateDefinition(sqlite3*, Table*);
static int uddlAddedDefinition(sqlite3*, Table*);

void sqlite3UddlCodeSchemaEnd(Parse *pParse){
  if( pParse->uddlSchemaOp ){
    if( !pParse->nErr && !pParse->db->mallocFailed ){
      int rc=SQLITE_OK;
      if( pParse->uddlSchemaOp==UDDL_SCHEMA_CREATE ){
        rc=uddlCreateDefinition(pParse->db,pParse->pNewTable);
      }else if( pParse->uddlSchemaOp==UDDL_SCHEMA_ADD_COLUMN ){
        rc=uddlAddedDefinition(pParse->db,pParse->pNewTable);
      }
      if( rc!=SQLITE_OK ){
        if( rc==SQLITE_NOMEM ) sqlite3OomFault(pParse->db);
        sqlite3ErrorMsg(pParse,"UDDL: unsupported or incomplete schema definition");
        pParse->rc=rc;
        sqlite3_log(rc,"UDDL: unsupported or incomplete schema definition");
      }
    }
    if( !pParse->nErr && !pParse->db->mallocFailed ){
      sqlite3VdbeAddOp0(pParse->pVdbe,OP_UddlSchemaEnd);
    }
    pParse->uddlSchemaOp=0;
  }
}

/* Own exact schema metadata at each compiler boundary. This copies native
** parser metadata and supported typed constants only: no SQL evaluation,
** B-tree cursor, application callback or service call. It does not establish
** native settlement, a row snapshot, identity, or publication. */
static int uddlSchemaImage(
  sqlite3 *db, UddlTrace *trace, Table *table, UddlImage **out
){
  UddlImage *image;
  sqlite3_uint64 available;
  int rc;
  *out=0;
  if( !table ) return SQLITE_OK;
  if( trace->nSchemaBytes>=UDDL_SCHEMA_BYTES ) return SQLITE_TOOBIG;
  available=UDDL_SCHEMA_BYTES-trace->nSchemaBytes;
  if( available<=sizeof(*image) ) return SQLITE_TOOBIG;
  image=sqlite3_malloc64(sizeof(*image));
  if( !image ){ sqlite3OomFault(db); return SQLITE_NOMEM; }
  memset(image,0,sizeof(*image));
  image->nLimit=available;
  image->nBytes=sizeof(*image);
  image->encoding=ENC(db);
  rc=uddlImageTable(db,image,table,0);
  if( rc==SQLITE_OK ){
    trace->nSchemaBytes+=(u32)image->nBytes;
    *out=image;
  }else{
    sqlite3UddlImageFree(image);
    if( rc==SQLITE_NOMEM ) sqlite3OomFault(db);
  }
  return rc;
}

/* The first marker executes before catalog/root changes. Its matching final
** marker verifies the actual native target after schema reload. Both still
** require ordinary native statement/transaction settlement. A missing final
** marker, unknown rollback, or changed target is not a completed logical DDL. */
int sqlite3UddlTraceSchema(
  Vdbe *vm, int kind, int iDb, int iColumn, const char *names, int nNames
){
  sqlite3 *db=vm->db;
  UddlMutation *entry=0;
  UddlTrace *trace=db->pUddlTrace;
  Table *table;
  const char *zNew, *zOldColumn="";
  char *copy;
  int rc, nOldColumn, bytes;
  if( db->publicationManaged!=3 || iDb!=0 || !db->uddlIdentityKnown
   || vm->pUddlSchemaActive || !trace || !trace->transactionActive
   || kind<UDDL_SCHEMA_CREATE || kind>UDDL_SCHEMA_RENAME_COLUMN
   || !names || nNames<2 || nNames>65534 ) return SQLITE_AUTH;
  zNew=memchr(names,0,(size_t)nNames);
  if( !zNew || !names[0] ) return SQLITE_CORRUPT_BKPT;
  zNew++;
  if( zNew>=names+nNames
   || memchr(zNew,0,(size_t)(names+nNames-zNew))!=names+nNames-1
  ) return SQLITE_CORRUPT_BKPT;
  if( (kind==UDDL_SCHEMA_RENAME_TABLE || kind==UDDL_SCHEMA_ADD_COLUMN
      || kind==UDDL_SCHEMA_RENAME_COLUMN) && !zNew[0] ) return SQLITE_AUTH;
  table=sqlite3FindTable(db,names,"main");
  if( kind==UDDL_SCHEMA_CREATE ){
    if( table || iColumn!=-1 ) return SQLITE_SCHEMA;
  }else{
    if( !table || !IsOrdinaryTable(table) || table->tnum<=1 ) return SQLITE_SCHEMA;
    if( kind==UDDL_SCHEMA_ADD_COLUMN ){
      if( iColumn!=table->nCol ) return SQLITE_SCHEMA;
    }else if( kind==UDDL_SCHEMA_DROP_COLUMN || kind==UDDL_SCHEMA_RENAME_COLUMN ){
      if( iColumn<0 || iColumn>=table->nCol ) return SQLITE_SCHEMA;
      zOldColumn=table->aCol[iColumn].zCnName;
    }else if( iColumn!=-1 ){
      return SQLITE_SCHEMA;
    }
  }
  nOldColumn=sqlite3Strlen30(zOldColumn)+1;
  if( nOldColumn>32767 ) return SQLITE_TOOBIG;
  bytes=nNames+nOldColumn;
  if( trace->nSchemaBytes>UDDL_SCHEMA_BYTES-(u32)bytes ) return SQLITE_TOOBIG;
  copy=sqlite3_malloc64(bytes);
  if( !copy ){ sqlite3OomFault(db); return SQLITE_NOMEM; }
  memcpy(copy,names,nNames);
  memcpy(copy+nNames,zOldColumn,nOldColumn);
  rc=sqlite3UddlTraceReserve(vm,iDb,UDDL_TRACE_SCHEMA,
                            table ? table->tnum : 0,0,0,&entry);
  if( rc!=SQLITE_OK ){ sqlite3_free(copy); return rc; }
  entry->schemaKind=(u8)kind;
  entry->schemaColumn=iColumn;
  entry->schemaColumnsBefore=table ? table->nCol : 0;
  entry->zSchemaNames=copy;
  entry->attempted=1;
  /* primitiveRc stays unsuccessful until the final marker executes. */
  trace->nSchemaBytes+=(u32)bytes;
  rc=uddlSchemaImage(db,trace,table,&entry->pSchemaBefore);
  if( rc!=SQLITE_OK ) return rc;
  vm->pUddlSchemaActive=entry;
  return SQLITE_OK;
}

int sqlite3UddlTraceSchemaEnd(Vdbe *vm){
  sqlite3 *db=vm->db;
  UddlMutation *entry=vm->pUddlSchemaActive;
  Table *table;
  const char *zTable, *zNew;
  int rc;
  if( db->publicationManaged!=3 || !entry || entry->schemaFinished
   || entry->execution!=vm->uddlExecution || !entry->zSchemaNames
   || entry->localOutcome==UDDL_LOCAL_ROLLEDBACK
  ) return SQLITE_ABORT;
  zTable=entry->zSchemaNames;
  zNew=zTable+strlen(zTable)+1;
  table=sqlite3FindTable(db,
      entry->schemaKind==UDDL_SCHEMA_RENAME_TABLE ? zNew : zTable,"main");
  if( entry->schemaKind==UDDL_SCHEMA_DROP ){
    if( table ) return SQLITE_SCHEMA;
  }else{
    if( !table || !IsOrdinaryTable(table) || table->tnum<=1 ) return SQLITE_SCHEMA;
    if( entry->schemaKind!=UDDL_SCHEMA_CREATE && table->tnum!=entry->root ){
      return SQLITE_SCHEMA;
    }
    if( entry->schemaKind==UDDL_SCHEMA_RENAME_TABLE
     || entry->schemaKind==UDDL_SCHEMA_RENAME_COLUMN ){
      if( table->nCol!=entry->schemaColumnsBefore ) return SQLITE_SCHEMA;
    }else if( entry->schemaKind==UDDL_SCHEMA_ADD_COLUMN ){
      if( table->nCol!=entry->schemaColumnsBefore+1 ) return SQLITE_SCHEMA;
    }else if( entry->schemaKind==UDDL_SCHEMA_DROP_COLUMN ){
      if( table->nCol!=entry->schemaColumnsBefore-1 ) return SQLITE_SCHEMA;
    }
    if( entry->schemaKind==UDDL_SCHEMA_ADD_COLUMN
     || entry->schemaKind==UDDL_SCHEMA_RENAME_COLUMN ){
      if( entry->schemaColumn<0 || entry->schemaColumn>=table->nCol
       || strcmp(table->aCol[entry->schemaColumn].zCnName,zNew)!=0
      ) return SQLITE_SCHEMA;
    }
  }
  rc=uddlSchemaImage(db,db->pUddlTrace,table,&entry->pSchemaAfter);
  if( rc!=SQLITE_OK ) return rc;
  entry->auxiliaryRoot=table ? table->tnum : 0;
  entry->schemaColumnsAfter=table ? table->nCol : 0;
  entry->primitiveRc=SQLITE_OK;
  entry->schemaFinished=1;
  vm->pUddlSchemaActive=0;
  return SQLITE_OK;
}

void sqlite3UddlTraceFinish(UddlMutation *entry, int rc, u32 auxiliaryRoot){
  if( !entry ) return;
  assert( !entry->attempted );
  entry->attempted=1;
  entry->primitiveRc=rc;
  /* CREATE returns its new root. DESTROY may relocate another root into the
  ** freed page in auto-vacuum mode. Neither number is a logical identity. */
  if( entry->kind==UDDL_TRACE_CREATE ) entry->root=auxiliaryRoot;
  else entry->auxiliaryRoot=auxiliaryRoot;
}

void sqlite3UddlTraceSettle(Vdbe *vm){
  UddlMutation *entry;
  if( vm->eVdbeState!=VDBE_HALT_STATE ) return;
  for(entry=vm->pUddlFirst; entry; entry=entry->pStatementNext){
    assert( entry->execution==vm->uddlExecution );
    /* Later reset/cleanup may see different connection state or diagnostics.
    ** Preserve the first settled native boundary instead of restamping it. */
    if( entry->settled ) continue;
    entry->nativeRc=vm->rc;
    entry->autoCommit=vm->db->autoCommit;
    entry->settled=1;
  }
}

void sqlite3UddlTraceDetach(Vdbe *vm){
  /* A BUSY/unsettled halt stays explicitly unsettled. Reset is not proof of
  ** cancellation, zero effects, or successful publication. Do not free facts. */
  sqlite3UddlTraceSettle(vm);
  vm->pUddlFirst=vm->pUddlLast=0;
  vm->pUddlSchemaActive=0;
  vm->uddlExecution=0;
  vm->uddlExplicitEnd=0;
  vm->uddlCommitState=0;
  sqlite3UddlEventBatchFree(vm->pUddlEmptyBatch);
  sqlite3UddlImageFree(vm->pUddlEmptyImage);
  vm->pUddlEmptyBatch=0;
  vm->pUddlEmptyImage=0;
}

void sqlite3UddlTraceFree(UddlTrace *trace){
  UddlMutation *entry, *next;
  if( !trace ) return;
  for(entry=trace->pFirst; entry; entry=next){
    next=entry->pNext;
    sqlite3_free(entry->zSchemaNames);
    sqlite3UddlImageFree(entry->pSchemaBefore);
    sqlite3UddlImageFree(entry->pSchemaAfter);
    sqlite3_free(entry);
  }
  sqlite3_free(trace);
}
/* Allocate bounded rollback bookkeeping before entering a write transaction
** or opening a statement savepoint. Ordinary/scratch B-trees are unaffected.
** Unknown local rollback state is sticky until higher-level reconciliation;
** a later successful primitive cannot turn it into known retained effects. */
int sqlite3UddlTracePrepare(sqlite3 *db, Btree *bt, int nSavepoint){
  UddlTrace *trace;
  if( db->publicationManaged!=3 || db->aDb[0].pBt!=bt ) return SQLITE_OK;
  if( nSavepoint<0 || nSavepoint>UDDL_TRACE_SAVEPOINTS ) return SQLITE_TOOBIG;
  trace=db->pUddlTrace;
  if( !trace ){
    trace=sqlite3_malloc64(sizeof(*trace));
    if( !trace ){
      sqlite3OomFault(db);
      return SQLITE_NOMEM;
    }
    memset(trace,0,sizeof(*trace));
    db->pUddlTrace=trace;
  }
  return trace->uncertain ? SQLITE_ABORT : SQLITE_OK;
}

/* Open only the savepoints the pager actually opened. Like the pager, explicit
** savepoints are materialized lazily before the next write. An unsuccessful
** begin that nevertheless entered WRITE is recorded as uncertain, not absent. */
void sqlite3UddlTraceOpen(
  sqlite3 *db, Btree *bt, int isNew, int nSavepoint, int rc
){
  UddlTrace *trace;
  if( db->publicationManaged!=3 || db->aDb[0].pBt!=bt ) return;
  trace=db->pUddlTrace;
  assert( trace && nSavepoint>=0 && nSavepoint<=UDDL_TRACE_SAVEPOINTS );
  if( isNew ){
    assert( !trace->transactionActive );
    trace->transactionActive=1;
    trace->transactionStart=trace->nEntry;
    trace->nSavepoint=0;
  }
  if( rc!=SQLITE_OK ){
    trace->uncertain=1;
    return;
  }
  while( trace->nSavepoint<nSavepoint ){
    trace->aSavepoint[trace->nSavepoint++]=trace->nEntry;
  }
}

/* Called after the real B-tree action, with its real return code. Preserve
** records and execution identity across rollback; only annotate the affected
** range. Full close/commit and ROLLBACK TO -1 have distinct lifetime semantics.
** Local RETAINED does not prove P, A, signed bytes or durable publication. */
void sqlite3UddlTraceBoundary(
  sqlite3 *db, Btree *bt, int rollback, int full, int iSavepoint, int rc
){
  UddlTrace *trace;
  UddlMutation *entry;
  int first, index=0, outcome;
  if( db->publicationManaged!=3 || db->aDb[0].pBt!=bt ) return;
  trace=db->pUddlTrace;
  if( !trace || !trace->transactionActive ) return;
  assert( iSavepoint>=-1 );
  first=trace->transactionStart;
  if( !full && iSavepoint>=0 ){
    first=iSavepoint<trace->nSavepoint
        ? trace->aSavepoint[iSavepoint] : trace->nEntry;
  }
  if( rc!=SQLITE_OK ){
    trace->uncertain=1;
    first=trace->transactionStart;
  }
  outcome=(rc!=SQLITE_OK || trace->uncertain) ? UDDL_LOCAL_UNKNOWN
         : rollback ? UDDL_LOCAL_ROLLEDBACK : UDDL_LOCAL_RETAINED;
  if( rollback || full || rc!=SQLITE_OK ){
    for(entry=trace->pFirst; entry; entry=entry->pNext, index++){
      if( index>=first && entry->localOutcome!=UDDL_LOCAL_ROLLEDBACK ){
        entry->localOutcome=(u8)outcome;
      }
    }
  }
  if( rc==SQLITE_OK ){
    if( full ){
      trace->transactionActive=0;
      trace->nSavepoint=0;
    }else{
      int remain=iSavepoint+(rollback!=0);
      if( remain<0 ) remain=0;
      if( trace->nSavepoint>remain ) trace->nSavepoint=remain;
    }
  }
}
/* An address index exists only while reconciling one unchanged table. Slots
** contain lineage-index+1, zero for unused and -1 for a removed address. */
static int uddlRowSlot(
  const UddlRowPlan *plan, int *slots, int nSlot, i64 rowid, int *found
){
  u64 hash=(u64)rowid;
  int at, removed=-1, count;
  hash^=hash>>33;
  hash*=0xff51afd7ed558ccdULL;
  hash^=hash>>33;
  hash*=0xc4ceb9fe1a85ec53ULL;
  hash^=hash>>33;
  at=(int)(hash&(nSlot-1));
  *found=0;
  for(count=0; count<nSlot; count++, at=(at+1)&(nSlot-1)){
    int value=slots[at];
    if( value==0 ) return removed>=0 ? removed : at;
    if( value<0 ){
      if( removed<0 ) removed=at;
    }else if( plan->aRow[value-1].rowid==rowid ){
      *found=1;
      return at;
    }
  }
  return removed;
}

static int uddlRowsEqual(const UddlRowImage *a, const UddlRowImage *b){
  return a->rowid==b->rowid && a->nRecord==b->nRecord
      && memcmp(a->aRecord,b->aRecord,a->nRecord)==0;
}

/* The DML consumer does not reinterpret a schema change as column-position
** continuity. Require the exact captured catalog, including defaults and
** indexes; the separate DDL consumer must account for changed catalog bytes. */
static int uddlCatalogEqual(const UddlImage *a, const UddlImage *b){
  const UddlTableImage *ta, *tb;
  const UddlRowImage *ra, *rb;
  if( a->encoding!=b->encoding ) return 0;
  for(ta=a->pTables; ta && ta->root!=1; ta=ta->pNext){}
  for(tb=b->pTables; tb && tb->root!=1; tb=tb->pNext){}
  if( !ta || !tb || !ta->rowsComplete || !tb->rowsComplete ) return 0;
  for(ra=ta->pRows, rb=tb->pRows; ra && rb; ra=ra->pNext, rb=rb->pNext){
    if( !uddlRowsEqual(ra,rb) ) return 0;
  }
  return ra==0 && rb==0;
}

void sqlite3UddlRowPlanFree(UddlRowPlan *plan){
  if( !plan ) return;
  sqlite3_free(plan->aRow);
  sqlite3_free(plan);
}

/* Reconcile actual retained DML lifetimes, without generating UUIDs, signing,
** submitting, reevaluating SQL or modifying any capture. The caller supplies
** the exact trace interval between the two owned images while holding db's
** mutex. Success is only local correspondence, never custody/publication.
** The output borrows immutable images/trace. Consume under the same owner before
** the next local transition, or discard it; this is not a reusable authority token.
** Unknown, unfinished, failed or unexplained effects cannot produce a plan.
*/
static int uddlReconcileTableRows(
  sqlite3 *db, const UddlImage *before, const UddlTableImage *oldTable,
  const UddlImage *after, const UddlTableImage *newTable,
  const UddlTrace *trace, int first, int end, int schemaVerified,
  const int *owners, int ownerId, UddlRowPlan **out
){
  UddlRowPlan *plan=0;
  const UddlRowImage *row;
  const UddlMutation *event;
  int *slots=0;
  int capacity, nSlot=8, index=0, slot, found, i, rc=SQLITE_ABORT;
  int pending=-1;
  i64 pendingRowid=0;
  u64 pendingExecution=0;
  *out=0;
  assert( sqlite3_mutex_held(db->mutex) );
  if( db->publicationManaged!=3 ) return SQLITE_MISUSE;
  if( !sqlite3UddlCaptureAllowed(db) ) return SQLITE_BUSY;
  if( first<0 || end<first || end>(trace ? trace->nEntry : 0) )
    return SQLITE_RANGE;
  if( trace && trace->uncertain ) return SQLITE_ABORT;
  if( oldTable->root<=1 || (!owners && oldTable->root!=newTable->root)
   || (!schemaVerified && (oldTable->nCol!=newTable->nCol
        || oldTable->iPKey!=newTable->iPKey
        || oldTable->tabFlags!=newTable->tabFlags))
   || oldTable->eTabType!=TABTYP_NORM || newTable->eTabType!=TABTYP_NORM
   || !oldTable->rowsComplete || !newTable->rowsComplete
   || (!schemaVerified && (strcmp(oldTable->zName,newTable->zName)!=0
                           || !uddlCatalogEqual(before,after))) ){
    return SQLITE_SCHEMA;
  }
  if( oldTable->nRows<0 || oldTable->nRows>UDDL_CAPTURE_ROWS
   || newTable->nRows<0 || newTable->nRows>UDDL_CAPTURE_ROWS
   || end-first>65536 ) return SQLITE_TOOBIG;
  capacity=oldTable->nRows+(end-first);
  while( nSlot<2*capacity ) nSlot*=2;
  plan=sqlite3_malloc64(sizeof(*plan));
  if( !plan ) goto nomem;
  memset(plan,0,sizeof(*plan));
  plan->aRow=sqlite3_malloc64((sqlite3_uint64)(capacity+1)*sizeof(*plan->aRow));
  slots=sqlite3_malloc64((sqlite3_uint64)nSlot*sizeof(*slots));
  if( !plan->aRow || !slots ) goto nomem;
  memset(plan->aRow,0,(size_t)(capacity+1)*sizeof(*plan->aRow));
  memset(slots,0,(size_t)nSlot*sizeof(*slots));
  for(row=oldTable->pRows; row; row=row->pNext){
    UddlRowLineage *line;
    if( plan->nRow>=oldTable->nRows ) goto failed;
    slot=uddlRowSlot(plan,slots,nSlot,row->rowid,&found);
    if( slot<0 || found ) goto failed;
    line=&plan->aRow[plan->nRow];
    line->pBefore=row;
    line->rowid=row->rowid;
    line->live=1;
    slots[slot]=++plan->nRow;
  }
  if( plan->nRow!=oldTable->nRows ) goto failed;
  for(event=trace ? trace->pFirst : 0; event; event=event->pNext, index++){
    UddlRowLineage *line;
    if( index<first || index>=end ) continue;
    if( AtomicLoad(&db->u1.isInterrupted) ){
      rc=SQLITE_INTERRUPT;
      goto failed;
    }
    if( event->localOutcome==UDDL_LOCAL_ROLLEDBACK ) continue;
    if( schemaVerified
     && (event->root==1 || event->kind==UDDL_TRACE_SCHEMA) ) continue;
    if( event->root==1 ){
      /* Equal endpoint catalog bytes do not prove unchanged column lifetime
      ** after drop/recreate. A DDL-aware consumer must establish that mapping. */
      rc=SQLITE_SCHEMA;
      goto failed;
    }
    if( owners && owners[index]!=ownerId ) continue;
    if( !owners && event->root!=oldTable->root ){
      /* Auto-vacuum relocation changes the old address even if a different
      ** root was destroyed. Do not silently follow a guessed table identity. */
      if( event->kind==UDDL_TRACE_DESTROY
       && event->auxiliaryRoot==oldTable->root ) goto failed;
      continue;
    }
    if( !uddlTraceSelected(db,event) || !event->attempted || event->primitiveRc!=SQLITE_OK
     || event->localOutcome==UDDL_LOCAL_UNKNOWN ) goto failed;
    if( owners && (event->kind==UDDL_TRACE_CREATE || event->kind==UDDL_TRACE_DESTROY) ){
      continue; /* Address/lifetime evidence was consumed by the schema plan. */
    }
    if( event->kind==UDDL_TRACE_CLEAR ){
      if( pending>=0 ) goto failed;
      for(i=0; i<plan->nRow; i++){
        if( plan->aRow[i].live ){
          plan->aRow[i].live=0;
          plan->aRow[i].touched=1;
        }
      }
      memset(slots,0,(size_t)nSlot*sizeof(*slots));
      continue;
    }
    if( event->kind!=UDDL_TRACE_INSERT && event->kind!=UDDL_TRACE_DELETE )
      goto failed; /* CREATE/DESTROY belongs to schema/lifetime reconciliation. */
    if( !event->rowidKnown ) goto failed;
    slot=uddlRowSlot(plan,slots,nSlot,event->rowid,&found);
    if( slot<0 ) goto failed;
    if( event->kind==UDDL_TRACE_DELETE ){
      if( !found || pending>=0 ) goto failed;
      i=slots[slot]-1;
      line=&plan->aRow[i];
      line->live=0;
      line->touched=1;
      slots[slot]=-1;
      if( event->isUpdate ){
        if( !event->updateRowidKnown ) goto failed;
        pending=i;
        pendingRowid=event->updateRowid;
        pendingExecution=event->execution;
      }
    }else if( event->isUpdate ){
      if( pending>=0 ){
        if( pendingExecution!=event->execution
         || pendingRowid!=event->rowid || found ) goto failed;
        i=pending;
        pending=-1;
        plan->aRow[i].rowid=event->rowid;
        plan->aRow[i].live=1;
        slots[slot]=i+1;
      }else{
        if( !found ) goto failed;
        i=slots[slot]-1;
      }
      plan->aRow[i].touched=1;
    }else{
      if( pending>=0 || plan->nRow>=capacity ) goto failed;
      /* REPLACE may overwrite an existing row without a separate physical
      ** Delete. An INSERT lifetime never inherits the displaced row's GUID. */
      if( found ){
        plan->aRow[slots[slot]-1].live=0;
        plan->aRow[slots[slot]-1].touched=1;
      }
      line=&plan->aRow[plan->nRow];
      line->pBirth=event;
      line->rowid=event->rowid;
      line->live=line->touched=1;
      slots[slot]=++plan->nRow;
    }
  }
  if( index!=(trace ? trace->nEntry : 0) || pending>=0 ) goto failed;
  i=0;
  for(row=newTable->pRows; row; row=row->pNext){
    UddlRowLineage *line;
    if( ++i>newTable->nRows ) goto failed;
    slot=uddlRowSlot(plan,slots,nSlot,row->rowid,&found);
    if( slot<0 || !found ) goto failed;
    line=&plan->aRow[slots[slot]-1];
    if( !line->live || line->pAfter ) goto failed;
    line->pAfter=row;
    if( !line->touched && (!line->pBefore || !uddlRowsEqual(line->pBefore,row)) )
      goto failed;
  }
  if( i!=newTable->nRows ) goto failed;
  for(i=0; i<plan->nRow; i++){
    if( plan->aRow[i].live && !plan->aRow[i].pAfter ) goto failed;
  }
  sqlite3_free(slots);
  *out=plan;
  return SQLITE_OK;
nomem:
  rc=SQLITE_NOMEM;
  sqlite3OomFault(db);
failed:
  sqlite3_free(slots);
  sqlite3UddlRowPlanFree(plan);
  return rc;
}
/* The standalone row reconciler remains strict. Only the batch builder may
** supply schemaVerified after establishing every retained schema lifetime. */
int sqlite3UddlReconcileTableRows(
  sqlite3 *db, const UddlImage *before, const UddlTableImage *oldTable,
  const UddlImage *after, const UddlTableImage *newTable,
  const UddlTrace *trace, int first, int end, UddlRowPlan **out
){
  return uddlReconcileTableRows(db,before,oldTable,after,newTable,
                                trace,first,end,0,0,-1,out);
}

/* Must match the installed managed FrozenIntent.MaxBody bound. This is an
** implementation bound, not a new Protocol 1.03 value or wire format. */
#define UDDL_EVENT_BYTES 65536
typedef struct UddlBytes UddlBytes;
struct UddlBytes { u8 *a; int n; };
typedef struct UddlColumnOrder UddlColumnOrder;
struct UddlColumnOrder { const u8 *id; int column; };

static int uddlBytesPut(UddlBytes *out, const void *a, int n){
  if( n<0 || n>UDDL_EVENT_BYTES-out->n ) return SQLITE_TOOBIG;
  if( n ) memcpy(out->a+out->n,a,(size_t)n);
  out->n+=n;
  return SQLITE_OK;
}
static int uddlVarBytes(u64 value, u8 *out){
  int n=0;
  do{
    out[n]=(u8)(value&127);
    value>>=7;
    if( value ) out[n]|=128;
    n++;
  }while( value );
  return n;
}
static int uddlBytesVar(UddlBytes *out, u64 value){
  u8 encoded[10];
  int n=uddlVarBytes(value,encoded);
  return uddlBytesPut(out,encoded,n);
}
static int uddlGuidPresent(const u8 *id){
  int i, value=0;
  for(i=0; i<16; i++) value|=id[i];
  return value!=0;
}
static int uddlColumnCompare(const void *a, const void *b){
  return memcmp(((const UddlColumnOrder*)a)->id,
                ((const UddlColumnOrder*)b)->id,16);
}

/* Strict Unicode decoding precedes encoding. SQLite may retain ill-formed
** text, but the signed protocol requires valid UTF-8. Never silently repair
** UTF-8 or unpaired UTF-16 surrogates through a replacement conversion. */
static int uddlTextCodepoint(const Mem *value, int *offset, u32 *out){
  const u8 *a=(const u8*)value->z;
  u32 cp, next, minimum;
  int at=*offset, need, i;
  if( at>=value->n ) return SQLITE_CORRUPT_BKPT;
  if( value->enc==SQLITE_UTF8 ){
    cp=a[at++];
    if( cp<0x80 ){
      *offset=at;
      *out=cp;
      return SQLITE_OK;
    }
    if( cp>=0xc2 && cp<=0xdf ){ need=1; minimum=0x80; cp&=0x1f; }
    else if( cp>=0xe0 && cp<=0xef ){ need=2; minimum=0x800; cp&=0x0f; }
    else if( cp>=0xf0 && cp<=0xf4 ){ need=3; minimum=0x10000; cp&=7; }
    else return SQLITE_MISMATCH;
    if( need>value->n-at ) return SQLITE_MISMATCH;
    for(i=0; i<need; i++){
      next=a[at++];
      if( (next&0xc0)!=0x80 ) return SQLITE_MISMATCH;
      cp=(cp<<6)|(next&0x3f);
    }
    if( cp<minimum || cp>0x10ffff || (cp>=0xd800 && cp<=0xdfff) )
      return SQLITE_MISMATCH;
  }else if( value->enc==SQLITE_UTF16LE || value->enc==SQLITE_UTF16BE ){
    int little=value->enc==SQLITE_UTF16LE;
    if( value->n-at<2 ) return SQLITE_MISMATCH;
    cp=little ? a[at]|((u32)a[at+1]<<8) : ((u32)a[at]<<8)|a[at+1];
    at+=2;
    if( cp>=0xd800 && cp<=0xdbff ){
      if( value->n-at<2 ) return SQLITE_MISMATCH;
      next=little ? a[at]|((u32)a[at+1]<<8) : ((u32)a[at]<<8)|a[at+1];
      at+=2;
      if( next<0xdc00 || next>0xdfff ) return SQLITE_MISMATCH;
      cp=0x10000+((cp-0xd800)<<10)+(next-0xdc00);
    }else if( cp>=0xdc00 && cp<=0xdfff ) return SQLITE_MISMATCH;
  }else return SQLITE_MISMATCH;
  *offset=at;
  *out=cp;
  return SQLITE_OK;
}
static int uddlTextBytes(UddlBytes *out, const Mem *value){
  int at=0, n=0, rc, width;
  u32 cp;
  u8 bytes[4];
  if( value->n<0 || (value->n && !value->z) ) return SQLITE_CORRUPT_BKPT;
  while( at<value->n ){
    rc=uddlTextCodepoint(value,&at,&cp);
    if( rc!=SQLITE_OK ) return rc;
    width=cp<0x80 ? 1 : cp<0x800 ? 2 : cp<0x10000 ? 3 : 4;
    if( n>UDDL_EVENT_BYTES-width ) return SQLITE_TOOBIG;
    n+=width;
  }
  rc=uddlBytesVar(out,(u64)n);
  if( rc!=SQLITE_OK || n>UDDL_EVENT_BYTES-out->n ) return SQLITE_TOOBIG;
  at=0;
  while( at<value->n ){
    rc=uddlTextCodepoint(value,&at,&cp);
    if( rc!=SQLITE_OK ) return rc;
    if( cp<0x80 ){ bytes[0]=(u8)cp; width=1; }
    else if( cp<0x800 ){
      bytes[0]=(u8)(0xc0|(cp>>6)); bytes[1]=(u8)(0x80|(cp&63)); width=2;
    }else if( cp<0x10000 ){
      bytes[0]=(u8)(0xe0|(cp>>12)); bytes[1]=(u8)(0x80|((cp>>6)&63));
      bytes[2]=(u8)(0x80|(cp&63)); width=3;
    }else{
      bytes[0]=(u8)(0xf0|(cp>>18)); bytes[1]=(u8)(0x80|((cp>>12)&63));
      bytes[2]=(u8)(0x80|((cp>>6)&63)); bytes[3]=(u8)(0x80|(cp&63)); width=4;
    }
    rc=uddlBytesPut(out,bytes,width);
    if( rc!=SQLITE_OK ) return rc;
  }
  return SQLITE_OK;
}
static int uddlValueBytes(UddlBytes *out, sqlite3_value *value){
  int type=sqlite3_value_type(value), rc, i;
  u8 tag, bytes[8];
  u64 bits;
  i64 integer;
  out->n=0;
  switch( type ){
    case SQLITE_NULL: tag=0; break;
    case SQLITE_INTEGER: tag=1; break;
    case SQLITE_FLOAT: tag=2; break;
    case SQLITE_TEXT: tag=3; break;
    case SQLITE_BLOB: tag=4; break;
    default: return SQLITE_MISMATCH;
  }
  rc=uddlBytesPut(out,&tag,1);
  if( rc!=SQLITE_OK ) return rc;
  if( tag==0 ) return SQLITE_OK;
  if( tag==1 ){
    integer=sqlite3_value_int64(value);
    bits=((u64)integer<<1)^(u64)-(integer<0);
    return uddlBytesVar(out,bits);
  }
  if( tag==2 ){
#ifndef SQLITE_OMIT_FLOATING_POINT
    double real=sqlite3_value_double(value);
    assert( sizeof(real)==8 );
    memcpy(&bits,&real,8);
    if( (bits&0x7ff0000000000000ULL)==0x7ff0000000000000ULL
     && (bits&0x000fffffffffffffULL)!=0 ) return SQLITE_MISMATCH;
    for(i=0; i<8; i++) bytes[i]=(u8)(bits>>(56-8*i));
    return uddlBytesPut(out,bytes,8);
#else
    return SQLITE_MISMATCH;
#endif
  }
  if( tag==3 ) return uddlTextBytes(out,(Mem*)value);
  {
    Mem *mem=(Mem*)value;
    int zero=(mem->flags&MEM_Zero) ? mem->u.nZero : 0;
    if( mem->n<0 || zero<0 || mem->n>UDDL_EVENT_BYTES-zero )
      return SQLITE_TOOBIG;
    if( mem->n && !mem->z ) return SQLITE_CORRUPT_BKPT;
    rc=uddlBytesVar(out,(u64)mem->n+zero);
    if( rc==SQLITE_OK ) rc=uddlBytesPut(out,mem->z,mem->n);
    if( rc!=SQLITE_OK || zero>UDDL_EVENT_BYTES-out->n ) return SQLITE_TOOBIG;
    memset(out->a+out->n,0,(size_t)zero);
    out->n+=zero;
  }
  return SQLITE_OK;
}
static int uddlCapturedValueBytes(
  const UddlImage *image, const UddlTableImage *table,
  const UddlRowImage *row, int column, UddlBytes *out
){
  sqlite3_value *value=0;
  int rc=sqlite3UddlImageValue(image,table,row,column,&value);
  if( rc==SQLITE_OK ) rc=uddlValueBytes(out,value);
  sqlite3_value_free(value);
  return rc;
}

/* Encode an already reconciled row using caller-established logical bindings.
** IDs are RFC/network-order bytes: table[16], row[16], column[nCol][16]. They
** must come from the owned identity map; names/rowids/ordinals cannot supply
** substitute GUIDs. This routine validates framing/uniqueness, not authority.
** SQL NULL is omitted in INSERT and explicit in UPDATE. Identical final typed
** values produce no UPDATE field; native errors remain separately observable.
** A successful no-effective-row result is *out=0,*nOut=0, not COMMIT success.
*/
static int uddlEncodeRow(
  sqlite3 *db, const UddlImage *before, const UddlTableImage *oldTable,
  const UddlImage *after, const UddlTableImage *newTable,
  const UddlRowLineage *row, const u8 *tableId, const u8 *rowId,
  const u8 *columnIds, const int *aOldColumn, u8 **out, int *nOut
){
  UddlColumnOrder *order=0;
  UddlBytes fields={0,0}, oldValue={0,0}, newValue={0,0};
  u8 *scratch=0, *encoded=0, count[10];
  int i, nField=0, nCount, size, rc=SQLITE_OK;
  u8 kind;
  *out=0;
  *nOut=0;
  assert( sqlite3_mutex_held(db->mutex) );
  if( db->publicationManaged!=3 ) return SQLITE_MISUSE;
  if( !sqlite3UddlCaptureAllowed(db) ) return SQLITE_BUSY;
  if( row->live!=(row->pAfter!=0) ) return SQLITE_ABORT;
  if( !row->pBefore && !row->pAfter ) return SQLITE_OK;
  if( !uddlGuidPresent(tableId) || !uddlGuidPresent(rowId) ) return SQLITE_AUTH;
  if( !row->pBefore && !row->pBirth ) return SQLITE_ABORT;
  kind=!row->pAfter ? 3 : row->pBefore ? 2 : 1;
  if( kind!=3 ){
    if( newTable->nCol<0 || newTable->nCol>UDDL_CAPTURE_COLUMNS
     || (kind==2 && !aOldColumn && oldTable->nCol!=newTable->nCol) ) return SQLITE_SCHEMA;
    order=sqlite3_malloc64((sqlite3_uint64)(newTable->nCol+1)*sizeof(*order));
    scratch=sqlite3_malloc64(3*UDDL_EVENT_BYTES);
    if( !order || !scratch ){ rc=SQLITE_NOMEM; goto done; }
    fields.a=scratch;
    oldValue.a=scratch+UDDL_EVENT_BYTES;
    newValue.a=scratch+2*UDDL_EVENT_BYTES;
    for(i=0; i<newTable->nCol; i++){
      order[i].id=columnIds+16*i;
      order[i].column=i;
      if( !uddlGuidPresent(order[i].id) ){ rc=SQLITE_AUTH; goto done; }
    }
    qsort(order,(size_t)newTable->nCol,sizeof(*order),uddlColumnCompare);
    for(i=1; i<newTable->nCol; i++){
      if( memcmp(order[i-1].id,order[i].id,16)==0 ){
        rc=SQLITE_AUTH;
        goto done;
      }
    }
    for(i=0; i<newTable->nCol; i++){
      int column=order[i].column;
      if( AtomicLoad(&db->u1.isInterrupted) ){ rc=SQLITE_INTERRUPT; goto done; }
      rc=uddlCapturedValueBytes(after,newTable,row->pAfter,column,&newValue);
      if( rc!=SQLITE_OK ) goto done;
      if( kind==1 && newValue.n==1 && newValue.a[0]==0 ) continue;
      if( kind==2 ){
        int oldColumn=aOldColumn ? aOldColumn[column] : column;
        if( oldColumn<0 ){
          oldValue.n=1;
          oldValue.a[0]=0; /* Column did not exist for this retained row. */
          rc=SQLITE_OK;
        }else{
          rc=uddlCapturedValueBytes(before,oldTable,row->pBefore,oldColumn,&oldValue);
        }
        if( rc!=SQLITE_OK ) goto done;
        if( oldValue.n==newValue.n
         && memcmp(oldValue.a,newValue.a,(size_t)oldValue.n)==0 ) continue;
      }
      rc=uddlBytesPut(&fields,order[i].id,16);
      if( rc==SQLITE_OK ) rc=uddlBytesPut(&fields,newValue.a,newValue.n);
      if( rc!=SQLITE_OK ) goto done;
      nField++;
    }
    if( kind==2 && nField==0 ) goto done;
  }
  nCount=kind==3 ? 0 : uddlVarBytes((u64)nField,count);
  if( fields.n>UDDL_EVENT_BYTES-33-nCount ){ rc=SQLITE_TOOBIG; goto done; }
  size=33+nCount+fields.n;
  encoded=sqlite3_malloc64((sqlite3_uint64)size);
  if( !encoded ){ rc=SQLITE_NOMEM; goto done; }
  encoded[0]=kind;
  memcpy(encoded+1,tableId,16);
  memcpy(encoded+17,rowId,16);
  if( nCount ) memcpy(encoded+33,count,(size_t)nCount);
  if( fields.n ) memcpy(encoded+33+nCount,fields.a,(size_t)fields.n);
  *out=encoded;
  *nOut=size;
done:
  sqlite3_free(order);
  sqlite3_free(scratch);
  if( rc==SQLITE_NOMEM ) sqlite3OomFault(db);
  return rc;
}
/* Public internal row encoder has no schema mapping override. The batch path
** supplies one only after checking every retained column lifetime. */
int sqlite3UddlEncodeRow(
  sqlite3 *db, const UddlImage *before, const UddlTableImage *oldTable,
  const UddlImage *after, const UddlTableImage *newTable,
  const UddlRowLineage *row, const u8 *tableId, const u8 *rowId,
  const u8 *columnIds, u8 **out, int *nOut
){
  return uddlEncodeRow(db,before,oldTable,after,newTable,row,
                       tableId,rowId,columnIds,0,out,nOut);
}

/* Private local metadata v1, consumed only from the same captured projection.
** The future projector must commit it with the matching official data/progress;
** this reader never creates, repairs or writes it. Missing metadata is not an
** invitation to synthesize identities from names, roots or rowids.
**
** sqlite_uddl_identity has one BLOB column and exactly rowid 1. Its blob is:
** "UDDLMAP1", original tuple[144], generation GUID[16], schema cookie:u32,
** table count:u32; then root-ascending entries root:u32, table GUID[16],
** column count:u32, column GUIDs in native column order, row count:u32,
** and rowid:i64/GUID[16] pairs in signed rowid order. Integers are little-endian,
** GUIDs RFC order. Catalog and SQLite-reserved internal tables have no entities.
** All other captured tables must be represented exactly once. A validated map
** is LOCAL identity evidence, not authenticated history or replay freshness.
*/
#define UDDL_MAP_BYTES (4*1024*1024)
#define UDDL_MAP_GUIDS (UDDL_CAPTURE_TABLES*(UDDL_CAPTURE_COLUMNS+1)+UDDL_CAPTURE_ROWS)

typedef struct UddlMapReader UddlMapReader;
struct UddlMapReader { const u8 *a; int n, at; };
static const u8 *uddlMapTake(UddlMapReader *r, int n){
  const u8 *p;
  if( n<0 || n>r->n-r->at ) return 0;
  p=r->a+r->at;
  r->at+=n;
  return p;
}
static u64 uddlMapLittle(const u8 *p, int n){
  u64 v=0;
  int i;
  for(i=n-1; i>=0; i--) v=(v<<8)|p[i];
  return v;
}
static int uddlMapInternal(const UddlTableImage *t){
  return t->root==1 || sqlite3_strnicmp(t->zName,"sqlite_",7)==0;
}
static int uddlMapGuidCompare(const void *a, const void *b){
  return memcmp(*(const u8 *const*)a,*(const u8 *const*)b,16);
}
static int uddlMapGuid(const u8 *id, const u8 **all, int *n){
  if( !id || !uddlGuidPresent(id) || *n>=UDDL_MAP_GUIDS ) return SQLITE_CORRUPT_BKPT;
  all[(*n)++]=id;
  return SQLITE_OK;
}
void sqlite3UddlIdentityMapFree(UddlIdentityMap *map){
  int i;
  if( !map ) return;
  if( map->aTables ){
    for(i=0; i<map->nTables; i++) sqlite3_free(map->aTables[i].aRows);
  }
  sqlite3_free(map->aTables);
  sqlite3_free(map->aData);
  sqlite3_free(map);
}
int sqlite3UddlIdentityMapRead(
  sqlite3 *db, const UddlImage *image, UddlIdentityMap **out
){
  const UddlTableImage *meta=0, *table;
  sqlite3_value *value=0;
  UddlIdentityMap *map=0;
  UddlMapReader reader;
  const u8 *p, **guids=0;
  int rc, i, j, count=0, nGuid=0, nBytes;
  u32 previous=1;
  *out=0;
  assert( sqlite3_mutex_held(db->mutex) );
  if( db->publicationManaged<2 || !db->uddlIdentityKnown ) return SQLITE_AUTH;
  if( db->nVdbeWrite || db->uddlBusy ) return SQLITE_BUSY;
  for(table=image->pTables; table; table=table->pNext){
    if( sqlite3_stricmp(table->zName,"sqlite_uddl_identity")==0 ){
      if( meta ) return SQLITE_CORRUPT_BKPT;
      meta=table;
    }else if( !uddlMapInternal(table) ) count++;
  }
  if( !meta ) return SQLITE_NOTFOUND;
  if( count>UDDL_CAPTURE_TABLES || meta->nCol!=1 || meta->nRows!=1
   || meta->iPKey!=-1 || !meta->pRows || meta->pRows->rowid!=1
   || meta->pRows->pNext || meta->hasIndex || meta->hasCheck
   || meta->hasTrigger || meta->hasForeignKey ) return SQLITE_CORRUPT_BKPT;
  rc=sqlite3UddlImageValue(image,meta,meta->pRows,0,&value);
  if( rc!=SQLITE_OK ) goto done;
  if( sqlite3_value_type(value)!=SQLITE_BLOB ) goto malformed;
  nBytes=sqlite3_value_bytes(value);
  if( nBytes<176 || nBytes>UDDL_MAP_BYTES ) goto malformed;
  p=sqlite3_value_blob(value);
  if( !p ){ rc=SQLITE_NOMEM; goto done; }
  if( memcmp(p,"UDDLMAP1",8)!=0
   || memcmp(p+8,db->uddlIdentity,144)!=0 ){
    rc=SQLITE_AUTH;
    goto done;
  }
  if( !uddlGuidPresent(p+152)
   || (u32)uddlMapLittle(p+168,4)!=(u32)image->schemaCookie
   || uddlMapLittle(p+172,4)!=(u64)count ) goto malformed;
  map=sqlite3_malloc64(sizeof(*map));
  if( !map ){ rc=SQLITE_NOMEM; goto done; }
  memset(map,0,sizeof(*map));
  map->nTables=count;
  map->nData=nBytes;
  map->aData=sqlite3_malloc64((sqlite3_uint64)nBytes);
  map->aTables=sqlite3_malloc64((sqlite3_uint64)(count+1)*sizeof(*map->aTables));
  guids=sqlite3_malloc64((sqlite3_uint64)UDDL_MAP_GUIDS*sizeof(*guids));
  /* Initialize before any destructor can traverse a partially allocated map. */
  if( map->aTables ) memset(map->aTables,0,(size_t)(count+1)*sizeof(*map->aTables));
  if( !map->aData || !map->aTables || !guids ){ rc=SQLITE_NOMEM; goto done; }
  memcpy(map->aData,p,(size_t)nBytes);
  memcpy(map->generation,p+152,16);
  reader.a=map->aData;
  reader.n=nBytes;
  reader.at=176;
  for(i=0; i<count; i++){
    UddlTableBinding *binding=&map->aTables[i];
    const UddlRowImage *row;
    u32 root;
    if( AtomicLoad(&db->u1.isInterrupted) ){ rc=SQLITE_INTERRUPT; goto done; }
    p=uddlMapTake(&reader,24);
    if( !p ) goto malformed;
    root=(u32)uddlMapLittle(p,4);
    if( root<=previous ) goto malformed;
    previous=root;
    for(table=image->pTables; table; table=table->pNext){
      if( table->root==root && !uddlMapInternal(table) ) break;
    }
    if( !table || !table->rowsComplete || table->nCol<0
     || table->nCol>UDDL_CAPTURE_COLUMNS || table->nRows<0
     || table->nRows>UDDL_CAPTURE_ROWS
     || uddlMapLittle(p+20,4)!=(u64)table->nCol ) goto malformed;
    binding->pTable=table;
    binding->id=p+4;
    rc=uddlMapGuid(binding->id,guids,&nGuid);
    if( rc!=SQLITE_OK ) goto done;
    binding->columnIds=uddlMapTake(&reader,16*table->nCol);
    if( !binding->columnIds ) goto malformed;
    for(j=0; j<table->nCol; j++){
      rc=uddlMapGuid(binding->columnIds+16*j,guids,&nGuid);
      if( rc!=SQLITE_OK ) goto done;
    }
    p=uddlMapTake(&reader,4);
    if( !p || uddlMapLittle(p,4)!=(u64)table->nRows ) goto malformed;
    binding->aRows=sqlite3_malloc64((sqlite3_uint64)(table->nRows+1)*sizeof(*binding->aRows));
    if( !binding->aRows ){ rc=SQLITE_NOMEM; goto done; }
    row=table->pRows;
    for(j=0; j<table->nRows; j++){
      p=uddlMapTake(&reader,24);
      if( !p || !row || uddlMapLittle(p,8)!=(u64)row->rowid ) goto malformed;
      binding->aRows[j].pRow=row;
      binding->aRows[j].id=p+8;
      rc=uddlMapGuid(p+8,guids,&nGuid);
      if( rc!=SQLITE_OK ) goto done;
      row=row->pNext;
    }
    if( row ) goto malformed;
  }
  if( reader.at!=reader.n ) goto malformed;
  qsort(guids,(size_t)nGuid,sizeof(*guids),uddlMapGuidCompare);
  for(i=1; i<nGuid; i++){
    if( memcmp(guids[i-1],guids[i],16)==0 ) goto malformed;
  }
  *out=map;
  map=0;
  rc=SQLITE_OK;
  goto done;
malformed:
  rc=SQLITE_CORRUPT_BKPT;
done:
  sqlite3_value_free(value);
  sqlite3_free(guids);
  sqlite3UddlIdentityMapFree(map);
  if( rc==SQLITE_NOMEM ) sqlite3OomFault(db);
  return rc;
}
const UddlTableBinding *sqlite3UddlFindTableBinding(
  const UddlIdentityMap *map, const UddlTableImage *table
){
  int i;
  if( !map ) return 0;
  for(i=0; i<map->nTables; i++){
    if( map->aTables[i].pTable==table ) return &map->aTables[i];
  }
  return 0;
}
const u8 *sqlite3UddlFindRowBinding(
  const UddlTableBinding *binding, const UddlRowImage *row
){
  int low=0, high;
  if( !binding || !row ) return 0;
  high=binding->pTable->nRows;
  while( low<high ){
    int middle=low+(high-low)/2;
    const UddlRowBinding *at=&binding->aRows[middle];
    if( at->pRow->rowid<row->rowid ) low=middle+1;
    else if( at->pRow->rowid>row->rowid ) high=middle;
    else return at->pRow==row ? at->id : 0;
  }
  return 0;
}
/* One owned native batch is the only source for later freeze/submission. Once
** freeze or transmission might have occurred, the owner must keep this exact
** request and bytes or reopen its durable record, never rebuild from SQL.
** This constructor has no persistence/publication effect. A zero-event batch
** is only a local effective-set result, not a service or COMMIT success. */
void sqlite3UddlEventBatchFree(UddlEventBatch *batch){
  int i;
  if( !batch ) return;
  for(i=0; i<batch->nEvent; i++) sqlite3_free(batch->aEvents[i].aBody);
  sqlite3UddlIdentityMapFree(batch->pNextMap);
  sqlite3_free(batch);
}
static int uddlMapContainsId(const UddlIdentityMap *map, const u8 *id){
  int i, j;
  for(i=0; i<map->nTables; i++){
    const UddlTableBinding *t=&map->aTables[i];
    if( memcmp(t->id,id,16)==0 ) return 1;
    for(j=0; j<t->pTable->nCol; j++){
      if( memcmp(t->columnIds+16*j,id,16)==0 ) return 1;
    }
    for(j=0; j<t->pTable->nRows; j++){
      if( memcmp(t->aRows[j].id,id,16)==0 ) return 1;
    }
  }
  return 0;
}
static const UddlTableImage *uddlTableAtRoot(const UddlImage *image, u32 root){
  const UddlTableImage *t, *found=0;
  for(t=image->pTables; t; t=t->pNext){
    if( t->root==root ){
      if( found ) return 0;
      found=t;
    }
  }
  return found;
}
/* Recheck all captured retained bytes before retrying a frozen native boundary.
** This is a read of the private evaluator, not SQL reevaluation, a new event
** plan or evidence of publication. No GUIDs or replacement request are made. */
int sqlite3UddlVerifyFrozenImage(sqlite3 *db){
  const UddlImage *expected=db->pUddlFrozenImage;
  const UddlTableImage *a, *b;
  const UddlRowImage *ra, *rb;
  UddlImage *actual=0;
  int rc;
  if( !expected || !db->pUddlTrace || db->pUddlTrace->uncertain
   || !db->pUddlTrace->transactionActive || db->uddlLocalState!=1 ){
    return SQLITE_ABORT;
  }
  rc=sqlite3UddlImageCapture(db,&actual);
  if( rc!=SQLITE_OK ) return rc;
  rc=SQLITE_ABORT;
  if( expected->schemaCookie!=actual->schemaCookie
   || expected->schemaGeneration!=actual->schemaGeneration
   || expected->nTables!=actual->nTables || expected->nRows!=actual->nRows
   || !uddlCatalogEqual(expected,actual) ) goto done;
  for(a=expected->pTables; a; a=a->pNext){
    b=uddlTableAtRoot(actual,a->root);
    if( !b || !a->rowsComplete || !b->rowsComplete
     || a->nCol!=b->nCol || a->nRows!=b->nRows || a->iPKey!=b->iPKey
     || a->tabFlags!=b->tabFlags || a->eTabType!=b->eTabType
     || strcmp(a->zName,b->zName)!=0 ) goto done;
    for(ra=a->pRows, rb=b->pRows; ra && rb; ra=ra->pNext, rb=rb->pNext){
      if( !uddlRowsEqual(ra,rb) ) goto done;
    }
    if( ra || rb ) goto done;
  }
  rc=SQLITE_OK;
done:
  sqlite3UddlImageFree(actual);
  return rc;
}
static void uddlMapPut(u8 *p, u64 value, int n){
  int i;
  for(i=0; i<n; i++){ p[i]=(u8)value; value>>=8; }
}
/* Construct the next LOCAL map before any service effect. Its generation is
** the original projection generation, not proof of replay freshness. This
** neither writes projector metadata nor authenticates ledger history. */
static int uddlNextMapLayout(
  const UddlIdentityMap *old, const UddlImage *after,
  const UddlTableBinding *const *sources, const UddlTableImage *const *targets,
  const u8 *const *columnIds, int nTable, UddlIdentityMap **out
){
  UddlIdentityMap *map=0;
  int i, j, bytes=176, at=176, rc, nGuid=0;
  *out=0;
  if( !old || old->nData<176 || !old->aData
   || old->nTables<0 || old->nTables>UDDL_CAPTURE_TABLES
   || nTable<0 || nTable>UDDL_CAPTURE_TABLES
   || (sources==0)!=(columnIds==0) || (sources==0)!=(targets==0)
   || (!sources && nTable!=old->nTables) ) return SQLITE_CORRUPT_BKPT;
  for(i=0; i<nTable; i++){
    const UddlTableBinding *source=sources ? sources[i] : &old->aTables[i];
    const UddlTableImage *t=targets ? targets[i] : uddlTableAtRoot(after,source->pTable->root);
    if( !t || t->nCol<0 || t->nCol>UDDL_CAPTURE_COLUMNS
     || (!columnIds && t->nCol!=source->pTable->nCol)
     || t->nRows<0 || t->nRows>UDDL_CAPTURE_ROWS ) return SQLITE_CORRUPT_BKPT;
    if( 28+16*t->nCol>UDDL_MAP_BYTES-bytes ) return SQLITE_TOOBIG;
    bytes+=28+16*t->nCol;
    if( t->nRows>(UDDL_MAP_BYTES-bytes)/24 ) return SQLITE_TOOBIG;
    bytes+=24*t->nRows;
    if( 1+t->nCol+t->nRows>UDDL_MAP_GUIDS-nGuid ) return SQLITE_TOOBIG;
    nGuid+=1+t->nCol+t->nRows;
  }
  map=sqlite3_malloc64(sizeof(*map));
  if( !map ) return SQLITE_NOMEM;
  memset(map,0,sizeof(*map));
  map->nTables=nTable;
  map->nData=bytes;
  memcpy(map->generation,old->generation,16);
  map->aData=sqlite3_malloc64((sqlite3_uint64)bytes);
  map->aTables=sqlite3_malloc64((sqlite3_uint64)(map->nTables+1)*sizeof(*map->aTables));
  if( map->aTables ) memset(map->aTables,0,(size_t)(map->nTables+1)*sizeof(*map->aTables));
  if( !map->aData || !map->aTables ){ rc=SQLITE_NOMEM; goto fail; }
  memset(map->aData,0,(size_t)bytes);
  memcpy(map->aData,old->aData,176);
  uddlMapPut(map->aData+168,(u32)after->schemaCookie,4);
  uddlMapPut(map->aData+172,(u32)nTable,4);
  for(i=0; i<map->nTables; i++){
    const UddlTableBinding *source=sources ? sources[i] : &old->aTables[i];
    UddlTableBinding *dest=&map->aTables[i];
    const UddlTableImage *t=targets ? targets[i] : uddlTableAtRoot(after,source->pTable->root);
    const UddlRowImage *row=t->pRows;
    u8 *p=map->aData+at;
    dest->pTable=t;
    uddlMapPut(p,t->root,4);
    dest->id=p+4;
    memcpy(p+4,source->id,16);
    uddlMapPut(p+20,t->nCol,4);
    dest->columnIds=p+24;
    memcpy(p+24,columnIds ? columnIds[i] : source->columnIds,(size_t)t->nCol*16);
    at+=24+16*t->nCol;
    uddlMapPut(map->aData+at,t->nRows,4);
    at+=4;
    dest->aRows=sqlite3_malloc64((sqlite3_uint64)(t->nRows+1)*sizeof(*dest->aRows));
    if( !dest->aRows ){ rc=SQLITE_NOMEM; goto fail; }
    for(j=0; j<t->nRows; j++){
      if( !row || (j && dest->aRows[j-1].pRow->rowid>=row->rowid) ) goto malformed;
      uddlMapPut(map->aData+at,(u64)row->rowid,8);
      dest->aRows[j].pRow=row;
      dest->aRows[j].id=map->aData+at+8;
      at+=24;
      row=row->pNext;
    }
    if( row ) goto malformed;
  }
  if( at!=bytes ) goto malformed;
  *out=map;
  return SQLITE_OK;
malformed:
  rc=SQLITE_CORRUPT_BKPT;
fail:
  sqlite3UddlIdentityMapFree(map);
  return rc;
}
static int uddlNextRowId(
  UddlTableBinding *table, const UddlRowImage *row, const u8 *id
){
  int low=0, high=table->pTable->nRows;
  while( low<high ){
    int middle=low+(high-low)/2;
    UddlRowBinding *at=&table->aRows[middle];
    if( at->pRow->rowid<row->rowid ) low=middle+1;
    else if( at->pRow->rowid>row->rowid ) high=middle;
    else{
      if( at->pRow!=row || uddlGuidPresent(at->id) ) return SQLITE_CORRUPT_BKPT;
      /* Mutable only while constructing this map's owned metadata buffer. */
      memcpy((u8*)at->id,id,16);
      return SQLITE_OK;
    }
  }
  return SQLITE_CORRUPT_BKPT;
}
static int uddlBatchIdentities(sqlite3 *db, u8 *ids, int *ready){
  int rc=SQLITE_OK;
  if( !*ready ){
    rc=sqlite3UddlAllocateIdentities(db,2+2*UDDL_BATCH_EVENTS,ids);
    if( rc==SQLITE_OK ) *ready=1;
  }
  return rc;
}
/* Compiler-owned schema operations establish table and column lifetimes.
** Names and root pages select a local object only after the execution trace
** and exact before/after shape agree; they never substitute for a GUID. */
typedef struct UddlSchemaTable UddlSchemaTable;
typedef struct UddlSchemaChange UddlSchemaChange;
typedef struct UddlSchemaPlan UddlSchemaPlan;
struct UddlSchemaTable {
  const UddlTableBinding *binding;
  UddlTableBinding birthBinding;
  UddlTableImage emptyBefore; /* Borrowed shape, no rows for a new table. */
  UddlTableImage currentShape; /* Borrowed fields; root follows proven moves. */
  const UddlTableImage *pShape, *pFinal;
  int nColumn, capacity, first, last, live, created, destroyed;
  u8 *birthIds;             /* Initial table/column GUIDs, immutable thereafter. */
  int *aOldColumn;           /* Final ordinal -> original ordinal, or -1. */
  u8 *columnIds;            /* Owned mutable until the complete plan freezes. */
};
struct UddlSchemaChange {
  const UddlMutation *event;
  UddlSchemaTable *table;
  u8 columnId[16];          /* Exact lifetime at this operation, including drop. */
};
struct UddlSchemaPlan {
  int nTable, nEvent, nNewId;
  u8 *newIds;               /* All identities allocated by this plan. */
  int *traceOwners;         /* Physical trace index -> exact table lifetime. */
  UddlSchemaTable tables[UDDL_CAPTURE_TABLES+UDDL_BATCH_EVENTS];
  UddlSchemaChange changes[UDDL_BATCH_EVENTS];
};
static void uddlSchemaPlanFree(UddlSchemaPlan *plan){
  int i;
  if( !plan ) return;
  for(i=0; i<plan->nTable; i++){
    sqlite3_free(plan->tables[i].aOldColumn);
    sqlite3_free(plan->tables[i].columnIds);
    sqlite3_free(plan->tables[i].birthIds);
  }
  sqlite3_free(plan->newIds);
  sqlite3_free(plan->traceOwners);
  sqlite3_free(plan);
}
static UddlSchemaTable *uddlSchemaTableAt(UddlSchemaPlan *plan, u32 root){
  int i;
  for(i=0; i<plan->nTable; i++){
    if( plan->tables[i].live && plan->tables[i].pShape->root==root ) return &plan->tables[i];
  }
  return 0;
}
static int uddlSchemaOwnsExecution(const UddlSchemaPlan *plan, u64 execution){
  int i;
  if( !plan ) return 0;
  for(i=0; i<plan->nEvent; i++){
    if( plan->changes[i].event->execution==execution ) return 1;
  }
  return 0;
}
static int uddlSchemaContainsId(const UddlSchemaPlan *plan, const u8 *id){
  int low=0, high=plan ? plan->nNewId : 0;
  while( low<high ){
    int middle=low+(high-low)/2;
    int cmp=memcmp(id,plan->newIds+16*middle,16);
    if( cmp==0 ) return 1;
    if( cmp<0 ) high=middle; else low=middle+1;
  }
  return 0;
}
static int uddlGuidBytesCompare(const void *a, const void *b){
  return memcmp(a,b,16);
}
static int uddlSchemaNewIds(
  sqlite3 *db, UddlSchemaPlan *plan, int count, u8 *out
){
  u8 *all;
  int done=0, rc;
  if( count<=0 || count>UDDL_MAP_GUIDS-plan->nNewId ) return SQLITE_TOOBIG;
  all=sqlite3_realloc64(plan->newIds,(sqlite3_uint64)(plan->nNewId+count)*16);
  if( !all ) return SQLITE_NOMEM;
  plan->newIds=all;
  while( done<count ){
    int amount=MIN(count-done,2+2*UDDL_BATCH_EVENTS);
    if( AtomicLoad(&db->u1.isInterrupted) ) return SQLITE_INTERRUPT;
    rc=sqlite3UddlAllocateIdentities(db,amount,out+16*done);
    if( rc!=SQLITE_OK ) return rc;
    memcpy(all+16*plan->nNewId,out+16*done,(size_t)amount*16);
    plan->nNewId+=amount;
    done+=amount;
  }
  return SQLITE_OK;
}
/* Collision checks cover original entities, including deleted ones, and every
** new lifetime, including entities dropped again before the boundary. */
static int uddlSchemaCheckIds(const UddlIdentityMap *map, UddlSchemaPlan *plan){
  const u8 **ids;
  int i, j, n=plan->nNewId, at=0, rc=SQLITE_OK;
  for(i=0; i<map->nTables; i++){
    const UddlTableImage *t=map->aTables[i].pTable;
    if( 1+t->nCol+t->nRows>2*UDDL_MAP_GUIDS-n ) return SQLITE_TOOBIG;
    n+=1+t->nCol+t->nRows;
  }
  ids=sqlite3_malloc64((sqlite3_uint64)(n+1)*sizeof(*ids));
  if( !ids ) return SQLITE_NOMEM;
  for(i=0; i<map->nTables; i++){
    const UddlTableBinding *binding=&map->aTables[i];
    ids[at++]=binding->id;
    for(j=0; j<binding->pTable->nCol; j++) ids[at++]=binding->columnIds+16*j;
    for(j=0; j<binding->pTable->nRows; j++) ids[at++]=binding->aRows[j].id;
  }
  for(i=0; i<plan->nNewId; i++) ids[at++]=plan->newIds+16*i;
  if( at!=n ){ sqlite3_free(ids); return SQLITE_CORRUPT_BKPT; }
  qsort(ids,(size_t)n,sizeof(*ids),uddlMapGuidCompare);
  for(i=1; i<n; i++){
    if( memcmp(ids[i-1],ids[i],16)==0 ){ rc=SQLITE_CONSTRAINT; break; }
  }
  sqlite3_free(ids);
  if( rc==SQLITE_OK && plan->nNewId>1 ){
    qsort(plan->newIds,(size_t)plan->nNewId,16,uddlGuidBytesCompare);
  }
  return rc;
}
static int uddlSchemaValueEqual(
  sqlite3_value *a, sqlite3_value *b, u8 *scratch, int *rc
){
  UddlBytes left={0,0}, right={0,0};
  *rc=SQLITE_OK;
  if( !a || !b ) return a==b;
  left.a=scratch;
  right.a=scratch+UDDL_EVENT_BYTES;
  *rc=uddlValueBytes(&left,a);
  if( *rc==SQLITE_OK ) *rc=uddlValueBytes(&right,b);
  return *rc==SQLITE_OK && left.n==right.n
      && memcmp(left.a,right.a,(size_t)left.n)==0;
}
static int uddlSchemaColumnEqual(
  const UddlColumnImage *a, const UddlColumnImage *b, const char *zName,
  u8 *scratch, int *rc
){
  *rc=SQLITE_OK;
  return strcmp(zName ? zName : a->zName,b->zName)==0
      && strcmp(a->zType,b->zType)==0 && strcmp(a->zColl,b->zColl)==0
      && a->colFlags==b->colFlags && a->affinity==b->affinity
      && a->notNull==b->notNull && a->hasDefault==b->hasDefault
      && uddlSchemaValueEqual(a->pDefault,b->pDefault,scratch,rc)
      && uddlSchemaValueEqual(a->pMissing,b->pMissing,scratch,rc);
}
/* New schema definitions must fit Protocol 1.03 exactly. Native features with
** no representation are not silently discarded. An existing supported rename
** does not use this predicate to fabricate a replacement definition. */
static int uddlSchemaColumnSupported(const UddlColumnImage *col){
  return (col->colFlags & ~(COLFLAG_HASTYPE|COLFLAG_SORTERREF))==0
      && (col->notNull==OE_None || col->notNull==OE_Default
          || col->notNull==OE_Abort)
      && col->zColl[0]==0 /* No explicit, unrepresented COLLATE clause. */
      && (!col->hasDefault || (col->pDefault && col->pMissing));
}
/* A NULL event means exact metadata equality. Otherwise only the explicit
** rename/add/drop named by that compiler record may change the shape. */
static int uddlSchemaShapeEqual(
  const UddlTableImage *a, const UddlTableImage *b,
  const UddlMutation *event, u8 *scratch, int *rc
){
  int i, j, kind=event ? event->schemaKind : 0;
  int column=event ? event->schemaColumn : -1;
  int nExpected=a ? a->nCol : 0;
  int key=a ? a->iPKey : -1;
  const char *zNew=event ? event->zSchemaNames+strlen(event->zSchemaNames)+1 : 0;
  u32 ignoredFlags=0;
  *rc=SQLITE_OK;
  if( kind==UDDL_SCHEMA_ADD_COLUMN ){ nExpected++; ignoredFlags=TF_HasNotNull; }
  if( kind==UDDL_SCHEMA_DROP_COLUMN ){
    nExpected--;
    ignoredFlags=TF_HasNotNull;
    if( key==column ) return 0;
    if( key>column ) key--;
  }
  if( !a || !b || a->root!=b->root || nExpected!=b->nCol || key!=b->iPKey
   || ((a->tabFlags^b->tabFlags)&~ignoredFlags)!=0
   || a->eTabType!=b->eTabType || a->hasIndex!=b->hasIndex
   || a->hasCheck!=b->hasCheck || a->hasTrigger!=b->hasTrigger
   || a->hasForeignKey!=b->hasForeignKey
   || strcmp(kind==UDDL_SCHEMA_RENAME_TABLE ? zNew : a->zName,b->zName)!=0
  ) return 0;
  if( kind==UDDL_SCHEMA_ADD_COLUMN ){
    if( column!=a->nCol || column>=UDDL_CAPTURE_COLUMNS
     || strcmp(b->aCol[column].zName,zNew)!=0
     || !uddlSchemaColumnSupported(&b->aCol[column]) ) return 0;
  }else if( kind==UDDL_SCHEMA_DROP_COLUMN || kind==UDDL_SCHEMA_RENAME_COLUMN ){
    const char *zOld=zNew+strlen(zNew)+1;
    if( column<0 || column>=a->nCol
     || strcmp(a->aCol[column].zName,zOld)!=0 ) return 0;
  }
  for(i=0,j=0; i<a->nCol; i++){
    const char *name=kind==UDDL_SCHEMA_RENAME_COLUMN && i==column ? zNew : 0;
    if( kind==UDDL_SCHEMA_DROP_COLUMN && i==column ) continue;
    if( j>=b->nCol
     || !uddlSchemaColumnEqual(&a->aCol[i],&b->aCol[j++],name,scratch,rc)
    ) return 0;
  }
  return j+(kind==UDDL_SCHEMA_ADD_COLUMN)==b->nCol;
}
static int uddlSchemaDefinitionSupported(const UddlTableImage *table){
  return table && table->eTabType==TABTYP_NORM
      && table->nCol>0 && table->nCol<=UDDL_CAPTURE_COLUMNS
      && table->iPKey==-1 && (table->tabFlags&~TF_HasNotNull)==0
      && !table->hasIndex && !table->hasCheck && !table->hasTrigger
      && !table->hasForeignKey && !uddlMapInternal(table);
}
static int uddlSchemaTableSupported(const UddlTableImage *table){
  int i;
  if( !uddlSchemaDefinitionSupported(table) || table->root<=1 ) return 0;
  for(i=0; i<table->nCol; i++){
    if( !uddlSchemaColumnSupported(&table->aCol[i]) ) return 0;
  }
  return 1;
}
/* Same column/default rules at prepare and retained capture. This borrows
** metadata and releases the two owned literal values on every decode result. */
static int uddlColumnDefinition(
  sqlite3 *db, UddlImage *budget, Table *source, int iCol
){
  Column *col=&source->aCol[iCol];
  const char *coll=sqlite3ColumnColl(col);
  UddlColumnImage copy;
  int rc=SQLITE_OK;
  memset(&copy,0,sizeof(copy));
  copy.zColl=(char*)(coll ? coll : "");
  copy.affinity=col->affinity;
  copy.notNull=col->notNull;
  copy.colFlags=col->colFlags;
  /* Check metadata before even decoding a literal default. */
  if( !uddlSchemaColumnSupported(&copy) ) return SQLITE_AUTH;
  copy.hasDefault=col->iDflt!=0;
  if( copy.hasDefault ) rc=uddlImageDefault(db,budget,source,iCol,&copy);
  if( rc==SQLITE_OK && !uddlSchemaColumnSupported(&copy) ) rc=SQLITE_AUTH;
  sqlite3_value_free(copy.pDefault);
  sqlite3_value_free(copy.pMissing);
  return rc;
}
/* ALTER ADD owns a partial table with an artificial name and copied old
** columns, but only the newly introduced constraints. Do not validate that
** object as a replacement table or reject unchanged existing constraints. */
static int uddlAddedDefinition(sqlite3 *db, Table *source){
  UddlImage budget;
  if( !source || !IsOrdinaryTable(source) || source->nCol<=0 )
    return SQLITE_SCHEMA;
  if( source->nCol>UDDL_CAPTURE_COLUMNS ) return SQLITE_TOOBIG;
  if( source->pIndex || source->pCheck || source->pTrigger
   || source->u.tab.pFKey || (source->tabFlags&~TF_HasNotNull)!=0 )
    return SQLITE_AUTH;
  memset(&budget,0,sizeof(budget));
  budget.nLimit=UDDL_SCHEMA_BYTES;
  budget.encoding=ENC(db);
  return uddlColumnDefinition(db,&budget,source,source->nCol-1);
}
/* The complete CREATE definition is available before its VDBE can run. Share
** the capture rules here, without inventing a root page or evaluating SQL.
** Runtime capture still checks the actual retained schema and physical trace.
** Borrow parser metadata; only the bounded typed default values are owned. */
static int uddlCreateDefinition(sqlite3 *db, Table *source){
  UddlTableImage table;
  UddlImage budget;
  int i, rc=SQLITE_OK;
  if( !source || !source->zName ) return SQLITE_SCHEMA;
  memset(&table,0,sizeof(table));
  memset(&budget,0,sizeof(budget));
  budget.nLimit=UDDL_SCHEMA_BYTES;
  budget.encoding=ENC(db);
  table.zName=source->zName;
  table.tabFlags=source->tabFlags;
  table.eTabType=source->eTabType;
  table.iPKey=source->iPKey;
  table.nCol=source->nCol;
  table.hasIndex=source->pIndex!=0;
  table.hasCheck=source->pCheck!=0;
  table.hasTrigger=source->pTrigger!=0;
  if( IsOrdinaryTable(source) ) table.hasForeignKey=source->u.tab.pFKey!=0;
  if( !uddlSchemaDefinitionSupported(&table) ) return SQLITE_AUTH;
  for(i=0; rc==SQLITE_OK && i<source->nCol; i++){
    rc=uddlColumnDefinition(db,&budget,source,i);
  }
  return rc;
}
static int uddlSchemaInitTable(
  sqlite3 *db, UddlSchemaPlan *plan, UddlSchemaTable *state,
  const UddlTableBinding *binding, const UddlTableImage *shape, int first, int end
){
  int j, rc=SQLITE_OK;
  if( !shape || shape->nCol<0 || shape->nCol>UDDL_CAPTURE_COLUMNS ){
    return SQLITE_SCHEMA;
  }
  state->binding=binding;
  state->currentShape=*shape;
  state->currentShape.pNext=0;
  state->pShape=&state->currentShape;
  state->nColumn=shape->nCol;
  state->capacity=UDDL_CAPTURE_COLUMNS;
  state->first=first;
  state->last=end;
  state->live=1;
  state->aOldColumn=sqlite3_malloc64(sizeof(int)*UDDL_CAPTURE_COLUMNS);
  state->columnIds=sqlite3_malloc64(16*UDDL_CAPTURE_COLUMNS);
  if( !state->aOldColumn || !state->columnIds ) return SQLITE_NOMEM;
  if( !binding ){
    state->birthIds=sqlite3_malloc64((sqlite3_uint64)(shape->nCol+1)*16);
    if( !state->birthIds ) return SQLITE_NOMEM;
    rc=uddlSchemaNewIds(db,plan,shape->nCol+1,state->birthIds);
    if( rc!=SQLITE_OK ) return rc;
    state->emptyBefore=*shape;
    state->emptyBefore.pNext=0;
    state->emptyBefore.pRows=0;
    state->emptyBefore.nRows=0;
    state->emptyBefore.rowsComplete=1;
    state->birthBinding.pTable=&state->emptyBefore;
    state->birthBinding.id=state->birthIds;
    state->birthBinding.columnIds=state->birthIds+16;
    state->binding=&state->birthBinding;
  }
  for(j=0; j<shape->nCol; j++) state->aOldColumn[j]=j;
  memcpy(state->columnIds,state->binding->columnIds,(size_t)shape->nCol*16);
  return SQLITE_OK;
}
static const UddlSchemaChange *uddlSchemaExecution(
  const UddlSchemaPlan *plan, u64 execution
){
  int i;
  for(i=0; plan && i<plan->nEvent; i++){
    if( plan->changes[i].event->execution==execution ) return &plan->changes[i];
  }
  return 0;
}
/* Consume physical facts in their original execution order. A root relocation
** changes an address on an already established lifetime; it never changes an
** entity GUID or discovers an association from endpoint names. */
static int uddlSchemaPhysical(
  UddlSchemaPlan *plan, const UddlMutation *event, int index
){
  const UddlSchemaChange *change=uddlSchemaExecution(plan,event->execution);
  UddlSchemaTable *table=0;
  if( event->root==1 ){
    return change ? SQLITE_OK : SQLITE_SCHEMA;
  }
  if( event->kind==UDDL_TRACE_CREATE ){
    /* TraceFinish stores the newly created root in root. auxiliaryRoot is
    ** reserved for DESTROY relocation, not a second CREATE result. */
    if( !change || change->event->schemaKind!=UDDL_SCHEMA_CREATE
     || event->root!=change->table->pShape->root || event->auxiliaryRoot!=0 ){
      return SQLITE_SCHEMA;
    }
    table=change->table;
    if( table->created ) return SQLITE_SCHEMA;
    table->created=1;
  }else if( event->kind==UDDL_TRACE_DESTROY ){
    if( !change || change->event->schemaKind!=UDDL_SCHEMA_DROP
     || event->root!=change->table->pShape->root ) return SQLITE_SCHEMA;
    table=change->table;
    if( table->destroyed ) return SQLITE_SCHEMA;
    table->destroyed=1;
    if( event->auxiliaryRoot ){
      UddlSchemaTable *moved=uddlSchemaTableAt(plan,event->auxiliaryRoot);
      if( !moved || moved==table || uddlSchemaTableAt(plan,event->root) ){
        return SQLITE_SCHEMA; /* Unknown/index/internal-root move. */
      }
      moved->currentShape.root=event->root;
    }
  }else{
    if( event->kind!=UDDL_TRACE_INSERT && event->kind!=UDDL_TRACE_DELETE
     && event->kind!=UDDL_TRACE_CLEAR ) return SQLITE_SCHEMA;
    if( change && change->event->schemaKind==UDDL_SCHEMA_DROP
     && !change->table->destroyed
     && event->root==change->table->pShape->root ){
      table=change->table;
    }else{
      table=uddlSchemaTableAt(plan,event->root);
    }
    if( !table ) return SQLITE_SCHEMA;
  }
  plan->traceOwners[index]=(int)(table-plan->tables);
  return SQLITE_OK;
}
static int uddlSchemaTableCompare(const void *left, const void *right){
  u32 a=(*(UddlSchemaTable *const*)left)->pShape->root;
  u32 b=(*(UddlSchemaTable *const*)right)->pShape->root;
  return a<b ? -1 : a>b;
}
static int uddlSchemaPlan(
  sqlite3 *db, const UddlImage *before, const UddlImage *after,
  const UddlIdentityMap *map, const UddlTrace *trace, int first, int end,
  UddlSchemaPlan **out
){
  UddlSchemaPlan *plan=0;
  const UddlMutation *event;
  const UddlTableImage *a, *b;
  u8 *scratch=0;
  int index=0, i, j, n=0, valueRc=SQLITE_OK, rc=SQLITE_SCHEMA;
  *out=0;
  for(event=trace ? trace->pFirst : 0; event; event=event->pNext,index++){
    if( index<first || index>=end || event->localOutcome==UDDL_LOCAL_ROLLEDBACK
     || event->kind!=UDDL_TRACE_SCHEMA ) continue;
    n++;
  }
  if( index!=(trace ? trace->nEntry : 0) ) return SQLITE_ABORT;
  if( AtomicLoad(&db->u1.isInterrupted) ) return SQLITE_INTERRUPT;
  if( !n ) return SQLITE_OK;
  if( n>UDDL_BATCH_EVENTS ) return SQLITE_TOOBIG;
  if( before->encoding!=after->encoding
   || map->nTables<0 || map->nTables>UDDL_CAPTURE_TABLES ) return SQLITE_SCHEMA;
  plan=sqlite3_malloc64(sizeof(*plan));
  if( !plan ) goto nomem;
  memset(plan,0,sizeof(*plan));
  plan->nTable=map->nTables;
  if( !trace || trace->nEntry<0 || trace->nEntry>65536 ) goto done;
  plan->traceOwners=sqlite3_malloc64((sqlite3_uint64)(trace->nEntry+1)*sizeof(int));
  if( !plan->traceOwners ) goto nomem;
  for(i=0; i<trace->nEntry; i++) plan->traceOwners[i]=-1;
  scratch=sqlite3_malloc64(2*UDDL_EVENT_BYTES);
  if( !scratch ) goto nomem;
  for(i=0; i<plan->nTable; i++){
    UddlSchemaTable *state=&plan->tables[i];
    if( AtomicLoad(&db->u1.isInterrupted) ){ rc=SQLITE_INTERRUPT; goto done; }
    rc=uddlSchemaInitTable(db,plan,state,&map->aTables[i],
                           map->aTables[i].pTable,first,end);
    if( rc!=SQLITE_OK ) goto done;
    rc=SQLITE_SCHEMA;
  }
  index=0;
  for(event=trace->pFirst; event; event=event->pNext,index++){
    UddlSchemaTable *state;
    UddlSchemaChange *change;
    if( AtomicLoad(&db->u1.isInterrupted) ){ rc=SQLITE_INTERRUPT; goto done; }
    if( index<first || index>=end || event->localOutcome==UDDL_LOCAL_ROLLEDBACK ){
      continue;
    }
    if( !uddlTraceSelected(db,event) || !event->attempted
     || event->primitiveRc!=SQLITE_OK || event->localOutcome==UDDL_LOCAL_UNKNOWN ){
      rc=SQLITE_ABORT;
      goto done;
    }
    if( event->kind!=UDDL_TRACE_SCHEMA ){
      rc=uddlSchemaPhysical(plan,event,index);
      if( rc!=SQLITE_OK ) goto done;
      rc=SQLITE_SCHEMA;
      continue;
    }
    if( !uddlTraceSelected(db,event) || !event->attempted
     || event->primitiveRc!=SQLITE_OK || !event->schemaFinished
     || event->localOutcome==UDDL_LOCAL_UNKNOWN || !event->zSchemaNames
     || event->schemaKind<UDDL_SCHEMA_CREATE
     || event->schemaKind>UDDL_SCHEMA_RENAME_COLUMN
     || uddlSchemaOwnsExecution(plan,event->execution) ) goto done;
    change=&plan->changes[plan->nEvent];
    change->event=event;
    if( event->schemaKind==UDDL_SCHEMA_CREATE ){
      if( event->pSchemaBefore || event->root!=0 || event->schemaColumn!=-1
       || event->schemaColumnsBefore!=0 || !event->pSchemaAfter
       || event->pSchemaAfter->encoding!=before->encoding
       || event->pSchemaAfter->nTables!=1
       || !uddlSchemaTableSupported(event->pSchemaAfter->pTables)
       || event->auxiliaryRoot!=event->pSchemaAfter->pTables->root
       || event->schemaColumnsAfter!=event->pSchemaAfter->pTables->nCol
       || strcmp(event->zSchemaNames,event->pSchemaAfter->pTables->zName)!=0
       || uddlSchemaTableAt(plan,event->auxiliaryRoot)
       || plan->nTable>=UDDL_CAPTURE_TABLES+UDDL_BATCH_EVENTS ) goto done;
      state=&plan->tables[plan->nTable++];
      rc=uddlSchemaInitTable(db,plan,state,0,event->pSchemaAfter->pTables,index,end);
      if( rc!=SQLITE_OK ) goto done;
      rc=SQLITE_SCHEMA;
      change->table=state;
      plan->traceOwners[index]=(int)(state-plan->tables);
      plan->nEvent++;
      continue;
    }
    state=uddlSchemaTableAt(plan,event->root);
    if( !state || strcmp(state->pShape->zName,event->zSchemaNames)!=0
     || event->schemaColumnsBefore!=state->nColumn
     || !event->pSchemaBefore || event->pSchemaBefore->nTables!=1
     || event->pSchemaBefore->encoding!=before->encoding ) goto done;
    if( event->schemaKind==UDDL_SCHEMA_DROP ){
      if( event->schemaColumn!=-1 || event->pSchemaAfter || event->auxiliaryRoot
       || event->schemaColumnsAfter
       || state->pShape->hasIndex || state->pShape->hasTrigger
       || state->pShape->hasForeignKey ) goto done;
      if( !uddlSchemaShapeEqual(state->pShape,event->pSchemaBefore->pTables,
                                0,scratch,&valueRc) ){
        rc=valueRc==SQLITE_OK ? SQLITE_SCHEMA : valueRc;
        goto done;
      }
      change->table=state;
      state->live=0;
      state->last=index;
      plan->traceOwners[index]=(int)(state-plan->tables);
      plan->nEvent++;
      continue;
    }
    if( event->root!=event->auxiliaryRoot || !event->pSchemaAfter
     || event->pSchemaAfter->nTables!=1
     || event->pSchemaAfter->encoding!=before->encoding
     || !event->pSchemaAfter->pTables
     || event->schemaColumnsAfter!=event->pSchemaAfter->pTables->nCol ) goto done;
    if( !uddlSchemaShapeEqual(state->pShape,event->pSchemaBefore->pTables,
                              0,scratch,&valueRc)
     || !uddlSchemaShapeEqual(state->pShape,event->pSchemaAfter->pTables,
                              event,scratch,&valueRc) ){
      rc=valueRc==SQLITE_OK ? SQLITE_SCHEMA : valueRc;
      goto done;
    }
    change->table=state;
    j=event->schemaColumn;
    if( event->schemaKind==UDDL_SCHEMA_ADD_COLUMN ){
      if( j!=state->nColumn || j>=state->capacity ) goto done;
      rc=uddlSchemaNewIds(db,plan,1,change->columnId);
      if( rc!=SQLITE_OK ) goto done;
      rc=SQLITE_SCHEMA;
      memcpy(state->columnIds+16*j,change->columnId,16);
      state->aOldColumn[j]=-1;
      state->nColumn++;
    }else if( event->schemaKind==UDDL_SCHEMA_DROP_COLUMN
           || event->schemaKind==UDDL_SCHEMA_RENAME_COLUMN ){
      if( j<0 || j>=state->nColumn ) goto done;
      memcpy(change->columnId,state->columnIds+16*j,16);
      if( event->schemaKind==UDDL_SCHEMA_DROP_COLUMN ){
        int count=state->nColumn-j-1;
        memmove(state->columnIds+16*j,state->columnIds+16*(j+1),(size_t)count*16);
        memmove(state->aOldColumn+j,state->aOldColumn+j+1,(size_t)count*sizeof(int));
        state->nColumn--;
      }
    }else if( j!=-1 ){
      goto done;
    }
    state->currentShape=*event->pSchemaAfter->pTables;
    state->currentShape.pNext=0;
    plan->traceOwners[index]=(int)(state-plan->tables);
    plan->nEvent++;
  }
  for(b=after->pTables; b; b=b->pNext){
    UddlSchemaTable *state;
    if( AtomicLoad(&db->u1.isInterrupted) ){ rc=SQLITE_INTERRUPT; goto done; }
    if( !b->rowsComplete ) goto done;
    if( uddlMapInternal(b) ){
      a=uddlTableAtRoot(before,b->root);
      if( !a || !uddlMapInternal(a)
       || !uddlSchemaShapeEqual(a,b,0,scratch,&valueRc) ){
        rc=valueRc==SQLITE_OK ? SQLITE_SCHEMA : valueRc;
        goto done;
      }
      continue;
    }
    state=uddlSchemaTableAt(plan,b->root);
    if( !state || state->pFinal
     || !uddlSchemaShapeEqual(state->pShape,b,0,scratch,&valueRc) ){
      rc=valueRc==SQLITE_OK ? SQLITE_SCHEMA : valueRc;
      goto done;
    }
    state->pFinal=b;
  }
  for(a=before->pTables; a; a=a->pNext){
    if( uddlMapInternal(a) && !uddlTableAtRoot(after,a->root) ) goto done;
  }
  for(i=0; i<plan->nTable; i++){
    UddlSchemaTable *state=&plan->tables[i];
    if( state->live!=(state->pFinal!=0)
     || (state->birthIds && !state->created)
     || (!state->live && !state->destroyed) ) goto done;
  }
  rc=uddlSchemaCheckIds(map,plan);
  if( rc!=SQLITE_OK ) goto done;
  *out=plan;
  plan=0;
  rc=SQLITE_OK;
  goto done;
nomem:
  rc=SQLITE_NOMEM;
  sqlite3OomFault(db);
done:
  sqlite3_free(scratch);
  uddlSchemaPlanFree(plan);
  return rc;
}
static int uddlNameBytes(UddlBytes *out, const char *z){
  Mem text;
  memset(&text,0,sizeof(text));
  text.z=(char*)z;
  text.n=sqlite3Strlen30(z);
  text.enc=SQLITE_UTF8;
  return uddlTextBytes(out,&text);
}
static int uddlSchemaColumnBytes(
  UddlBytes *out, const u8 *id, const UddlColumnImage *column
){
  u8 flags=column->notNull==OE_None, present=column->hasDefault;
  int rc;
  if( !uddlSchemaColumnSupported(column) ) return SQLITE_AUTH;
  rc=uddlBytesPut(out,id,16);
  if( rc==SQLITE_OK ) rc=uddlNameBytes(out,column->zName);
  if( rc==SQLITE_OK ) rc=uddlNameBytes(out,column->zType);
  if( rc==SQLITE_OK ) rc=uddlBytesPut(out,&flags,1);
  if( rc==SQLITE_OK ) rc=uddlBytesPut(out,&present,1);
  if( rc==SQLITE_OK && present ){
    UddlBytes value={0,0};
    value.a=sqlite3_malloc64(UDDL_EVENT_BYTES);
    if( !value.a ) return SQLITE_NOMEM;
    rc=uddlValueBytes(&value,column->pDefault);
    if( rc==SQLITE_OK ) rc=uddlBytesPut(out,value.a,value.n);
    sqlite3_free(value.a);
  }
  return rc;
}
static int uddlEncodeSchema(
  const UddlSchemaChange *change, u8 **out, int *nOut
){
  const UddlMutation *event=change->event;
  const char *name=event->zSchemaNames;
  const char *zNew=name+strlen(name)+1;
  const char *zOld=zNew+strlen(zNew)+1;
  UddlBytes encoded={0,0};
  u8 kind;
  int rc;
  *out=0;
  *nOut=0;
  switch( event->schemaKind ){
    case UDDL_SCHEMA_CREATE: kind=0x10; break;
    case UDDL_SCHEMA_DROP: kind=0x11; break;
    case UDDL_SCHEMA_RENAME_TABLE: kind=0x12; break;
    case UDDL_SCHEMA_ADD_COLUMN: kind=0x13; break;
    case UDDL_SCHEMA_DROP_COLUMN: kind=0x14; break;
    case UDDL_SCHEMA_RENAME_COLUMN: kind=0x15; break;
    default: return SQLITE_SCHEMA;
  }
  if( (kind==0x12 || kind==0x15)
   && strcmp(kind==0x12 ? name : zOld,zNew)==0 ) return SQLITE_OK;
  encoded.a=sqlite3_malloc64(UDDL_EVENT_BYTES);
  if( !encoded.a ) return SQLITE_NOMEM;
  rc=uddlBytesPut(&encoded,&kind,1);
  if( rc==SQLITE_OK ) rc=uddlBytesPut(&encoded,change->table->binding->id,16);
  if( rc==SQLITE_OK && kind==0x10 ){
    const UddlTableImage *shape=event->pSchemaAfter->pTables;
    int i;
    rc=uddlNameBytes(&encoded,shape->zName);
    if( rc==SQLITE_OK ) rc=uddlBytesVar(&encoded,(u64)shape->nCol);
    for(i=0; rc==SQLITE_OK && i<shape->nCol; i++){
      rc=uddlSchemaColumnBytes(&encoded,change->table->birthIds+16*(i+1),
                              &shape->aCol[i]);
    }
  }else if( rc==SQLITE_OK && kind==0x13 ){
    rc=uddlSchemaColumnBytes(&encoded,change->columnId,
                            &event->pSchemaAfter->pTables->aCol[event->schemaColumn]);
  }else{
    if( rc==SQLITE_OK && (kind==0x14 || kind==0x15) ){
      rc=uddlBytesPut(&encoded,change->columnId,16);
    }
    if( rc==SQLITE_OK && (kind==0x12 || kind==0x15) ){
      rc=uddlNameBytes(&encoded,zNew);
    }
  }
  if( rc==SQLITE_OK ){
    *out=encoded.a;
    *nOut=encoded.n;
  }else{
    sqlite3_free(encoded.a);
  }
  return rc;
}

int sqlite3UddlBuildDmlBatch(
  sqlite3 *db, const UddlImage *after, int first, int end, UddlEventBatch **out
){
  const UddlImage *before=db->pUddlBaseline;
  const UddlIdentityMap *map=db->pUddlIdentityMap;
  const UddlTrace *trace=db->pUddlTrace;
  const UddlMutation *event;
  const UddlTableImage *oldMeta=0, *newMeta=0, *t;
  UddlEventBatch *batch=0;
  UddlRowPlan *plan=0;
  UddlSchemaPlan *schema=0;
  const u8 *columns[UDDL_CAPTURE_TABLES];
  const UddlTableBinding *sources[UDDL_CAPTURE_TABLES];
  const UddlTableImage *targets[UDDL_CAPTURE_TABLES];
  UddlSchemaTable *alive[UDDL_CAPTURE_TABLES];
  int nAlive=0;
  u8 ids[(2+2*UDDL_BATCH_EVENTS)*16];
  u8 *body=0;
  int rc=SQLITE_OK, i, j, index=0, ready=0, newRows=0, nBody=0;
  *out=0;
  assert( sqlite3_mutex_held(db->mutex) );
  if( db->publicationManaged!=3 || !before || !after || !map
   || !db->uddlIdentityKnown ) return SQLITE_AUTH;
  if( !sqlite3UddlCaptureAllowed(db) || sqlite3UddlHasRequest(db) ) return SQLITE_BUSY;
  if( first<0 || end<first || end>(trace ? trace->nEntry : 0) ) return SQLITE_RANGE;
  if( trace && trace->uncertain ) return SQLITE_ABORT;
  for(t=before->pTables; t; t=t->pNext){
    if( sqlite3_stricmp(t->zName,"sqlite_uddl_identity")==0 ) oldMeta=t;
  }
  for(t=after->pTables; t; t=t->pNext){
    if( sqlite3_stricmp(t->zName,"sqlite_uddl_identity")==0 ) newMeta=t;
  }
  if( !oldMeta || !newMeta || oldMeta->root!=newMeta->root
   || oldMeta->nRows!=1 || newMeta->nRows!=1 || !oldMeta->pRows
   || !newMeta->pRows || !uddlRowsEqual(oldMeta->pRows,newMeta->pRows) ) return SQLITE_AUTH;
  rc=uddlSchemaPlan(db,before,after,map,trace,first,end,&schema);
  if( rc!=SQLITE_OK ) goto done;
  if( !schema && (!uddlCatalogEqual(before,after)
                  || before->nTables!=after->nTables) ){
    rc=SQLITE_SCHEMA;
    goto done;
  }
  /* Check the whole interval first. A per-table consumer alone must not omit
  ** an unexplained operation against a root that has no logical binding. */
  for(event=trace ? trace->pFirst : 0; event; event=event->pNext, index++){
    if( index<first || index>=end || event->localOutcome==UDDL_LOCAL_ROLLEDBACK ) continue;
    if( !uddlTraceSelected(db,event) || !event->attempted || event->primitiveRc!=SQLITE_OK
     || event->localOutcome==UDDL_LOCAL_UNKNOWN ){
      rc=SQLITE_ABORT;
      goto done;
    }
    if( schema ) continue; /* The complete physical interval was classified. */
    if( event->root==1 || event->kind==UDDL_TRACE_CREATE
     || event->kind==UDDL_TRACE_DESTROY || event->kind==UDDL_TRACE_SCHEMA ){
      rc=SQLITE_SCHEMA;
      goto done;
    }
    t=uddlTableAtRoot(before,event->root);
    if( !t || t==oldMeta
     || (!uddlMapInternal(t) && !sqlite3UddlFindTableBinding(map,t)) ){
      rc=SQLITE_AUTH;
      goto done;
    }
  }
  batch=sqlite3_malloc64(sizeof(*batch));
  if( !batch ){ rc=SQLITE_NOMEM; goto done; }
  memset(batch,0,sizeof(*batch));
  if( schema ){
    for(i=0; i<schema->nTable; i++){
      if( !schema->tables[i].live ) continue;
      if( nAlive>=UDDL_CAPTURE_TABLES ){ rc=SQLITE_TOOBIG; goto done; }
      alive[nAlive++]=&schema->tables[i];
    }
    qsort(alive,(size_t)nAlive,sizeof(*alive),uddlSchemaTableCompare);
    for(i=0; i<nAlive; i++){
      if( i && alive[i-1]->pShape->root>=alive[i]->pShape->root ){
        rc=SQLITE_SCHEMA;
        goto done;
      }
      sources[i]=alive[i]->binding;
      targets[i]=alive[i]->pFinal;
      columns[i]=alive[i]->columnIds;
    }
  }else{
    nAlive=map->nTables;
  }
  rc=uddlNextMapLayout(map,after,schema ? sources : 0,schema ? targets : 0,
                       schema ? columns : 0,nAlive,&batch->pNextMap);
  if( rc!=SQLITE_OK ) goto done;
  /* Preserve the order of retained logical schema operations and their GUIDs.
  ** Catalog/helper invocations and rolled-back operations add no events. */
  for(i=0; schema && i<schema->nEvent; i++){
    if( AtomicLoad(&db->u1.isInterrupted) ){ rc=SQLITE_INTERRUPT; goto done; }
    rc=uddlEncodeSchema(&schema->changes[i],&body,&nBody);
    if( rc!=SQLITE_OK ) goto done;
    if( !body ) continue;
    if( batch->nEvent>=UDDL_BATCH_EVENTS || nBody>1048576-batch->nBytes ){
      rc=SQLITE_TOOBIG;
      goto done;
    }
    rc=uddlBatchIdentities(db,ids,&ready);
    if( rc!=SQLITE_OK ) goto done;
    memcpy(batch->aEvents[batch->nEvent].blockId,ids+16*(2+batch->nEvent),16);
    batch->aEvents[batch->nEvent].aBody=body;
    batch->aEvents[batch->nEvent].nBody=nBody;
    batch->nEvent++;
    batch->nBytes+=nBody;
    body=0;
  }
  for(i=0; i<nAlive; i++){
    const UddlTableBinding *binding=schema ? sources[i] : &map->aTables[i];
    const UddlTableImage *oldTable=binding->pTable;
    const UddlTableImage *newTable=schema ? targets[i] : uddlTableAtRoot(after,oldTable->root);
    if( !newTable ){ rc=SQLITE_SCHEMA; goto done; }
    rc=uddlReconcileTableRows(db,before,oldTable,after,newTable,
                              trace,schema ? alive[i]->first : first,
                              end,schema!=0,schema ? schema->traceOwners : 0,
                              schema ? (int)(alive[i]-schema->tables) : -1,&plan);
    if( rc!=SQLITE_OK ) goto done;
    for(j=0; j<plan->nRow; j++){
      const UddlRowLineage *row=&plan->aRow[j];
      const u8 *rowId;
      if( AtomicLoad(&db->u1.isInterrupted) ){ rc=SQLITE_INTERRUPT; goto done; }
      if( !row->pBefore && !row->pAfter ) continue;
      if( row->pBefore ){
        rowId=sqlite3UddlFindRowBinding(binding,row->pBefore);
        if( !rowId ){ rc=SQLITE_AUTH; goto done; }
      }else{
        if( !row->pBirth ){ rc=SQLITE_ABORT; goto done; }
        if( newRows>=UDDL_BATCH_EVENTS ){ rc=SQLITE_TOOBIG; goto done; }
        rc=uddlBatchIdentities(db,ids,&ready);
        if( rc!=SQLITE_OK ) goto done;
        rowId=ids+16*(2+UDDL_BATCH_EVENTS+newRows++);
        if( uddlMapContainsId(map,rowId) ){ rc=SQLITE_CONSTRAINT; goto done; }
      }
      if( row->pAfter ){
        rc=uddlNextRowId(&batch->pNextMap->aTables[i],row->pAfter,rowId);
        if( rc!=SQLITE_OK ) goto done;
      }
      rc=uddlEncodeRow(db,before,oldTable,after,newTable,row,
                       binding->id,rowId,
                       schema ? alive[i]->columnIds : binding->columnIds,
                       schema ? alive[i]->aOldColumn : 0,&body,&nBody);
      if( rc!=SQLITE_OK ) goto done;
      if( !body ) continue;
      if( batch->nEvent>=UDDL_BATCH_EVENTS || nBody>1048576-batch->nBytes ){
        rc=SQLITE_TOOBIG;
        goto done;
      }
      rc=uddlBatchIdentities(db,ids,&ready);
      if( rc!=SQLITE_OK ) goto done;
      memcpy(batch->aEvents[batch->nEvent].blockId,ids+16*(2+batch->nEvent),16);
      batch->aEvents[batch->nEvent].aBody=body;
      batch->aEvents[batch->nEvent].nBody=nBody;
      batch->nEvent++;
      batch->nBytes+=nBody;
      body=0;
    }
    sqlite3UddlRowPlanFree(plan);
    plan=0;
  }
  for(i=0; i<batch->pNextMap->nTables; i++){
    const UddlTableBinding *binding=&batch->pNextMap->aTables[i];
    for(j=0; j<binding->pTable->nRows; j++){
      if( !uddlGuidPresent(binding->aRows[j].id) ){ rc=SQLITE_CORRUPT_BKPT; goto done; }
    }
  }
  if( batch->nEvent ){
    /* Independent UUID allocations for new columns and the request/event/row
    ** pool must not collide. Refuse before any frozen request can be exposed. */
    for(i=0; i<2+2*UDDL_BATCH_EVENTS; i++){
      if( uddlMapContainsId(map,ids+16*i)
       || uddlSchemaContainsId(schema,ids+16*i) ){
        rc=SQLITE_CONSTRAINT;
        goto done;
      }
    }
    memcpy(batch->request,ids,16);
    memcpy(batch->business,ids+16,16);
  }
  *out=batch;
  batch=0;
done:
  sqlite3_free(body);
  sqlite3UddlRowPlanFree(plan);
  uddlSchemaPlanFree(schema);
  sqlite3UddlEventBatchFree(batch);
  if( rc==SQLITE_NOMEM ) sqlite3OomFault(db);
  return rc;
}
/* Called only at the retained-effects COMMIT boundary, after native immediate/
** deferred constraints and commit-hook approval. It does not advance a VM,
** commit/rollback scratch, freeze a request or submit to the service. The
** caller owns the complete image/batch and must retain them once F may exist. */
int sqlite3UddlBuildCommitBatch(
  Vdbe *vm, UddlImage **imageOut, UddlEventBatch **batchOut
){
  sqlite3 *db=vm->db;
  UddlImage *image=0;
  UddlEventBatch *batch=0;
  Btree *bt=db->aDb[0].pBt;
  int rc;
  *imageOut=0;
  *batchOut=0;
  assert( sqlite3_mutex_held(db->mutex) );
  if( db->publicationManaged!=3 || !bt || sqlite3BtreeSharable(bt)
   || !sqlite3PagerIsMemdb(sqlite3BtreePager(bt)) ) return SQLITE_AUTH;
  if( db->pUddlCaptureOwner || db->uddlBusy || sqlite3UddlHasRequest(db) ){
    return SQLITE_BUSY;
  }
  if( !db->pUddlTrace || !db->pUddlTrace->transactionActive
   || db->pUddlTrace->uncertain || sqlite3BtreeTxnState(bt)!=SQLITE_TXN_WRITE ){
    return SQLITE_ABORT;
  }
  db->pUddlCaptureOwner=vm;
  if( !sqlite3UddlCaptureAllowed(db) ){
    rc=SQLITE_BUSY;
  }else{
    rc=sqlite3UddlImageCapture(db,&image);
    if( rc==SQLITE_OK ){
      rc=sqlite3UddlBuildDmlBatch(db,image,db->pUddlTrace->transactionStart,
                                db->pUddlTrace->nEntry,&batch);
    }
  }
  db->pUddlCaptureOwner=0;
  if( rc==SQLITE_OK ){
    *imageOut=image;
    *batchOut=batch;
  }else{
    sqlite3UddlImageFree(image);
    sqlite3UddlEventBatchFree(batch);
  }
  return rc;
}
#endif /* SQLITE_ENABLE_UDDL_NATIVE */
