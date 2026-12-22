/* Private synchronous stage only. Route strings are immutable P/Invoke
** inputs from the original stage issuer. No mapping or permission grant.
** All stack views expire before the managed callback returns to its caller. */
#include "RegisteredWalSession.inc"
#include "RegisteredWalPages.inc"
#include "WindowsStageIngress.inc"

typedef struct UddlStageSession {
  UddlStageMain *main;
  UddlStageOwner owner;
  char instance[33], replay[33], generation[33];
  int phase;
} UddlStageSession;

typedef int (__cdecl *UddlInspectStage)(UddlStageSession*,const UddlStageEvidence*,
                                      int,void**,sqlite3_int64*);
typedef int (__cdecl *UddlApplyStage)(UddlStageSession*,sqlite3*,UddlInspectStage);

static void uddlStageGuid(char *out,const GUID *id){
  const BYTE *p=id->Data4;
  sqlite3_snprintf(33,out,"%08x%04x%04x%02x%02x%02x%02x%02x%02x%02x%02x",
    (unsigned)id->Data1,(unsigned)id->Data2,(unsigned)id->Data3,
    (unsigned)p[0],(unsigned)p[1],(unsigned)p[2],(unsigned)p[3],
    (unsigned)p[4],(unsigned)p[5],(unsigned)p[6],(unsigned)p[7]);
}

/* Independent held main plus role-ordered observations within this one
** transaction sequence. These observations do not establish acquisition
** provenance or a live-generation file set. Never replace earlier facts. */
static int __cdecl uddlStageInspect(UddlStageSession *session,
  const UddlStageEvidence *e, int phase, void **pages, sqlite3_int64 *size){
  UddlStageMain *s;
  sqlite3 *db;
  Pager *pager;
  UddlWinFileFacts pin;
  int rc=SQLITE_CANTOPEN;
  if( !pages || !size ) return SQLITE_MISUSE;
  *pages=0; *size=0;
  if( !session || !(s=session->main) || !(db=s->db) || !e ||
      uddlMainTrace!=&s->trace || s->trace.uncertain || s->trace.closed ||
      phase!=session->phase || phase<0 || phase>2 ) return rc;
  sqlite3_mutex_enter(db->mutex);
  if( db->nDb!=2 || !db->aDb || db->aDb[0].pBt!=s->tree ||
      db->publicationManaged || db->pVfs!=s->vfs || db->autoCommit ) goto leave;
  sqlite3BtreeEnter(s->tree);
  pager=sqlite3BtreePager(s->tree);
  if( sqlite3BtreeTxnState(s->tree)!=(phase==2 ? SQLITE_TXN_READ : SQLITE_TXN_WRITE) ||
      sqlite3PagerFile(pager)!=(sqlite3_file*)s->trace.slot ||
      s->trace.slot->h!=s->trace.handle ||
      !uddlWinObserveFile(s->pin,&pin) || !uddlWinWalFileFactsUsable(&pin) ||
      !uddlWinSameObject(&s->original,&pin) ) goto done;
  if( !uddlStageHeld(&s->trace,pager) ) goto done;
  if( phase==0 ){
    session->owner.pins.mainFile=s->original;
    session->owner.pins.walFile=s->files.wal.facts;
    session->owner.pins.shmFile=s->files.pin.file;
  }
  rc=uddlWinCompareStage(&session->owner,e);
  if( rc==SQLITE_OK && phase==2 )
    rc=uddlCopyWalPages(s->tree,pager,0,pages,size);
  if( rc==SQLITE_OK ) session->phase++;
done:
  sqlite3BtreeLeave(s->tree);
leave:
  sqlite3_mutex_leave(db->mutex);
  return rc;
}

static int uddlStageContinue(UddlStageMain *s,const UddlStageRoute *route,
                             UddlApplyStage apply){
  UddlStageSession session;
  int rc;
  memset(&session,0,sizeof(session));
  session.main=s;
  session.owner.tree=s->tree;
  uddlStageGuid(session.instance,&s->key.instance);
  uddlStageGuid(session.replay,&s->key.replay);
  uddlStageGuid(session.generation,&s->key.generation);
  session.owner.instance=session.instance;
  session.owner.replay=session.replay;
  session.owner.generation=session.generation;
  session.owner.issuedLeaf=route->leaf;
  session.owner.issued=s->files.view;
  if( sqlite3_db_readonly(s->db,"main")!=0 ) return SQLITE_CANTOPEN;
  rc=uddlConfigureWalSession(s->db,1);
  /* Keep operation failure separate from incomplete handle cleanup. */
  if( rc!=SQLITE_OK ) return rc;
  if( s->files.operation ) return s->files.operation;
  if( s->trace.uncertain || s->trace.closed || s->files.shm.observeRc ||
      s->files.shm.cleanupRc ) return SQLITE_IOERR;
  rc=apply(&session,s->db,uddlStageInspect);
  if( rc==SQLITE_OK && (session.phase!=3 || s->trace.uncertain ||
      s->trace.closed || !sqlite3_get_autocommit(s->db)) ) rc=SQLITE_IOERR;
  return rc;
}
