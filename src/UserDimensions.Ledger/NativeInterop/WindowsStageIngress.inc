/* Isolated Windows stage observer. No export, open, delete, path selection
** or grant. Only an already authenticated, independently pinned writer may
** supply the owner. It retains the database and B-tree mutexes, a live WAL
** transaction and uninterrupted generation/namespace custody for this call.
** No pointers from the synchronous managed evidence survive this call. */
#if !defined(UDDL_WIN_STAGE_INGRESS_COMPONENT) || !defined(_M_X64) || \
    !defined(UDDL_WIN_STEM_COMPONENT_CHECK) || defined(UDDL_WIN_STEM_PREDICATES_ONLY)
# error "Private Win64 writer component only"
#endif
#include "RegisteredWalWindowsPager.inc"

typedef struct UddlStageEvidence {
  const char *instance, *replay, *generation;
  const char *registeredMain, *supportRoot, *activeMain, *issuedLeaf;
  const char *proposedMain, *auxStem, *wal, *shm, *journal;
  const char *mainId, *walId, *shmId;
} UddlStageEvidence;
typedef char UddlStageEvidenceSize[sizeof(UddlStageEvidence)==15*sizeof(void*) ? 1 : -1];

typedef struct UddlStageOwner {
  Btree *tree;
  UddlWinImageView issued;
  UddlWinWalFileFacts pins;
  const char *instance, *replay, *generation, *issuedLeaf;
} UddlStageOwner;

/* Compare both the owner's full FILE_ID_INFO and the exact independently
** observed ProjectionPhysicalStorage key (volume, index, creation time). */
static int uddlStageFile(const UddlWinFileFacts *pin,const UddlWinFileFacts *now,
                         HANDLE handle,const char *named){
  BY_HANDLE_FILE_INFORMATION info;
  char value[41];
  if( !uddlWinWalFileFactsUsable(pin) || !uddlWinSameObject(pin,now) ||
      !GetFileInformationByHandle(handle,&info) || info.nNumberOfLinks!=1 )
    return 0;
  sqlite3_snprintf(sizeof(value),value,"%08X%08X%08X%08X%08X",
    (unsigned)info.dwVolumeSerialNumber,(unsigned)info.nFileIndexHigh,
    (unsigned)info.nFileIndexLow,(unsigned)info.ftCreationTime.dwHighDateTime,
    (unsigned)info.ftCreationTime.dwLowDateTime);
  return uddlWinEqual(value,named,40);
}

static int __cdecl uddlWinCompareStage(const UddlStageOwner *owner,
                                        const UddlStageEvidence *e){
  const UddlWinImageView *v;
  UddlWinWalFileFacts now;
  Pager *pager;
  winFile *mainFile,*walFile;
  winShmNode *node;
  size_t limit,cap;
  char *scratch;
  int rc;
  if( !owner || !e || !owner->tree ||
      sqlite3BtreeTxnState(owner->tree)==SQLITE_TXN_NONE ) return SQLITE_CANTOPEN;
  v=&owner->issued;
  pager=sqlite3BtreePager(owner->tree);
  if( v->purpose!=UDDL_WIN_STAGE || !uddlWinObserveWriterPager(pager,&now) )
    return SQLITE_CANTOPEN;
  mainFile=(winFile*)sqlite3PagerFile(pager);
  walFile=(winFile*)sqlite3PagerJrnlFile(pager);
  node=mainFile->pShm->pShmNode;
  if( !uddlWinPlanName(v,mainFile,UDDL_WIN_STAGE,UDDL_IMAGE_SHM) ||
      walFile->pVfs!=mainFile->pVfs || pager->pVfs!=mainFile->pVfs )
    return SQLITE_CANTOPEN;
  limit=(size_t)mainFile->pVfs->mxPathname;
  if( !uddlWinEqual(owner->instance,e->instance,32) ||
      !uddlWinEqual(owner->replay,e->replay,32) ||
      !uddlWinEqual(owner->generation,e->generation,32) ||
      !uddlWinEqual(owner->issuedLeaf,e->issuedLeaf,limit) ||
      !uddlWinEqual(v->registeredMain,e->registeredMain,limit) ||
      !uddlWinEqual(v->supportRoot,e->supportRoot,limit) ||
      !uddlWinEqual(v->mainName,e->activeMain,limit) ||
      !uddlWinEqual(v->mainName,e->proposedMain,limit) ||
      !uddlWinEqual(v->mainName,pager->zFilename,limit) ||
      !uddlWinEqual(v->auxStem,e->auxStem,limit) ||
      !uddlWinEqual(v->wal,e->wal,limit) ||
      !uddlWinEqual(v->shm,e->shm,limit) ||
      !uddlWinEqual(v->journal,e->journal,limit) ||
      !uddlWinEqual(v->wal,walFile->zPath,limit) ||
      !uddlStageFile(&owner->pins.mainFile,&now.mainFile,mainFile->h,e->mainId) ||
      !uddlStageFile(&owner->pins.walFile,&now.walFile,walFile->h,e->walId) ||
      !uddlStageFile(&owner->pins.shmFile,&now.shmFile,node->hSharedShm,e->shmId) )
    return SQLITE_CANTOPEN;
  /* Workspace is never output. Keep it private, distinct from inputs and
  ** unconditionally discard it even when the matcher rejects a name. */
  cap=limit+1;
  if( cap>SQLITE_MAX_ALLOCATION_SIZE ) return SQLITE_CANTOPEN;
  scratch=(char*)sqlite3_malloc64(cap);
  if( !scratch ) return SQLITE_NOMEM;
  rc=uddlWinMatchesCompanion(v,mainFile,UDDL_WIN_STAGE,UDDL_IMAGE_JOURNAL,
                             pager->zJournal,scratch,cap);
  if( rc==SQLITE_OK )
    rc=uddlWinMatchesCompanion(v,mainFile,UDDL_WIN_STAGE,UDDL_IMAGE_WAL,
                               pager->zWal,scratch,cap);
  if( rc==SQLITE_OK )
    rc=uddlWinMatchesCompanion(v,mainFile,UDDL_WIN_STAGE,UDDL_IMAGE_SHM,
                               node->zFilename,scratch,cap);
  sqlite3_free(scratch);
  return rc;
}
