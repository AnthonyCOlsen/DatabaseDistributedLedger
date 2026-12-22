/* Mechanical Windows SQLite pager observation, included after sqlite3.c.
** No database may be opened by this component, nor is it an admission check.
** A caller must already hold the SQLite connection and main B-tree mutexes,
** have an active WAL transaction, and independently prove the registered
** namespace, authority, file identity and writer role. */
#include "RegisteredWalWindowsFile.inc"

static BOOL uddlWinObserveWriterPager(Pager *pager,UddlWinWalFileFacts *out){
  sqlite3_file *pMain,*pWal;
  winFile *mainFile,*walFile;
  winShm *shm;
  winShmNode *node;
  UddlWinWalFileFacts facts;
  UddlWinFileFacts lockFacts;
  if( !out ) return FALSE;
  ZeroMemory(out,sizeof(*out));
  if( !pager || !pagerUseWal(pager) ) return FALSE;
  pMain=sqlite3PagerFile(pager);
  pWal=sqlite3PagerJrnlFile(pager);
  if( !pMain || !pWal || pMain->pMethods!=&winIoMethod ||
      pWal->pMethods!=&winIoMethod ) return FALSE;
  mainFile=(winFile*)pMain;
  walFile=(winFile*)pWal;
  if( (mainFile->ctrlFlags & WINFILE_RDONLY) ||
      (walFile->ctrlFlags & WINFILE_RDONLY) ||
      !(shm=mainFile->pShm) || !(node=shm->pShmNode) ||
      node->isUnlocked || node->isReadonly ) return FALSE;
  /* Stock Windows SQLite may use separate mapping and per-connection
  ** locking handles. Observe both without opening any additional handle.
  ** A shared handle mode is observed through its single existing handle. */
  if( !uddlWinObserveWalFiles(mainFile->h,walFile->h,node->hSharedShm,&facts) )
    return FALSE;
  if( !node->bUseSharedLockHandle &&
      (shm->bReadonly || !uddlWinObserveFile(shm->hShm,&lockFacts) ||
       !uddlWinWalFileFactsUsable(&lockFacts) ||
       !uddlWinSameObject(&facts.shmFile,&lockFacts)) )
    return FALSE;
  *out=facts;
  return TRUE;
}
