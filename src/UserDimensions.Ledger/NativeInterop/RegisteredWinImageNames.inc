/* Private compile-only adapter. The scope owner already validated and
** pinned the target, image, full UTF-8 names, generation and purpose. Keep
** these NUL-terminated strings immutable through the last cleanup. No SQL
** input, URI, TLS, namespace lookup, path authority or side effects here.
** Caller retains all independent locks and physical identity checks. */
#if !defined(UDDL_WIN_STEM_COMPONENT_CHECK) || !defined(_WIN64) || \
    defined(UDDL_WAL_TARGET_READER) || defined(UDDL_WAL_TARGET_WRITER) || \
    defined(UDDL_WAL_READER) || defined(UDDL_WAL_PROJECTOR) || \
    defined(SQLITE_ENABLE_8_3_NAMES)
# error "Isolated Win64 image name component only"
#endif
/* The shared companion renderer is in sqliteInt.h. */
#ifdef __cplusplus
# define UDDL_NAME_FN static constexpr
#else
# define UDDL_NAME_FN static
#endif

enum UddlWinPurpose { UDDL_WIN_LIVE=1, UDDL_WIN_STAGE=2 };
typedef struct UddlWinImageView UddlWinImageView;
struct UddlWinImageView {
  const winFile *owner;
  int purpose;
  const char *registeredMain, *supportRoot;
  const char *mainName, *auxStem;
  const char *wal, *shm, *journal;
};

/* Exact spelling consistency only. Windows filesystem containment,
** alias resolution, no-follow checks and permissions belong to the owner.
** Limit counts UTF-8 bytes excluding the terminator. */
UDDL_NAME_FN size_t uddlWinBytes(const char *z,size_t limit){
  size_t i=0;
  if( !z ) return 0;
  for(i=0; i<=limit; ++i){
    if( !z[i] ) return i;
  }
  return 0;
}
UDDL_NAME_FN int uddlWinEqual(const char *a,const char *b,size_t limit){
  size_t n=uddlWinBytes(a,limit), i=0;
  if( !n || !b ) return 0;
  for(i=0; i<n; ++i){
    if( a[i]!=b[i] ) return 0;
  }
  return b[n]==0;
}

/* The map provides BOTH the stem and the expected name. Never infer a
** registered target from a stage. Never substitute the DB path for a stem. */
UDDL_NAME_FN const char *uddlWinExpected(
  const UddlWinImageView *v,const winFile *owner,const char *actualMain,
  int purpose,UddlImageCompanion kind,int limit
){
  size_t max=0;
  if( !v || !owner || v->owner!=owner || limit<=0 ||
      purpose!=v->purpose ) return 0;
  max=(size_t)limit;
  if( !uddlWinBytes(v->registeredMain,max) || !uddlWinBytes(v->supportRoot,max) ||
      !uddlWinEqual(v->mainName,actualMain,max) || !uddlWinBytes(v->auxStem,max) ||
      uddlWinEqual(v->registeredMain,v->auxStem,max) ) return 0;
  if( purpose==UDDL_WIN_LIVE ){
    if( !uddlWinEqual(v->mainName,v->registeredMain,max) ) return 0;
  }else if( purpose==UDDL_WIN_STAGE ){
    /* Draft PrivateStage supplies B as its own stem. Check, never derive. */
    if( uddlWinEqual(v->mainName,v->registeredMain,max) ||
        !uddlWinEqual(v->mainName,v->auxStem,max) ) return 0;
  }else return 0;
  switch( kind ){
    case UDDL_IMAGE_WAL: return v->wal;
    case UDDL_IMAGE_SHM: return v->shm;
    case UDDL_IMAGE_JOURNAL: return v->journal;
    default: return 0;
  }
}
UDDL_NAME_FN size_t uddlWinNameCapacity(const char *expected,int limit){
  size_t n=limit>0 ? uddlWinBytes(expected,(size_t)limit) : 0;
  return n ? n+1 : 0;
}

/* Check the actual resolver result and exact managed expectation. */
UDDL_NAME_FN int uddlWinResolved(int rc,const char *expected,const char *actual,
                                 size_t cap,int limit){
  size_t need=uddlWinNameCapacity(expected,limit);
  return rc==SQLITE_OK && need && cap>=need &&
         uddlWinEqual(expected,actual,need-1) ? SQLITE_OK : SQLITE_CANTOPEN;
}
#undef UDDL_NAME_FN

#ifndef UDDL_WIN_STEM_PREDICATES_ONLY
/* Compiled after the customized SQLite Win32 amalgamation. A plan is only
** valid for this particular borrowed main file and VFS. */
static const char *uddlWinPlanName(
  const UddlWinImageView *v,const winFile *f,int purpose,UddlImageCompanion kind
){
  if( !f || !v || v->owner!=f || f->pMethod!=&winIoMethod || !f->pVfs ||
      f->pVfs->pAppData!=&winAppData || winAppData.bNoLock ||
      f->pVfs->xOpen!=winOpen || f->pVfs->xAccess!=winAccess ||
      f->pVfs->xDelete!=winDelete || f->pVfs->szOsFile!=(int)sizeof(winFile) )
    return 0;
  return uddlWinExpected(v,f,f->zPath,purpose,kind,f->pVfs->mxPathname);
}

/* Caller provides a distinct, writable, non-aliasing destination. A
** failure leaves no name. This is never a replacement for packed zPath. */
static int uddlWinCompanionName(
  const UddlWinImageView *v,const winFile *f,int purpose,
  UddlImageCompanion kind,char *out,size_t cap
){
  const char *expected=uddlWinPlanName(v,f,purpose,kind);
  size_t need;
  int rc;
  if( !out || !cap ) return SQLITE_CANTOPEN;
  out[0]=0;
  if( !expected ) return SQLITE_CANTOPEN;
  need=uddlWinNameCapacity(expected,f->pVfs->mxPathname);
  if( !need || cap<need ) return SQLITE_CANTOPEN;
  rc=sqlite3UddlSidecarPath(v->auxStem,kind,out,need);
  rc=uddlWinResolved(rc,expected,out,cap,f->pVfs->mxPathname);
  if( rc!=SQLITE_OK ) out[0]=0;
  return rc;
}

/* Recheck a candidate spelling at lookup/reuse and cleanup. No path
** comparison permits node reuse or deletion without separate file proof. */
static int uddlWinMatchesCompanion(
  const UddlWinImageView *v,const winFile *f,int purpose,UddlImageCompanion kind,
  const char *candidate,char *scratch,size_t cap
){
  int rc;
  if( !candidate || candidate==scratch ) return SQLITE_CANTOPEN;
  rc=uddlWinCompanionName(v,f,purpose,kind,scratch,cap);
  if( rc!=SQLITE_OK ) return rc;
  return uddlWinEqual(scratch,candidate,cap-1) ? SQLITE_OK : SQLITE_CANTOPEN;
}

/* For a new speculative winShmNode only. Allocate the name tail from the
** full mapped SHM length, not strlen(main)+17. The caller still initializes
** the stock locking mode, mutex and physical handle before use. The node is
** unlinked and owns only its inline string. Free with sqlite3_free. */
static int uddlWinNewShmName(
  const UddlWinImageView *v,const winFile *f,int purpose,winShmNode **out
){
  const char *expected;
  winShmNode *node;
  size_t need;
  int rc;
  if( !out ) return SQLITE_CANTOPEN;
  *out=0;
  expected=uddlWinPlanName(v,f,purpose,UDDL_IMAGE_SHM);
  if( !expected ) return SQLITE_CANTOPEN;
  need=uddlWinNameCapacity(expected,f->pVfs->mxPathname);
  if( !need || need>SQLITE_MAX_ALLOCATION_SIZE-sizeof(*node) )
    return SQLITE_CANTOPEN;
  node=sqlite3MallocZero(sizeof(*node)+(u64)need);
  if( !node ) return SQLITE_IOERR_NOMEM_BKPT;
  node->hSharedShm=INVALID_HANDLE_VALUE;
  node->isUnlocked=1;
  node->zFilename=(char*)&node[1];
  rc=uddlWinCompanionName(v,f,purpose,UDDL_IMAGE_SHM,node->zFilename,need);
  if( rc!=SQLITE_OK ){
    sqlite3_free(node);
    return rc;
  }
  *out=node;
  return SQLITE_OK;
}
#endif
