/* Compile-only writer-side observations. No filename, open, permission,
** lock, map, close, deletion, IPC or admission decision. The owner supplies
** current authenticated generation and independently pinned SHM identity.
** Keep one zeroed Life per node and one zeroed Ref per connection, at stable
** addresses outside SQLite. Serialize changes end to end, including both
** handle acquisitions, under the owner's lifetime exclusion. Also respect
** the stock SQLite global/node mutex rules for every borrowed list read.
** Hold is sticky. Always continue the real owner's cleanup on failure. */
#if !defined(UDDL_WIN_SHM_COMPONENT_CHECK) || !defined(_WIN64) || \
    defined(UDDL_WAL_TARGET_READER) || defined(UDDL_WAL_TARGET_WRITER)
# error "Private Win64 SHM component only"
#endif
#ifdef __cplusplus
# define UDDL_SHM_FN static constexpr
#else
# define UDDL_SHM_FN static
#endif

typedef struct UddlWinShmPin UddlWinShmPin;
struct UddlWinShmPin {
  unsigned char generation[16];   /* same opaque Guid encoding on each call */
  UddlWinFileFacts file;
};
typedef struct UddlWinShmRef UddlWinShmRef;
struct UddlWinShmRef {
  const winShm *connection;
  HANDLE locking;
  UddlWinShmRef *next;
};
enum UddlWinShmPhase {
  UDDL_SHM_EMPTY, UDDL_SHM_ATTACHED, UDDL_SHM_DETACHING,
  UDDL_SHM_FAILED_LINK, UDDL_SHM_SECTION_PENDING,
  UDDL_SHM_PURGING, UDDL_SHM_RELEASED, UDDL_SHM_HOLD
};
typedef struct UddlWinShmLife UddlWinShmLife;
struct UddlWinShmLife {
  enum UddlWinShmPhase phase;
  int firstError;         /* sticky observer / cleanup error */
  int operationError;     /* first failed open or map, independent of cleanup */
  const winShm *failed;
  HANDLE pendingSection;
  int pendingIndex;
  const winShmNode *node;
  HANDLE mapping;
  int shared;
  UddlWinShmPin pin;
  UddlWinShmRef *refs, *leaving;
  int regions, nextRegion;
};

UDDL_SHM_FN int uddlWinShmHold(UddlWinShmLife *s,int rc){
  if( !s ) return SQLITE_MISUSE;
  if( s->phase!=UDDL_SHM_HOLD ){
    s->firstError=rc==SQLITE_OK ? SQLITE_IOERR_SHMOPEN : rc;
    s->phase=UDDL_SHM_HOLD;
  }
  return s->firstError;
}

UDDL_SHM_FN int uddlWinShmSamePin(const UddlWinShmPin *a,
                                  const UddlWinShmPin *b){
  int i=0, any=0;
  if( !a || !b || !uddlWinWalFileFactsUsable(&a->file) ||
      !uddlWinWalFileFactsUsable(&b->file) ||
      !uddlWinSameObject(&a->file,&b->file) ) return 0;
  for(i=0; i<16; ++i){
    if( a->generation[i]!=b->generation[i] ) return 0;
    any |= a->generation[i];
  }
  return any!=0;
}

UDDL_SHM_FN int uddlWinShmMatch(HANDLE h,const UddlWinShmPin *pin){
  UddlWinFileFacts now={0};
  return h && h!=INVALID_HANDLE_VALUE && uddlWinObserveFile(h,&now) &&
         uddlWinWalFileFactsUsable(&now) && uddlWinSameObject(&pin->file,&now);
}

/* SQLite prepends connections. Require a complete, ordered mirror,
** including the existing node on reuse. The mapping handle is a file
** handle, never an individual region's section handle. A new node may
** still need its DMS lock. Transaction checks remain independently required. */
UDDL_SHM_FN int uddlWinShmMatches(const UddlWinShmLife *s,
                                  const UddlWinShmPin *pin,
                                  const winShmNode *n){
  const UddlWinShmRef *r=0;
  const winShm *p=0;
  if( !n || n!=s->node || !uddlWinShmSamePin(&s->pin,pin) ||
      n->hSharedShm!=s->mapping || n->isReadonly ||
      n->bUseSharedLockHandle!=s->shared || (s->shared!=0 && s->shared!=1) ||
      n->nRegion<0 || (n->isUnlocked && n->nRegion) ||
      !uddlWinShmMatch(s->mapping,pin) ) return 0;
  p=n->pWinShmList;
  for(r=s->refs; r; r=r->next){
    if( !p || p!=r->connection || p->pShmNode!=n ||
        p->bReadonly || p->hShm!=r->locking ) return 0;
    if( s->shared ){
      /* Unused slot is zero from sqlite3MallocZero, or the invalid sentinel. */
      if( p->hShm && p->hShm!=INVALID_HANDLE_VALUE ) return 0;
    }else{
      const UddlWinShmRef *other=0;
      if( p->hShm==s->mapping || !uddlWinShmMatch(p->hShm,pin) ) return 0;
      for(other=s->refs; other!=r; other=other->next){
        if( other->locking==p->hShm ) return 0;
      }
    }
    p=p->pWinShmNext;
  }
  return !p;
}

/* After BOTH open results, before any use. No adoption of unseen peers. */
UDDL_SHM_FN int uddlWinShmAttach(UddlWinShmLife *s,UddlWinShmRef *r,
                                 const UddlWinShmPin *pin,const winShm *p){
  const winShmNode *n=p ? p->pShmNode : 0;
  if( !s || !r || r->connection || r->locking || r->next || !n || !pin ||
      (s->phase!=UDDL_SHM_EMPTY && s->phase!=UDDL_SHM_ATTACHED) )
    return uddlWinShmHold(s,SQLITE_MISUSE);
  if( s->phase==UDDL_SHM_EMPTY ){
    s->pin=*pin;
    s->node=n;
    s->mapping=n->hSharedShm;
    s->shared=n->bUseSharedLockHandle;
  }
  r->connection=p;
  r->locking=p->hShm;
  r->next=s->refs;
  s->refs=r;
  if( !uddlWinShmMatches(s,pin,n) ) return uddlWinShmHold(s,SQLITE_IOERR_SHMOPEN);
  s->phase=UDDL_SHM_ATTACHED;
  return SQLITE_OK;
}

/* No result pointer means that NO close operation occurred. For an
** observed call pass the actual handle and translated OS result. Never
** treat the success of xShmUnmap as a handle close observation. */
typedef struct UddlWinShmClose UddlWinShmClose;
struct UddlWinShmClose { HANDLE handle; int rc; };

enum UddlWinShmSlot { UDDL_SHM_BAD_SLOT, UDDL_SHM_UNUSED, UDDL_SHM_LOCK };
UDDL_SHM_FN int uddlWinShmSlot(const winShm *p){
  const winShmNode *n=p ? p->pShmNode : 0;
  if( !n ) return UDDL_SHM_BAD_SLOT;
  if( n->bUseSharedLockHandle==1 &&
      (!p->hShm || p->hShm==INVALID_HANDLE_VALUE) ) return UDDL_SHM_UNUSED;
  if( !n->bUseSharedLockHandle && p->hShm &&
      p->hShm!=INVALID_HANDLE_VALUE && p->hShm!=n->hSharedShm )
    return UDDL_SHM_LOCK;
  return UDDL_SHM_BAD_SLOT;
}

/* Before the stock per-connection close, outside the global mutex.
** Read ONLY owner-serialized records, this connection and immutable node
** fields. The complete remaining SQLite list is checked at locked unlink. */
UDDL_SHM_FN int uddlWinShmBeforeDetach(UddlWinShmLife *s,UddlWinShmRef *r,
                                       const UddlWinShmPin *pin,const winShm *p){
  UddlWinShmRef *it=0;
  if( !s || s->phase!=UDDL_SHM_ATTACHED || !r || !p || r->connection!=p )
    return uddlWinShmHold(s,SQLITE_MISUSE);
  for(it=s->refs; it && it!=r; it=it->next){}
  if( !it || !s->node || s->node!=p->pShmNode ||
      s->node->hSharedShm!=s->mapping ||
      s->node->bUseSharedLockHandle!=s->shared ||
      !uddlWinShmSamePin(&s->pin,pin) || !uddlWinShmMatch(s->mapping,pin) ||
      p->bReadonly || p->hShm!=r->locking ||
      uddlWinShmSlot(p)!=(s->shared ? UDDL_SHM_UNUSED : UDDL_SHM_LOCK) ||
      (!s->shared && !uddlWinShmMatch(p->hShm,pin)) )
    return uddlWinShmHold(s,SQLITE_IOERR_CLOSE);
  s->leaving=r;
  s->phase=UDDL_SHM_DETACHING;
  return SQLITE_OK;
}

/* winHandleOpen failed for the second handle, before successful Attach.
** Carry the original nonzero rc to the existing locked removal site.
** Observe just before *pp is changed with both stock mutexes held.
** The pending head never gets a Ref or a usable attachment. Empty means
** the owner observed creation of this node, never an adopted unknown node. */
UDDL_SHM_FN int uddlWinShmFailedLink(UddlWinShmLife *s,const UddlWinShmPin *pin,
                                     const winShm *p,int openRc){
  const winShmNode *n=p ? p->pShmNode : 0;
  const UddlWinShmRef *it=0;
  if( !s || !openRc ) return uddlWinShmHold(s,SQLITE_MISUSE);
  if( !s->operationError ) s->operationError=openRc;
  if( (s->phase!=UDDL_SHM_EMPTY && s->phase!=UDDL_SHM_ATTACHED) ||
      !n || !pin || n->bUseSharedLockHandle || n->isReadonly ||
      p->hShm!=INVALID_HANDLE_VALUE || n->pWinShmList!=p ||
      p->pWinShmNext!=(s->refs ? s->refs->connection : 0) )
    return uddlWinShmHold(s,SQLITE_IOERR_SHMOPEN);
  for(it=s->refs; it; it=it->next){
    if( it->connection==p ) return uddlWinShmHold(s,SQLITE_MISUSE);
  }
  if( s->phase==UDDL_SHM_EMPTY ){
    if( s->refs || n->nRegion!=0 ) return uddlWinShmHold(s,SQLITE_IOERR_SHMOPEN);
    s->node=n;
    s->mapping=n->hSharedShm;
    s->pin=*pin;
  }
  if( n!=s->node || s->shared || n->hSharedShm!=s->mapping ||
      !uddlWinShmSamePin(&s->pin,pin) || !uddlWinShmMatch(s->mapping,pin) )
    return uddlWinShmHold(s,SQLITE_IOERR_SHMOPEN);
  s->failed=p;
  s->phase=UDDL_SHM_FAILED_LINK;
  return SQLITE_OK;
}

/* Immediately after *pp is changed under the same mutexes, before purge
** or free. An open error still goes back to SQLite even on clean unlink. */
UDDL_SHM_FN int uddlWinShmUnlinked(UddlWinShmLife *s,const UddlWinShmPin *pin,
                                   const winShm *p,const UddlWinShmClose *result){
  UddlWinShmRef **link=0;
  UddlWinShmRef *r=0;
  if( !s || !p ) return uddlWinShmHold(s,SQLITE_MISUSE);
  if( s->phase==UDDL_SHM_FAILED_LINK ){
    if( s->failed!=p || p->hShm!=INVALID_HANDLE_VALUE || result )
      return uddlWinShmHold(s,SQLITE_IOERR_CLOSE);
    s->failed=0;
  }else{
    if( s->phase!=UDDL_SHM_DETACHING || !s->leaving ||
        s->leaving->connection!=p ) return uddlWinShmHold(s,SQLITE_MISUSE);
    r=s->leaving;
    if( p->pWinShmNext!=(r->next ? r->next->connection : 0) )
      return uddlWinShmHold(s,SQLITE_IOERR_CLOSE);
    if( result && result->rc!=SQLITE_OK ) return uddlWinShmHold(s,result->rc);
    if( s->shared ? result!=0 : (!result || result->handle!=r->locking) )
      return uddlWinShmHold(s,SQLITE_IOERR_CLOSE);
    for(link=&s->refs; *link && *link!=r; link=&(*link)->next){}
    if( !*link ) return uddlWinShmHold(s,SQLITE_MISUSE);
    *link=r->next;
    r->connection=0;
    r->locking=0;
    r->next=0;
    s->leaving=0;
  }
  if( !uddlWinShmMatches(s,pin,p->pShmNode) )
    return uddlWinShmHold(s,SQLITE_IOERR_CLOSE);
  if( s->refs ){
    s->phase=UDDL_SHM_ATTACHED;
  }else{
    s->regions=s->node->nRegion;
    s->phase=UDDL_SHM_PURGING;
  }
  return SQLITE_OK;
}

/* winShmMap, !pMap, under the existing node mutex. A null section
** means creation failed. A real section needs its own close observation
** before returning from the map error. No view exists to unmap and no
** region is added. Never consult aRegion[nRegion], an uninitialized slot. */
UDDL_SHM_FN int uddlWinShmMapFailed(UddlWinShmLife *s,const UddlWinShmPin *pin,
                                    const winShmNode *n,int i,HANDLE section,
                                    const void *view,int mapRc){
  const UddlWinShmRef *it=0;
  if( !s || !mapRc ) return uddlWinShmHold(s,SQLITE_MISUSE);
  if( !s->operationError ) s->operationError=mapRc;
  if( s->phase!=UDDL_SHM_ATTACHED || !s->refs || view || !n ||
      i!=n->nRegion || n->isUnlocked || section==INVALID_HANDLE_VALUE ||
      section==s->mapping || !uddlWinShmMatches(s,pin,n) )
    return uddlWinShmHold(s,SQLITE_IOERR_SHMMAP);
  if( !section ) return SQLITE_OK;
  if( i && !n->aRegion ) return uddlWinShmHold(s,SQLITE_IOERR_SHMMAP);
  {
    int k=0;
    for(k=0; k<i; ++k){
      if( n->aRegion[k].hMap==section )
        return uddlWinShmHold(s,SQLITE_IOERR_SHMMAP);
    }
  }
  for(it=s->refs; it; it=it->next){
    if( it->locking==section ) return uddlWinShmHold(s,SQLITE_IOERR_SHMMAP);
  }
  s->pendingSection=section;
  s->pendingIndex=i;
  s->phase=UDDL_SHM_SECTION_PENDING;
  return SQLITE_OK;
}

UDDL_SHM_FN int uddlWinShmSectionClosed(UddlWinShmLife *s,const UddlWinShmPin *pin,
                                        const winShmNode *n,HANDLE section,int rc){
  if( !s || s->phase!=UDDL_SHM_SECTION_PENDING )
    return uddlWinShmHold(s,SQLITE_MISUSE);
  if( rc!=SQLITE_OK ) return uddlWinShmHold(s,rc);
  if( !n || !section || section!=s->pendingSection ||
      n->nRegion!=s->pendingIndex || !uddlWinShmMatches(s,pin,n) )
    return uddlWinShmHold(s,SQLITE_IOERR_CLOSE);
  s->pendingSection=0;
  s->pendingIndex=0;
  s->phase=UDDL_SHM_ATTACHED;
  return SQLITE_OK;
}

/* Feed the actual unmap and section-close outcomes in stock purge order.
** Neither successful unlink nor SQLITE_OK from xShmUnmap proves closure. */
UDDL_SHM_FN int uddlWinShmRegion(UddlWinShmLife *s,const winShmNode *n,
                                 int i,int unmapRc,int sectionRc){
  if( !s || s->phase!=UDDL_SHM_PURGING || n!=s->node || i!=s->nextRegion ||
      i>=s->regions ) return uddlWinShmHold(s,SQLITE_MISUSE);
  if( unmapRc!=SQLITE_OK ) return uddlWinShmHold(s,unmapRc);
  if( sectionRc!=SQLITE_OK ) return uddlWinShmHold(s,sectionRc);
  ++s->nextRegion;
  return SQLITE_OK;
}

/* At the actual mapping-file CloseHandle result, before node free.
** This observation never authorizes deletion or a generation cutover. */
UDDL_SHM_FN int uddlWinShmReleased(UddlWinShmLife *s,const UddlWinShmPin *pin,
                                   const winShmNode *n,HANDLE closed,int rc){
  if( !s || s->phase!=UDDL_SHM_PURGING || !n || n!=s->node )
    return uddlWinShmHold(s,SQLITE_MISUSE);
  if( rc!=SQLITE_OK ) return uddlWinShmHold(s,rc);
  if( s->refs || n->pWinShmList || s->nextRegion!=s->regions ||
      n->nRegion!=s->regions || !uddlWinShmSamePin(&s->pin,pin) ||
      closed!=s->mapping || n->hSharedShm!=closed )
    return uddlWinShmHold(s,SQLITE_IOERR_CLOSE);
  s->node=0;
  s->mapping=0;
  s->phase=UDDL_SHM_RELEASED;
  return SQLITE_OK;
}
#undef UDDL_SHM_FN
