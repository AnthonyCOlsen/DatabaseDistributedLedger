// #error PRIVATE_STAGE_B_CHANNEL_REQUIRES_REVIEWED_HOST
#pragma once
#include <windows.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Single trusted observer, outside both jobs. Never map this into Proof or a wrapper.
   One serialized publisher. Only b_fail and reads of gate may race it. */
typedef struct {
    volatile LONG gate,phase;  /* 0 open, positive first failure, -1 settled by owner */
    ULONGLONG until,cleanup;
    DWORD owner,observer;
    BYTE scope[32],bound[32],seen[32],capture[32],retire[32];
    BYTE challenge[32],current[32],commit[32],ack[32];
    BYTE stream[32];
    LONGLONG lastByte,outEOF,errEOF;
    DWORD length;
    BYTE raw[8192];
    volatile LONG snapshots;
    struct {DWORD terminal; BYTE id[32];} adverse[128];
} BPage;
C_ASSERT(offsetof(BPage,scope)==32);
C_ASSERT(offsetof(BPage,lastByte)==352);
C_ASSERT(offsetof(BPage,raw)==380);
C_ASSERT(offsetof(BPage,snapshots)==8572);
C_ASSERT(sizeof(BPage)<=16384);
typedef struct {BPage *p; HANDLE mapping,owner; ULONGLONG until,cleanup; BYTE scope[32];} BLink;
static inline LONG b_read(volatile LONG *p){return InterlockedCompareExchange(p,0,0);}
static inline LONG b_fail(BLink *x,LONG original){
    if(!x||!x->p)return 0;
    LONG why=original>0?original:0x20001;
    LONG old=InterlockedCompareExchange(&x->p->gate,why,0);
    return old?old:why;
}
static inline int b_open(BLink *x){
    return x&&x->p&&!b_read(&x->p->gate)&&WaitForSingleObject(x->owner,0)==WAIT_TIMEOUT&&GetTickCount64()<x->until&&
      x->p->until==x->until&&x->p->cleanup==x->cleanup&&!memcmp(x->p->scope,x->scope,32);
}
static inline int b_move(BLink *x,LONG from,LONG to){
    if(b_open(x)&&InterlockedCompareExchange(&x->p->phase,to,from)==from&&b_open(x))return 1;
    b_fail(x,0x20002);return 0;
}
/* Attach while the observer is still alone. Fail before creating any child.
   The supplied immutable scope is from the reviewed launch plan, not this page. */
static inline int b_attach(BLink *x,HANDLE h,HANDLE owner,DWORD parent,const BYTE expected[32],
                    ULONGLONG until,ULONGLONG cleanup){
    x->p=NULL;x->mapping=h;x->owner=owner;x->until=until;x->cleanup=cleanup;memcpy(x->scope,expected,32);
    if(!SetHandleInformation(h,HANDLE_FLAG_INHERIT,0)||!SetHandleInformation(owner,HANDLE_FLAG_INHERIT,0)||
       !parent||GetProcessId(owner)!=parent)return 0;
    x->p=(BPage*)MapViewOfFile(h,FILE_MAP_WRITE|FILE_MAP_READ,0,0,34627584);
    if(!x->p)return 0;
    if(!b_open(x)||b_read(&x->p->phase)!=1||x->p->owner!=parent||
       x->p->observer!=GetCurrentProcessId()||until>=cleanup){
        b_fail(x,0x20003);return 0;
    }
    memcpy(x->p->seen,x->p->bound,32);
    return b_move(x,1,2);
}
/* Bootstrap and terminal waits are never called from a timer or capture callback. */
static inline int b_expect(BLink *x,LONG prior,LONG wanted){
    while(b_open(x)){
        LONG value=b_read(&x->p->phase);
        if(value==wanted)return 1;
        if(value!=prior)break;
        Sleep(1);
    }
    b_fail(x,0x20004);return 0;
}
static inline int b_granted(BLink *x){return b_expect(x,2,3);}
/* Copy only the already frozen output from the one Read-BufferedB and Observer03
   join. stream names the physical capture record, never a digest of body bytes. */
static inline int b_saved(BLink *x,const BYTE *raw,DWORD n,const BYTE stream[32],
                   LONGLONG last,LONGLONG out,LONGLONG err,const BYTE checked[32]){
    if(!b_open(x)||b_read(&x->p->phase)!=3||!raw||!n||n>8192){
        b_fail(x,0x20005);return 0;
    }
    BPage *p=x->p;
    memcpy(p->raw,raw,n);p->length=n;memcpy(p->stream,stream,32);
    p->lastByte=last;p->outEOF=out;p->errEOF=err;memcpy(p->capture,checked,32);
    return b_move(x,3,4);
}
/* Call only after HQ05 retirement AND the independently retained complete inventory. */
static inline int b_propose(BLink *x,const BYTE retired[32]){
    if(!b_open(x)||b_read(&x->p->phase)!=4){b_fail(x,0x20006);return 0;}
    memcpy(x->p->retire,retired,32);
    return b_move(x,4,5);
}
static inline int b_snapshot(BLink *x,DWORD i,const BYTE evidence[32],int retired){
    if(!x||!x->p||b_read(&x->p->gate)<=0||GetTickCount64()>=x->cleanup||
       i>=128||b_read(&x->p->snapshots)!=(LONG)i||(retired!=0&&retired!=1)||
       (i&&x->p->adverse[i-1].terminal))return 0;
    memcpy(x->p->adverse[i].id,evidence,32);
    x->p->adverse[i].terminal=(DWORD)retired;
    return InterlockedCompareExchange(&x->p->snapshots,(LONG)i+1,(LONG)i)==(LONG)i;
}
/* After supervise05 returned and all callbacks joined. Health reads a retained
   veto/deadline latch only. It must not reuse closed observer or job handles. */
static inline int b_reply(BLink *x,int (*healthy)(void)){
    if(!b_expect(x,5,6)||!healthy()){b_fail(x,0x20007);return 0;}
    memcpy(x->p->current,x->p->challenge,32);
    if(!b_move(x,6,7)||!b_expect(x,7,8)||!healthy()){b_fail(x,0x20008);return 0;}
    memcpy(x->p->ack,x->p->commit,32);
    return b_move(x,8,9);
}
/* Single finally after joins. No close retries. All outcomes required for exit 0. */
static inline int b_detach(BLink *x){
    BOOL a=!x->p||UnmapViewOfFile(x->p);
    BOOL b=!x->mapping||CloseHandle(x->mapping);
    BOOL c=!x->owner||CloseHandle(x->owner);
    x->p=NULL;x->mapping=NULL;x->owner=NULL;
    return a&&b&&c;
}
