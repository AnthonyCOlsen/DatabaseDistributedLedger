// #error UNBOUND_STAGE_B_CUSTODY_UNIT
/* Compile this as C11 in place of standalone watchdog.c. Keep Stage private. */
#include "watchdog.c"
#include <stdio.h>

static Stage oneB;
static LONG enteredB;

/* Shared stdout/stderr only after both independent reader joins. No competing read. */
int b_completed_streams(void *owner,const BYTE **raw,DWORD *length,
                        LONGLONG *last,LONGLONG *out,LONGLONG *err){
    Stage *s=&oneB;
    Drain04 *o=&s->stdoutPipe,*e=&s->stderrPipe;
    if(!owner||owner!=s->observerB||!s->readersJoined||!current(s)||
       !o->joined||!e->joined||!o->ended||!e->ended||!o->accepted||!e->accepted||
       !o->retired||!e->retired||o->error||e->error||o->overflow||e->overflow||
       !o->used||o->used>sizeof(o->data)||e->used||o->lastByte.QuadPart<=0||
       o->lastByte.QuadPart>=o->eof.QuadPart||e->eof.QuadPart<=0)return 0;
    *raw=o->data;*length=o->used;*last=o->lastByte.QuadPart;
    *out=o->eof.QuadPart;*err=e->eof.QuadPart;
    return 1;
}
int b_shared_stream_live(void *owner){
    return owner && owner==oneB.observerB &&
        InterlockedCompareExchange(&oneB.stdoutPipe.began,0,0)==1 &&
        !InterlockedCompareExchange(&oneB.stdoutPipe.ended,0,0);
}
/* Stage evidence is borrowed only by the dedicated, in-process evidence owner.
   On adverse paths, only inspect slots whose final result has been published. */
const void *b_stage_record(void *owner){
    return owner && owner==oneB.observerB ? &oneB : NULL;
}
int b_run_stage(BLink *link,void *observer,const wchar_t *cwd){
    Stage *s=&oneB;
    if(!observer||!cwd||!*cwd||!b_open(link)||b_read(&link->p->phase)!=3||
       InterlockedCompareExchange(&enteredB,1,0))return 87;
    s->observerB=observer;s->linkB=link;s->cleanupUntil=link->cleanup;
    s->budget=50000;s->cap=3;s->total=6;
    if(wcscpy_s(s->cwd,_countof(s->cwd),cwd)||
       swprintf_s(s->image,_countof(s->image),L"%ls\\job.exe",cwd)<=0||
       swprintf_s(s->line,_countof(s->line),L"\"%ls\" reviewed-job-25",s->image)<=0){
        reject_at(s,__LINE__);return 87;
    }
    supervise05(s);
    /* Only settled resources may return through the normal detach path. */
    if(!resources_retired05(s))return 88;
    if(s->witnessLost)return 87;
    if(s->refused)return s->retiredOnly && s->first_failure>0 ? 86 : 87;
    return s->spent && current(s) && b_read(&link->p->phase)==5 ? 0 : 87;
}


int b_drain02(void* owner,ULONGLONG out[7],const BYTE** raw){
    Stage *s=&oneB;
    return owner&&owner==s->observerB&&s->readersJoined&&current(s)&&
        freezeDrain02(&s->stdoutPipe,&s->stderrPipe,out,raw);
}
#include "stage-audit.inc"
