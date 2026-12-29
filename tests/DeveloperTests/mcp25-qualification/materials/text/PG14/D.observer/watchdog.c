#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <wchar.h>
#include "trace04.h"
#include "streams04.h"
#include "Creator02.h"
#include "Drain02.h"

/* Witness process owns all fields for life. No child may inherit the job,
   witness identity, timers, keyed receipt state or the creator thread.
   A single creator publishes through thread completion, never resumes.
   Only the witness may commit resume. No state reused on any path. */
/* Only fixed, independently audited installation paths. No inherited
   workflow environment. Keep activation blocked until destination review. */
static wchar_t isolated_env[] =
    L"DOTNET_CLI_TELEMETRY_OPTOUT=1\0"
    L"DOTNET_GENERATE_ASPNET_CERTIFICATE=false\0"
    L"DOTNET_ROOT=C:\\Program Files\\dotnet\0"
    L"PATH=C:\\Windows\\System32\0"
    L"SystemRoot=C:\\Windows\0"
    L"WINDIR=C:\\Windows\0";
typedef struct {
    LONG attempted, complete;
    BOOL success;
    DWORD error;
} Evidence;
#include "BLink.h"
enum Slot { EV_KILL_TIMER,EV_KILL_PRIMARY,EV_KILL_LATE,EV_HEAP,EV_CREATOR,EV_IN,EV_OUT,UDDL_D_WATCHDOG_STDERR_SLOT,
            EV_THREAD,EV_PROCESS,EV_TIMER,EV_READY,EV_DONE,EV_JOB,EV_INPUT_WRITER,EV_COUNT };
typedef struct {
    void *observerB;
    BLink *linkB;
    Drain04 stdoutPipe,stderrPipe;
    DWORD processExit;
    LONG processExitKnown, processExitAttempted;
    HANDLE ready,inputWriter;
    Event04 acquire[3],later[128];
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION after[128];
    unsigned observations;
    LONG readersJoined,processSettled,cleanupEmpty,scheduled,retiredOnly,witnessLost;
    ULONGLONG cleanupUntil;
    DWORD lateTimerCode;
    Event04 account[2];
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION stats[2];
    Evidence log[EV_COUNT];
    LONG observer_started, first_failure, retained;
    HANDLE job, pipes[3], creator, timer, done;
    PROCESS_INFORMATION pi;
    STARTUPINFOEXW si;
    DWORD cap, total; /* outer, includes wrapper */
    ULONGLONG start, budget;
    LONG created, spent, refused, initialized, joined;
    wchar_t image[MAX_PATH], line[512], cwd[MAX_PATH];
} Stage;

/* One writer per slot. Never forget a failed handle, retry it, or credit
   an interrupted attempt. Invalid slots permanently poison this stage. */
extern void b_abort(void *);
extern int arm_pump03(HANDLE,volatile LONG*,volatile LONG*,ULONGLONG);
extern int b_provisional(void *);
extern int b_enqueue(void *);
extern int b_wrapper(void *,HANDLE,DWORD);
extern int b_current(void *);
extern int b_retired_only(void *);
static void reject_at(Stage *s,LONG site){
    LONG first=b_fail(s->linkB,site);
    InterlockedCompareExchange(&s->first_failure,first>0?first:site,0);
    InterlockedExchange(&s->refused,1);
    b_abort(s->observerB);
}
static int begin_op(Stage *s,int slot) {
    if(InterlockedCompareExchange(&s->log[slot].attempted,1,0)){
        reject_at(s,__LINE__);
        return 0;
    }
    return 1;
}
static int finish_op(Stage *s,int slot,BOOL success,DWORD error) {
    Evidence *e=&s->log[slot];
    e->success=success; e->error=error;
    if(!success) reject_at(s,__LINE__);
    InterlockedExchange(&e->complete,1);
    return !!success;
}
static int close_slot(Stage *s,int slot,HANDLE *p){
    if(!begin_op(s,slot)) return 0;
    BOOL ok=CloseHandle(*p);
    DWORD err=ok?0:GetLastError();
    if(ok)*p=NULL;
    return finish_op(s,slot,ok,err);
}
static void stop_job(Stage *s,int slot){
    if(!begin_op(s,slot)) return;
    BOOL ok=TerminateJobObject(s->job,96);
    DWORD err=ok?0:GetLastError();
    finish_op(s,slot,ok,err);
}
static int current(Stage *s) {
    return b_open(s->linkB) && !InterlockedCompareExchange(&s->refused,0,0)
        && GetTickCount64()-s->start < s->budget;
}
static DWORD left(Stage *s) {
    ULONGLONG now=GetTickCount64(), elapsed=now-s->start;
    if(!s->linkB||now>=s->linkB->until||elapsed>=s->budget)return 0;
    ULONGLONG remaining=s->budget-elapsed;
    if(s->linkB->until-now<remaining)remaining=s->linkB->until-now;
    return (DWORD)remaining;
}
static LONGLONG startup06[8];
static int stamp06(unsigned i){
    LARGE_INTEGER t;
    if(i>=8||startup06[i]||!QueryPerformanceCounter(&t)||t.QuadPart<=0||
       (i&&(!startup06[i-1]||t.QuadPart<startup06[i-1])))return 0;
    startup06[i]=t.QuadPart;return 1;
}
static DWORD WINAPI create_only(void *arg) {
    Stage *s=(Stage*)arg;
    if(!current(s)||!stamp06(1)) return 1;
    if(!start04(s->image,s->line,NULL,NULL,TRUE,
        CREATE_SUSPENDED|CREATE_NO_WINDOW|EXTENDED_STARTUPINFO_PRESENT|CREATE_UNICODE_ENVIRONMENT,
        isolated_env,s->cwd,&s->si.StartupInfo,&s->pi)) return 2;
    InterlockedExchange(&s->created,1);
    if(!stamp06(2)||!creator02(0,s->pi.hProcess,startup06[2],s->linkB->until))return 3;
    return 0;
}
static int owned(Stage *s) {
    BOOL member=FALSE;
    DWORD n=MAX_PATH;
    wchar_t actual[MAX_PATH];
    JOBOBJECT_BASIC_PROCESS_ID_LIST ids={0};
    PROCESS_INFORMATION *p=&s->pi;
    return s->created && p->dwProcessId && p->dwThreadId
        && GetProcessId(p->hProcess)==p->dwProcessId
        && GetThreadId(p->hThread)==p->dwThreadId
        && GetProcessIdOfThread(p->hThread)==p->dwProcessId
        && QueryFullProcessImageNameW(p->hProcess,0,actual,&n)
        && n>0 && n<MAX_PATH && !wcscmp(actual,s->image)
        && IsProcessInJob(p->hProcess,s->job,&member) && member
        && QueryInformationJobObject(s->job,JobObjectBasicProcessIdList,&ids,sizeof(ids),NULL)
        && ids.NumberOfAssignedProcesses==1 && ids.NumberOfProcessIdsInList==1
        && ids.ProcessIdList[0]==p->dwProcessId;
}
/* Deliberately unresolved adapters. The observer is already running outside
   the outer job. Arm it before creating even the creator thread. It owns
   independent expiry and can terminate only this pre-established job.
   A failure result is permanent, even when all eventual cleanup succeeds. */
/* The timer runs in the witness, outside the job, before the creator.
   Sender cannot stop it. Only a witness-side validated drain can signal done.
   Not a machine freeze guarantee. */
static DWORD WINAPI expiry(void *arg) {
    Stage *s=(Stage*)arg;
    InterlockedExchange(&s->observer_started,1);
    DWORD rc=SetEvent(s->ready) ? wait04(s->done,left(s)) : WAIT_FAILED;
    if(rc==WAIT_OBJECT_0 && current(s)) return 0;
    reject_at(s,__LINE__);
    stop_job(s,EV_KILL_TIMER);
    return 1;
}
static int arm_observer(Stage *s) {
    s->done=CreateEventW(NULL,TRUE,FALSE,NULL);
    if(!s->done) return 0;
    s->ready=CreateEventW(NULL,TRUE,FALSE,NULL);
    if(!s->ready) return 0;
    s->timer=CreateThread(NULL,0,expiry,s,0,NULL);
    return s->timer && wait04(s->ready,left(s))==WAIT_OBJECT_0
        && InterlockedCompareExchange(&s->observer_started,0,0)==1
        && wait04(s->timer,0)==WAIT_TIMEOUT && current(s);
}
static int observer_fresh(Stage *s) {
    return s->timer && wait04(s->timer,0)==WAIT_TIMEOUT && current(s);
}

/* Calls must originate from the serialized custodian, even after expiry.
   Stream join covers both EOFs, actual read completion, every pipe-close
   result and immutable retained records, independent of expected exit. */
/* One independently retained read end per shared output stream.
   No fallback to inherited host handles. Caller owns all partially acquired
   handles until explicit, individually recorded retirement. */
static int pinned_release04(Stage *s){
    /* Bootstrap receipt is already acknowledged outside the timed stage. */
    return b_open(s->linkB)&&b_read(&s->linkB->p->phase)==3&&
           s->cleanupUntil==s->linkB->cleanup;
}
static int acquire05(Stage *s,int index,HANDLE *ownedRead,HANDLE *ownedWrite,DWORD capacity){
    /* CreatePipe does not promise valid outputs on failure. Never pass
       persistent custody fields as out parameters. */
    HANDLE rd=NULL,wr=NULL;
    Event04 *e=&s->acquire[index];
    if(InterlockedCompareExchange(&e->attempted,1,0))return 0;
    e->op=E_PIPE;
    BOOL ok=CreatePipe(&rd,&wr,NULL,capacity);
    DWORD error=ok?0:GetLastError();
    result04(e,(DWORD)ok,error,capacity);
    if(!ok)return 0;
    *ownedRead=rd;
    *ownedWrite=wr;
    return 1;
}
static int checked_pipes_and_pinned_release(Stage *s){
    if(!pinned_release04(s) || !current(s) || s->cleanupUntil<s->start || s->cleanupUntil-s->start<=s->budget)return 0;
    if(!acquire05(s,0,&s->pipes[0],&s->inputWriter,4096))return 0;
    /* A bounded digest travels over the existing private supervisor stdin, no new handle. */
    C_ASSERT(sizeof(BPage)<=16000);
    {
        DWORD used02=0;
        const BYTE *pin02=(const BYTE *)s->linkB->p+16000;
        BYTE zero02[32]={0};
        BOOL sent02=memcmp(pin02,zero02,32)!=0 && current(s) &&
            WriteFile(s->inputWriter,pin02,32,&used02,NULL) && used02==32;
        if(!close_slot(s,EV_INPUT_WRITER,&s->inputWriter)||!sent02||!current(s))return 0;
    }
    if(!acquire05(s,1,&s->stdoutPipe.reader,&s->pipes[1],8192)
      || !acquire05(s,2,&s->stderrPipe.reader,&s->pipes[2],8192))return 0;
    for(int i=0;i<3;i++)
        if(!SetHandleInformation(s->pipes[i],HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT))return 0;
    return 1;
}
/* Absence, completed capture, validation and resource retirement are
   different facts. No join/closure is retried once actually attempted. */
static int retire_reader05(Stage *s,Drain04 *d,DWORD remaining){
    if(!d->thread){
        if(d->ready && !d->close[1].attempted)retire_stream04(&d->close[1],d->ready);
        if(d->reader && !d->close[0].attempted)retire_stream04(&d->close[0],d->reader);
        if((d->reader && !d->close[0].result)||(d->ready && !d->close[1].result))reject_at(s,__LINE__);
        if(s->created)reject_at(s,__LINE__);
        return 1; /* no thread, NO EOF credit */
    }
    if(!d->joined)join_drain04(d,remaining);
    if(!d->joined)return 0;
    if(!d->accepted||!d->retired||!d->ended||d->overflow||d->error)reject_at(s,__LINE__);
    return 1; /* thread is settled even after ReadFile failed */
}
static int streams_settled_and_recorded(Stage *s){
    int a=retire_reader05(s,&s->stdoutPipe,left(s));
    int b=retire_reader05(s,&s->stderrPipe,left(s));
    if(!a||!b)return 0;
    if(!s->stdoutPipe.used||s->stderrPipe.used)reject_at(s,__LINE__);
    return 1;
}
static int final_exit04(Stage *s){
    if(s->processExitKnown)return 1;
    if(InterlockedCompareExchange(&s->processExitAttempted,1,0))return 0;
    if(!exit04(s->pi.hProcess,&s->processExit,FALSE))return 0;
    s->processExitKnown=1;
    if(!stamp06(6))reject_at(s,__LINE__);
    return 1;
}
static int proven_outer_job_empty(Stage *s){
    for(int i=0;i<2;i++){
        Event04 *q=&s->account[i];
        if(!InterlockedCompareExchange(&q->attempted,1,0)){
            q->op=E_QUERY;
            DWORD got=0;
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION *a=&s->stats[i];
            BOOL ok=QueryInformationJobObject(s->job,JobObjectBasicAccountingInformation,a,sizeof(*a),&got);
            DWORD err=ok?0:GetLastError();
            result04(q,(DWORD)ok,err,got);
            if(!ok || got!=sizeof(*a) || a->TotalProcesses!=s->total ||
               a->ActiveProcesses || a->TotalTerminatedProcesses)reject_at(s,__LINE__);
        }
    }
    for(int i=0;i<2;i++){
        Event04 *q=&s->account[i];
        if(!q->complete || !q->result || q->value!=sizeof(s->stats[i]) ||
            s->stats[i].ActiveProcesses)return 0;
    }
    s->cleanupEmpty=1; /* both observations prove zero active */
    return 1;
}
static int settled04(Stage *s){
    int process=!s->created || final_exit04(s);
    int streams=streams_settled_and_recorded(s);
    int empty=!s->job || proven_outer_job_empty(s);
    return process && streams && empty;
}
extern int b_join01(void*);
static int independent_receipts_valid(Stage *s){return b_join01(s->observerB)&&current(s)&&b_provisional(s->observerB);}
/* Stage storage is allocated by the witness before starting. Never free
   it on return. A serialized out-of-job custodian owns the retained state,
   even after the deadline. This callback cannot issue success or resume. */
static void retain_unresolved(Stage *s){
    InterlockedExchange(&s->retained,1);
}
static int release_inputs(Stage *s);
/* Original accounting records are immutable. This is a separate,
   bounded cleanup-only observation, never an input to approval. */
static int cleanup_empty05(Stage *s){
    if(!s->job || s->cleanupEmpty)return 1;
    if(s->observations>=128)return 0;
    unsigned i=s->observations++;
    Event04 *e=&s->later[i];
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION *a=&s->after[i];
    DWORD got=0;
    e->op=E_QUERY;
    InterlockedExchange(&e->attempted,1);
    BOOL ok=QueryInformationJobObject(s->job,JobObjectBasicAccountingInformation,a,sizeof(*a),&got);
    DWORD err=ok?0:GetLastError();
    result04(e,(DWORD)ok,err,got);
    if(!ok || got!=sizeof(*a) || a->ActiveProcesses!=0)return 0;
    s->cleanupEmpty=1;
    return 1;
}
/* Only after start_once returned a permanent failure. Serial and outside
   the job. No acceptance, new creation, alternate handle, or resume. */
static void observe_late_drain(Stage *s){
    if(!s->retained || !s->refused)return;
    if(!s->joined && (!s->creator || wait04(s->creator,0)==WAIT_OBJECT_0)){
        release_inputs(s);
        if(s->joined && s->created && s->job && !s->log[EV_KILL_LATE].attempted)
            stop_job(s,EV_KILL_LATE);
    }
    if(s->joined){
        int a=retire_reader05(s,&s->stdoutPipe,0);
        int b=retire_reader05(s,&s->stderrPipe,0);
        if(a && b)s->readersJoined=1;
        if(s->created && !s->processSettled && !s->log[EV_PROCESS].attempted &&
           wait04(s->pi.hProcess,0)==WAIT_OBJECT_0){
            /* Even failed exit-code inspection after a signalled handle
               is recorded and disqualifies. Do not fabricate its value. */
            if(!final_exit04(s))reject_at(s,__LINE__);
            s->processSettled=1;
            if(!s->log[EV_THREAD].attempted)close_slot(s,EV_THREAD,&s->pi.hThread);
            close_slot(s,EV_PROCESS,&s->pi.hProcess);
        }
    }
    /* Protect timer state until the timer itself has returned. */
    if(s->timer && !s->log[EV_TIMER].attempted && wait04(s->timer,0)==WAIT_OBJECT_0){
        if(!exit04(s->timer,&s->lateTimerCode,TRUE))reject_at(s,__LINE__);
        close_slot(s,EV_TIMER,&s->timer);
    }
    if(s->timer && !s->log[EV_TIMER].attempted)return;
    if(s->ready && !s->log[EV_READY].attempted)close_slot(s,EV_READY,&s->ready);
    if(s->done && !s->log[EV_DONE].attempted)close_slot(s,EV_DONE,&s->done);
    /* No further process may join via a delayed creator. Wait for actual
       exit, then require fresh successful emptiness before releasing job. */
    if(s->joined && (!s->created || s->processSettled) && s->job &&
       !s->log[EV_JOB].attempted && cleanup_empty05(s))close_slot(s,EV_JOB,&s->job);
}
static int release_inputs(Stage *s) {
    int ok=1;
    if(s->creator && wait04(s->creator,0)!=WAIT_OBJECT_0) return 0;
    s->joined=1;
    if(s->initialized){DeleteProcThreadAttributeList(s->si.lpAttributeList);s->initialized=0;}
    if(s->si.lpAttributeList){
        if(!begin_op(s,EV_HEAP)) return 0;
        BOOL freed=HeapFree(GetProcessHeap(),0,s->si.lpAttributeList);
        /* HeapFree documents no extended error information. */
        if(!finish_op(s,EV_HEAP,freed,freed?0:ERROR_GEN_FAILURE))ok=0;
        if(freed)s->si.lpAttributeList=NULL;
    }
    if(s->creator && !close_slot(s,EV_CREATOR,&s->creator))ok=0;
    for(int i=0;i<3;i++)
        if(s->pipes[i] && !close_slot(s,EV_IN+i,&s->pipes[i]))ok=0;
    return ok;
}
/* Not callable as a second attempt. The recovery custodian receives the
   same live state including any unsignalled creator and unsettled reads. */
static int settle(Stage *s,int eligible){
    int ok=eligible;
    if(!s->joined){
        if(s->creator && wait04(s->creator,left(s))!=WAIT_OBJECT_0)do { reject_at(s,__LINE__); goto hold; } while(0);
        if(!release_inputs(s))ok=0;
        if(!eligible && s->created && s->job)stop_job(s,EV_KILL_LATE);
    }
    if(s->created && wait04(s->pi.hProcess,left(s))!=WAIT_OBJECT_0)do { reject_at(s,__LINE__); goto hold; } while(0);
    if(!settled04(s))do { reject_at(s,__LINE__); goto hold; } while(0);
    /* Threads settled. Read success is a distinct, mandatory predicate. */
    s->readersJoined=1;
    s->processSettled=s->created;

    if(s->created){
        if(!s->processExitKnown || s->processExit!=0){reject_at(s,__LINE__);ok=0;}
        if(!close_slot(s,EV_THREAD,&s->pi.hThread))ok=0;
        if(!close_slot(s,EV_PROCESS,&s->pi.hProcess)||!stamp06(7))ok=0;
    }else ok=0;
    if(!ok || !current(s) || !independent_receipts_valid(s) || !observer_fresh(s)){reject_at(s,__LINE__);ok=0;}
    if(s->timer){
        DWORD status=1;
        if(!SetEvent(s->done) || wait04(s->timer,left(s))!=WAIT_OBJECT_0)do { reject_at(s,__LINE__); goto hold; } while(0);
        if(!exit04(s->timer,&status,TRUE)||status)ok=0;
        if(!close_slot(s,EV_TIMER,&s->timer))ok=0;
    }else ok=0;
    if(s->ready && !close_slot(s,EV_READY,&s->ready))ok=0;
    if(s->done && !close_slot(s,EV_DONE,&s->done))ok=0;
    if(s->job && !close_slot(s,EV_JOB,&s->job))ok=0;
    if(ok && complete04() && current(s))return 1;
hold:
    reject_at(s,__LINE__);
    retain_unresolved(s);
    return 0;
}
static int start_private05(Stage *s) {
    DWORD flags=0, status=1;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim={0};
    SIZE_T bytes=0;
    if(InterlockedCompareExchange(&s->spent,1,0)) return 0;
    s->start=GetTickCount64();
    if(!checked_pipes_and_pinned_release(s)) do { reject_at(s,__LINE__); goto failed; } while(0);
    if(!((s->cap==3 && s->total==6 && s->budget==50000)
       || (s->cap==4 && s->total==4 && s->budget==210000)
       || (s->cap==5 && s->total==5 && s->budget==210000))) do { reject_at(s,__LINE__); goto failed; } while(0);
    for(int i=0;i<3;i++) {
        DWORD pipeFlags=0;
        if(GetFileType(s->pipes[i])!=FILE_TYPE_PIPE ||
           !GetHandleInformation(s->pipes[i],&pipeFlags) || !(pipeFlags&HANDLE_FLAG_INHERIT)) do { reject_at(s,__LINE__); goto failed; } while(0);
        for(int j=0;j<i;j++) if(s->pipes[i]==s->pipes[j]) do { reject_at(s,__LINE__); goto failed; } while(0);
    }
    s->job=CreateJobObjectW(NULL,NULL);
    if(!s->job || !GetHandleInformation(s->job,&flags) || (flags&HANDLE_FLAG_INHERIT)) do { reject_at(s,__LINE__); goto failed; } while(0);
    lim.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_ACTIVE_PROCESS|JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    lim.BasicLimitInformation.ActiveProcessLimit=s->cap;
    if(!SetInformationJobObject(s->job,JobObjectExtendedLimitInformation,&lim,sizeof(lim))) do { reject_at(s,__LINE__); goto failed; } while(0);
    s->si.StartupInfo.cb=sizeof(s->si);
    s->si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
    s->si.StartupInfo.hStdInput=s->pipes[0];
    s->si.StartupInfo.hStdOutput=s->pipes[1];
    s->si.StartupInfo.hStdError=s->pipes[2];
    if(InitializeProcThreadAttributeList(NULL,2,0,&bytes)||GetLastError()!=ERROR_INSUFFICIENT_BUFFER||!bytes) do { reject_at(s,__LINE__); goto failed; } while(0);
    s->si.lpAttributeList=HeapAlloc(GetProcessHeap(),0,bytes);
    if(!s->si.lpAttributeList || !InitializeProcThreadAttributeList(s->si.lpAttributeList,2,0,&bytes)) do { reject_at(s,__LINE__); goto failed; } while(0);
    s->initialized=1;
    if(!UpdateProcThreadAttribute(s->si.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&s->job,sizeof(s->job),NULL,NULL)
      || !UpdateProcThreadAttribute(s->si.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,s->pipes,sizeof(s->pipes),NULL,NULL)
      || !current(s) || !arm_observer(s) || !stamp06(0) || !current(s)) do { reject_at(s,__LINE__); goto failed; } while(0);
    /* checked_pipes_and_pinned_release transferred two private read ends.
       Reader ownership is distinct from inherited child write ends. */
    if(!begin_drain04(&s->stdoutPipe,s->stdoutPipe.reader,left(s)) ||
       !begin_drain04(&s->stderrPipe,s->stderrPipe.reader,left(s)))goto failed;
    if(!s->stdoutPipe.began || !s->stderrPipe.began ||
        wait04(s->stdoutPipe.thread,0)!=WAIT_TIMEOUT || wait04(s->stderrPipe.thread,0)!=WAIT_TIMEOUT ||
        !observer_fresh(s) || !current(s))goto failed;
    if(s->cap!=5 || s->total!=5 || s->budget!=210000 ||
       !arm_pump03(s->job,&s->refused,&s->stdoutPipe.ended,s->linkB->until) || !observer_fresh(s) || !current(s))goto failed;
    s->creator=CreateThread(NULL,0,create_only,s,0,NULL);
    if(!s->creator || wait04(s->creator,left(s))!=WAIT_OBJECT_0
       || !stamp06(3) || !exit04(s->creator,&status,TRUE) || status!=0 || !current(s)
       || !owned(s) || !release_inputs(s)
       || !b_wrapper(s->observerB,s->pi.hProcess,s->pi.dwProcessId)
       || !observer_fresh(s) || !current(s) || !b_current(s->observerB) || !stamp06(4) || resume04(s->pi.hThread)!=1 || !stamp06(5)
       || !current(s)) do { reject_at(s,__LINE__); goto failed; } while(0);
    /* No acceptance from startup. Success path must settle after the real exit. */
    return settle(s,1);
failed:
    reject_at(s,__LINE__);
    if(s->job)stop_job(s,EV_KILL_PRIMARY);
    return settle(s,0);
}

/* The worker cannot write the coordinator's journal. Publication in this
   interface is an internal bounded evidence transfer, never a stage pass.
   Caller retains Stage storage after return, including every raw slot. */
extern int b_retained_snapshot(void *,unsigned,BYTE[32]);
static int transfer_failure_snapshot05(const Stage *s,unsigned i){
    BYTE id[32];
    return b_retained_snapshot(s->observerB,i,id)&&b_snapshot(s->linkB,i,id,s->retiredOnly);
}
static int closed_reader05(const Drain04 *d) {
    if(d->thread)return d->joined && d->retired;
    return (!d->ready || (d->close[1].complete && d->close[1].result)) &&
           (!d->reader || (d->close[0].complete && d->close[0].result));
}
static int resources_retired05(const Stage *s) {
    if(!s->joined || (s->created && (!s->processSettled || s->pi.hProcess || s->pi.hThread)) ||
       s->job || s->timer || s->creator || s->done || s->ready || s->inputWriter ||
       s->pipes[0] || s->pipes[1] || s->pipes[2] ||
       !closed_reader05(&s->stdoutPipe) || !closed_reader05(&s->stderrPipe))return 0;
    for(int i=EV_HEAP;i<EV_COUNT;i++){
        const Evidence *e=&s->log[i];
        if(e->attempted && (!e->complete || !e->success))return 0;
    }
    return 1;
}
/* Single serialized invocation. No trial deadline reset. Cleanup only,
   subject to an independently authenticated absolute expiry. */
static void schedule_retirement05(Stage *s,ULONGLONG until){
    if(!s->retained || !s->refused || InterlockedCompareExchange(&s->scheduled,1,0))return;
    for(unsigned i=0;i<128;i++){
        ULONGLONG now=GetTickCount64();
        if(now>=until)break;
        observe_late_drain(s);
        int external=b_retired_only(s->observerB);
        s->retiredOnly=resources_retired05(s) && external;
        /* Transport must copy only published complete slots. Never block
           local cleanup on coordinator availability. */
        if(!transfer_failure_snapshot05(s,i))s->witnessLost=1;
        if(s->retiredOnly)break;
        now=GetTickCount64();
        if(now>=until)break;
        DWORD nap=(DWORD)((until-now)/((ULONGLONG)128-i));
        if(nap>0)Sleep(nap);
    }
    /* No success path. Outstanding work stays owned even past expiry. */
}

/* Pinned release must verify the acknowledged external SPENT/BOUND head
   and immutable stage gate before pipe acquisition. Capture cannot self-sign.
   Adapters must be non-blocking and may only examine completed evidence. */
static int enqueue_rejection05(const Stage *s){
    return s->first_failure>0 && b_fail(s->linkB,s->first_failure)==s->first_failure;
}
static int enqueue_candidate05(const Stage *s){return b_enqueue(s->observerB);}
static void supervise05(Stage *s){
    if(s->spent)return; /* serialized original, no restart */
    int local=start_private05(s);
    if(local && current(s) && resources_retired05(s) &&
       enqueue_candidate05(s) && current(s))return; /* still needs external verification */
    reject_at(s,__LINE__);
    retain_unresolved(s);
    if(!enqueue_rejection05(s))s->witnessLost=1;
    schedule_retirement05(s,s->cleanupUntil);
}
