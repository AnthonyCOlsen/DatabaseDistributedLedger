// #error UNBOUND_REVIEW_ONLY_CAPTURE
/* Include once per process, after windows.h. No filesystem or stdout.
   Single stage. Never wrap. No sensitive buffer or handle contents. */
typedef struct {LONG op,attempted,complete; DWORD result,error,value;} Event04;
enum { E_WAIT=1,E_EXIT,E_THREAD_EXIT,E_RESUME,E_START,E_TERM,E_JOB,E_CLOSE,E_READ,E_JOIN,E_QUERY,E_PIPE };
static volatile LONG issued04, overflow04;
static Event04 records04[1024];
static Event04 *attempt04(LONG op){
    LONG i=InterlockedIncrement(&issued04);
    if(i<1 || i>1024){InterlockedExchange(&overflow04,1);return NULL;}
    Event04 *e=&records04[i-1]; e->op=op;
    InterlockedExchange(&e->attempted,1);
    return e;
}
static DWORD result04(Event04 *e,DWORD r,DWORD err,DWORD value){
    if(e){e->result=r;e->error=err;e->value=value;InterlockedExchange(&e->complete,1);}
    if(err)SetLastError(err);
    return r;
}
static DWORD wait04(HANDLE h,DWORD ms){
    Event04 *e=attempt04(E_WAIT);
    DWORD r=WaitForSingleObject(h,ms);
    DWORD err=r==WAIT_FAILED?GetLastError():0;
    return result04(e,r,err,ms); /* WAIT_TIMEOUT is distinct from WAIT_FAILED */
}
static BOOL exit04(HANDLE h,DWORD *code,BOOL thread){
    Event04 *e=attempt04(thread?E_THREAD_EXIT:E_EXIT);
    BOOL ok=thread?GetExitCodeThread(h,code):GetExitCodeProcess(h,code);
    DWORD err=ok?0:GetLastError();
    result04(e,(DWORD)ok,err,ok?*code:0);
    return ok;
}
static DWORD resume04(HANDLE h){
    Event04 *e=attempt04(E_RESUME);
    if(!e)return (DWORD)-1;
    DWORD r=ResumeThread(h);
    DWORD err=r==(DWORD)-1?GetLastError():0;
    return result04(e,r,err,0);
}
static BOOL start04(LPCWSTR image,LPWSTR cmd,LPSECURITY_ATTRIBUTES p,LPSECURITY_ATTRIBUTES t,
    BOOL inherit,DWORD flags,LPVOID env,LPCWSTR cwd,LPSTARTUPINFOW si,LPPROCESS_INFORMATION pi){
    Event04 *e=attempt04(E_START);
    if(!e)return FALSE;
    BOOL ok=CreateProcessW(image,cmd,p,t,inherit,flags,env,cwd,si,pi);
    DWORD err=ok?0:GetLastError();
    result04(e,(DWORD)ok,err,ok?pi->dwProcessId:0);
    return ok;
}
static BOOL complete04(void){
    LONG count=InterlockedCompareExchange(&issued04,0,0);
    if(overflow04||count<=0||count>1024)return FALSE;
    for(LONG i=0;i<count;i++)
        if(!InterlockedCompareExchange(&records04[i].complete,0,0))return FALSE;
    return TRUE;
}
