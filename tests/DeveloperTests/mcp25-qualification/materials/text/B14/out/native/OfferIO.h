// #error UNBOUND_B_FIXTURE_OFFER_ONLY
#pragma once
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <wchar.h>

/* One nonmovable slot per connection. Sender and server buffers remain alive
   while pending, including on failure. Do not call on the timer thread. */
typedef struct {
    int submitted,completed,cancelAttempted,cancelIssued,closeAttempted,closed;
    DWORD lastError,cancelError,completionError,closeError;
    uintptr_t original;
} OfferEnd;
typedef struct {
    OfferEnd end;
    HANDLE pipe;
    OVERLAPPED ov;
    int pending,failed;
    ULONGLONG until;
    uint64_t frame[6],ack;
    int retired;
    BYTE surplus;
} OfferIO;
static inline int offer_name(HANDLE process,wchar_t text[96]){
    FILETIME f,e,k,u;
    DWORD id=GetProcessId(process);
    return id&&GetProcessTimes(process,&f,&e,&k,&u)&&
      swprintf_s(text,96,L"\\\\.\\pipe\\UDDL-B-%08lX-%08lX%08lX",id,f.dwHighDateTime,f.dwLowDateTime)>0;
}
static inline int offer_left(ULONGLONG end,DWORD *ms){
    ULONGLONG n=GetTickCount64();
    if(n>=end||end-n>50000)return 0;
    *ms=(DWORD)(end-n);return 1;
}
/* One dedicated handle, one operation in flight. Separate connection state
   from transfer counts. Windows leaves the connect count undefined. */
static inline int offer_cancel(OfferIO *s,DWORD error){
    s->failed=1;s->end.lastError=error;
    if(s->pending&&!s->end.cancelAttempted){
        s->end.cancelAttempted=1;
        s->end.cancelIssued=CancelIoEx(s->pipe,&s->ov)!=0;
        if(!s->end.cancelIssued)s->end.cancelError=GetLastError();
    }
    return 0;
}
static inline int offer_io(OfferIO *s,unsigned op,void *bytes,DWORD len){
    DWORD ms=0,got=0;
    if(s->failed||s->pending||s->retired||op>2||
       (op==0?(bytes!=NULL||len!=0):(!bytes||!len))||!offer_left(s->until,&ms))return 0;
    ZeroMemory(&s->ov,sizeof(s->ov));
    BOOL done=op==0?ConnectNamedPipe(s->pipe,&s->ov):
      op==1?ReadFile(s->pipe,bytes,len,NULL,&s->ov):
            WriteFile(s->pipe,bytes,len,NULL,&s->ov);
    if(!done){
        DWORD err=GetLastError();
        if(op==0&&err==ERROR_PIPE_CONNECTED)return GetTickCount64()<s->until;
        if(err!=ERROR_IO_PENDING)return offer_cancel(s,err);
    }
    if(op==0&&done)return GetTickCount64()<s->until;
    s->pending=1;++s->end.submitted;
    if(!offer_left(s->until,&ms))return offer_cancel(s,WAIT_TIMEOUT);
    if(!GetOverlappedResultEx(s->pipe,&s->ov,&got,ms,FALSE))return offer_cancel(s,GetLastError());
    s->pending=0;++s->end.completed;
    if(op!=0&&got!=len)return offer_cancel(s,ERROR_BAD_LENGTH);
    if(GetTickCount64()>=s->until)return offer_cancel(s,WAIT_TIMEOUT);
    return 1;
}
#ifdef __cplusplus
static inline int offer_eof(OfferIO *s){
    DWORD left=0,got=0;
    if(s->failed||s->pending||s->retired||!offer_left(s->until,&left))return 0;
    ZeroMemory(&s->ov,sizeof(s->ov));
    if(ReadFile(s->pipe,&s->surplus,1,NULL,&s->ov))return offer_cancel(s,ERROR_MORE_DATA);
    DWORD error=GetLastError();
    if(error==ERROR_BROKEN_PIPE)return GetTickCount64()<s->until;
    if(error!=ERROR_IO_PENDING)return offer_cancel(s,error);
    s->pending=1;++s->end.submitted;
    if(!offer_left(s->until,&left))return offer_cancel(s,WAIT_TIMEOUT);
    if(GetOverlappedResultEx(s->pipe,&s->ov,&got,left,FALSE)){
        s->pending=0;++s->end.completed;return offer_cancel(s,ERROR_MORE_DATA);
    }
    error=GetLastError();
    if(error!=ERROR_BROKEN_PIPE)return offer_cancel(s,error);
    s->pending=0;++s->end.completed;
    return GetTickCount64()<s->until;
}
#endif
/* Poll after join under the original cleanup limit. Even ERROR_NOT_FOUND on
   CancelIoEx is not retirement. Unknown completion leaves the slot in custody.
   A failed close is final, never repeated. Never invoke on the watchdog. */
static inline int offer_retire(OfferIO *s){
    if(s->retired)return s->end.closed;
    if(s->pending){
        DWORD got=0;
        if(!GetOverlappedResult(s->pipe,&s->ov,&got,FALSE)){
            DWORD error=GetLastError();
            s->end.completionError=error;
            if(error!=ERROR_OPERATION_ABORTED&&error!=ERROR_BROKEN_PIPE&&error!=ERROR_NO_DATA)return 0;
        }else s->end.completionError=0;
        s->pending=0;++s->end.completed;
    }
    if(!s->pipe||s->pipe==INVALID_HANDLE_VALUE||s->end.submitted!=s->end.completed)return 0;
    s->retired=1;s->end.original=(uintptr_t)s->pipe;
    s->end.closeAttempted=1;
    s->end.closed=CloseHandle(s->pipe)!=0;
    if(!s->end.closed)s->end.closeError=GetLastError();
    s->pipe=NULL;
    return s->end.closed;
}
