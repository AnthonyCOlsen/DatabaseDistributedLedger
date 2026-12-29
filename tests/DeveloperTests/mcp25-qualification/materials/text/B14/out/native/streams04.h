// #error UNBOUND_REVIEW_ONLY_STREAMS
/* Witness only. One thread per owned READ end, before suspended creation.
   No competing reader on any protocol pipe. EOF observed once per shared stream.
   Keep state and bytes private until both drains joined. */
typedef struct {
    HANDLE reader,thread,ready;
    BYTE data[8192];
    DWORD used,error;
    LARGE_INTEGER lastByte,eof;
    LONG began,ended,broken,overflow,joined,retired,accepted;
    Event04 close[3];
} Drain04;
static DWORD WINAPI drain04(void *arg){
    Drain04 *d=(Drain04*)arg;
    BYTE buf[512];
    InterlockedExchange(&d->began,1);
    if(!SetEvent(d->ready)){d->error=GetLastError();return 1;}
    for(;;){
        DWORD got=0;
        Event04 *e=attempt04(E_READ);
        BOOL ok=ReadFile(d->reader,buf,sizeof(buf),&got,NULL);
        DWORD err=ok?0:GetLastError();
        result04(e,(DWORD)ok,err,got);
        if(!ok){
            if(err!=ERROR_BROKEN_PIPE){d->error=err;return 2;}
            d->broken=1;
            if(!QueryPerformanceCounter(&d->eof))return 3;
            InterlockedExchange(&d->ended,1);
            return d->overflow?4:0;
        }
        /* A successful zero-length pipe read is not proof of EOF. */
        if(!got || !QueryPerformanceCounter(&d->lastByte))return 5;
        if(got>sizeof(d->data)-d->used)d->overflow=1;
        else if(!d->overflow){CopyMemory(d->data+d->used,buf,got);d->used+=got;}
    }
}
static int begin_drain04(Drain04 *d,HANDLE reader,DWORD remaining){
    DWORD flags=0;
    d->reader=reader;
    if(!remaining || GetFileType(reader)!=FILE_TYPE_PIPE ||
       !GetHandleInformation(reader,&flags) || (flags&HANDLE_FLAG_INHERIT))return 0;
    d->ready=CreateEventW(NULL,TRUE,FALSE,NULL);
    if(!d->ready)return 0;
    d->thread=CreateThread(NULL,0,drain04,d,0,NULL);
    return d->thread && wait04(d->ready,remaining)==WAIT_OBJECT_0 &&
        d->began && wait04(d->thread,0)==WAIT_TIMEOUT;
}
static int retire_stream04(Event04 *slot,HANDLE h){
    if(InterlockedCompareExchange(&slot->attempted,1,0))return 0;
    slot->op=E_CLOSE;
    BOOL ok=CloseHandle(h);
    DWORD err=ok?0:GetLastError();
    result04(slot,(DWORD)ok,err,0);
    return ok;
}
static int join_drain04(Drain04 *d,DWORD remaining){
    DWORD rc=99;
    if(d->joined || !d->thread || wait04(d->thread,remaining)!=WAIT_OBJECT_0)return 0;
    d->joined=1;
    int ok=exit04(d->thread,&rc,TRUE) && !rc && d->ended && d->broken &&
           !d->error && !d->overflow && d->eof.QuadPart>0;
    int closed=retire_stream04(&d->close[0],d->reader);
    if(!retire_stream04(&d->close[1],d->thread))closed=0;
    if(!retire_stream04(&d->close[2],d->ready))closed=0;
    d->retired=closed;
    d->accepted=ok && closed;
    return d->accepted;
}
