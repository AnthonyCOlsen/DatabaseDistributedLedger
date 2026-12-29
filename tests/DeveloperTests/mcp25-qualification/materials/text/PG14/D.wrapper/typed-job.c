#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <wchar.h>
#include "trace04.h"
#include "Creator02.h"
/* Only fixed, independently audited installation paths. No inherited
   workflow environment. Keep activation blocked until destination review. */
static wchar_t isolated_env[] =
    L"DOTNET_CLI_TELEMETRY_OPTOUT=1\0"
    L"DOTNET_GENERATE_ASPNET_CERTIFICATE=false\0"
    L"DOTNET_ROOT=C:\\Program Files\\dotnet\0"
    L"PATH=C:\\Windows\\System32\0"
    L"SystemRoot=C:\\Windows\0"
    L"WINDIR=C:\\Windows\0";
/* Non-sensitive result slots, each has at most one writer. */
static LONG volatile attempted, completed, success;
static DWORD errors[8];
#define record_call(n,expr) (InterlockedOr(&attempted,1L<<(n)),finish_call((n),(expr)))
static BOOL finish_call(unsigned slot,BOOL ok){
    DWORD rc=ok?0:GetLastError();
    errors[slot]=rc;
    if(ok)InterlockedOr(&success,1L<<slot);
    InterlockedOr(&completed,1L<<slot);
    return ok;
}

/* A disposable job for this worker and its children only. The worker joins
   at creation. No post-create assignment or uncontained fallback. No persistent settings. */
static DWORD WINAPI watchdog(LPVOID unused){
    (void)unused;
    Sleep(210000);
    if(!record_call(0,TerminateProcess(GetCurrentProcess(),98))) return 99;
    return 98;
}
/* Review only. No runtime switches, no live authorization. */
static JOBOBJECT_BASIC_ACCOUNTING_INFORMATION observed[2];
static DWORD returned08[2], ok08[2], error08[2];
static int exact_stats(HANDLE job, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION *out, DWORD total) {
    DWORD got=0;
    ZeroMemory(out,sizeof(*out));
    static int ordinal=0;
    if(ordinal>=2)return 0;
    Event04 *e=attempt04(E_QUERY);
    BOOL ok=QueryInformationJobObject(job,JobObjectBasicAccountingInformation,out,sizeof(*out),&got);
    DWORD error=ok?0:GetLastError();
    returned08[ordinal]=got; ok08[ordinal]=(DWORD)(ok!=FALSE); error08[ordinal]=error;
    observed[ordinal++]=*out;
    result04(e,(DWORD)ok,error,got);
    return ok
        && got==sizeof(*out) && out->ActiveProcesses==0
        && out->TotalProcesses==total && out->TotalTerminatedProcesses==0;
}
static int exact_worker(PROCESS_INFORMATION *p) {
    wchar_t path[MAX_PATH];
    DWORD n=MAX_PATH;
    return p->dwProcessId && p->dwThreadId && GetProcessId(p->hProcess)==p->dwProcessId
        && GetThreadId(p->hThread)==p->dwThreadId && GetProcessIdOfThread(p->hThread)==p->dwProcessId
        && QueryFullProcessImageNameW(p->hProcess,0,path,&n) && n>0 && n<MAX_PATH
        && !wcscmp(path,L"C:\\Program Files\\dotnet\\dotnet.exe");
}
int wmain(int argc, wchar_t **argv) {
    STARTUPINFOEXW si={0};
    SIZE_T bytes=0;
    DWORD flags=0;
    BOOL member=FALSE;
    JOBOBJECT_BASIC_PROCESS_ID_LIST ids={0};
    PROCESS_INFORMATION pi={0};
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION stats={0};
    HANDLE job;
    DWORD code=99, waited;
    LARGE_INTEGER exit05={0},close05={0};
    int clean=0, initialized=0, created=0;
    wchar_t cmd[]=L"\"C:\\Program Files\\dotnet\\dotnet.exe\" exec supervisor\\Supervisor.dll reviewed-north-typed";
    if(argc!=2 || wcscmp(argv[1],L"reviewed-north-typed-job")) return 91;
    si.StartupInfo.cb=sizeof(si);
    si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput=GetStdHandle(STD_INPUT_HANDLE);
    si.StartupInfo.hStdOutput=GetStdHandle(STD_OUTPUT_HANDLE);
    si.StartupInfo.hStdError=GetStdHandle(STD_ERROR_HANDLE);
    if(!si.StartupInfo.hStdInput || !si.StartupInfo.hStdOutput || !si.StartupInfo.hStdError) return 93;
    HANDLE guard=CreateThread(NULL,0,watchdog,NULL,0,NULL);
    if(!guard || !record_call(1,CloseHandle(guard))) return 94;
    HANDLE allow[3]={si.StartupInfo.hStdInput,si.StartupInfo.hStdOutput,si.StartupInfo.hStdError};
    for(int i=0;i<3;i++){
        DWORD f=0;
        if(!allow[i] || allow[i]==INVALID_HANDLE_VALUE || GetFileType(allow[i])!=FILE_TYPE_PIPE
           || !GetHandleInformation(allow[i],&f) || !(f&HANDLE_FLAG_INHERIT)) return 93;
        for(int j=0;j<i;j++) if(allow[i]==allow[j]) return 93;
    }
    job=CreateJobObjectW(NULL,NULL);
    if(!job) return 92;
    limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    limits.BasicLimitInformation.ActiveProcessLimit=4;
    if(!SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits))) goto end;
    if(!GetHandleInformation(job,&flags) || (flags & HANDLE_FLAG_INHERIT)) goto end;
    if(InitializeProcThreadAttributeList(NULL,2,0,&bytes) ||
       GetLastError()!=ERROR_INSUFFICIENT_BUFFER || !bytes) goto end;
    si.lpAttributeList=HeapAlloc(GetProcessHeap(),0,bytes);
    if(!si.lpAttributeList || !InitializeProcThreadAttributeList(si.lpAttributeList,2,0,&bytes)) goto end;
    initialized=1;
    if(!UpdateProcThreadAttribute(si.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,
        &job,sizeof(job),NULL,NULL)) goto end;
    if(!UpdateProcThreadAttribute(si.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        allow,sizeof(allow),NULL,NULL)) goto end;
    if(!start04(L"C:\\Program Files\\dotnet\\dotnet.exe",cmd,NULL,NULL,TRUE,
        EXTENDED_STARTUPINFO_PRESENT|CREATE_SUSPENDED|CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT,isolated_env,NULL,&si.StartupInfo,&pi)) goto end;
    created=1;
    if(!creatorInner03(1,pi.hProcess,0,GetTickCount64()+195000,job))goto end;
    if(!IsProcessInJob(pi.hProcess,job,&member) || !member) goto end;
    if(!QueryInformationJobObject(job,JobObjectBasicProcessIdList,&ids,sizeof(ids),NULL) ||
       ids.NumberOfAssignedProcesses!=1 || ids.NumberOfProcessIdsInList!=1 ||
       ids.ProcessIdList[0]!=(ULONG_PTR)pi.dwProcessId) goto end;
    printf("WORKER_OWNED pid=%lu atomic=1 member=1 sole=1 suspended=1\n",pi.dwProcessId); fflush(stdout);
    if(!exact_worker(&pi) || resume04(pi.hThread)!=1) goto end;
    waited=wait04(pi.hProcess,200000);
    if(waited!=WAIT_OBJECT_0 || !exit04(pi.hProcess,&code,FALSE) || code!=0 || !QueryPerformanceCounter(&exit05)) goto end;
    /* First failure is terminal, even if the final observation passes. */
    clean=exact_stats(job,&stats,4);
end:
    if(!clean) record_call(2,TerminateJobObject(job,96));
    if(created && !clean) {
        if(!member) record_call(3,TerminateProcess(pi.hProcess,96));
        InterlockedOr(&attempted,1L<<4);
        DWORD cleanupWait=wait04(pi.hProcess,3000);
        if(cleanupWait==WAIT_TIMEOUT)SetLastError(ERROR_TIMEOUT);
        finish_call(4,cleanupWait==WAIT_OBJECT_0);
        if(cleanupWait==WAIT_OBJECT_0) {
            if(!exit04(pi.hProcess,&code,FALSE)) clean=0;
        }
    }
    if(!exact_stats(job,&stats,4)) clean=0;
    if(initialized) DeleteProcThreadAttributeList(si.lpAttributeList);
    if(si.lpAttributeList && !HeapFree(GetProcessHeap(),0,si.lpAttributeList)) clean=0;
    if(created && !record_call(5,CloseHandle(pi.hThread))) clean=0;
    if(created){
        if(!record_call(6,CloseHandle(pi.hProcess))) clean=0;
        else if(!QueryPerformanceCounter(&close05)) clean=0;
    }
    if(!record_call(7,CloseHandle(job))) clean=0;
    if(!complete04() || attempted!=completed || completed!=success)clean=0;
    if(!clean) fprintf(stderr,"INNER_UNRESOLVED attempted=%ld completed=%ld success=%ld\n",attempted,completed,success);
    if(clean && printf("WORKER05 %lu %lld %lld\n",pi.dwProcessId,exit05.QuadPart,close05.QuadPart)<0)return 97;
    for(unsigned j=0;j<2;j++){
        const JOBOBJECT_BASIC_ACCOUNTING_INFORMATION *row=&observed[j];
        if(printf("INNER08 %u %lu %lu %lu %lu %lu %lu\n",j,ok08[j],error08[j],returned08[j],
                  row->TotalProcesses,row->ActiveProcesses,row->TotalTerminatedProcesses)<0)return 97;
    }
    if(fflush(stdout)!=0)return 97;
    LARGE_INTEGER before,after,hz;
    if(!QueryPerformanceFrequency(&hz) || hz.QuadPart<=0 || !QueryPerformanceCounter(&before))return 97;
    if(printf("JOB active=%lu total=%lu limit_terminated=%lu worker=%lu clean=%d\n",stats.ActiveProcesses,stats.TotalProcesses,stats.TotalTerminatedProcesses,code,clean)<0 || fflush(stdout)!=0 ||
       !QueryPerformanceCounter(&after) || after.QuadPart<before.QuadPart)return 97;
    /* Preserve the original JOB line. Bracket its completed flush locally,
       independent of the witness's final buffered read of this trailer. */
    if(printf("JOB_CLOCK %lld %lld %lld\n",before.QuadPart,after.QuadPart,hz.QuadPart)<0 ||
       fflush(stdout)!=0)return 97;
    return clean?0:97;
}
