#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <wchar.h>

/* A disposable job for this worker and its children only. The worker joins
   at creation. No post-create assignment or uncontained fallback. No persistent settings. */
static DWORD WINAPI watchdog(LPVOID unused){
    (void)unused;
    Sleep(210000);
    TerminateProcess(GetCurrentProcess(),98);
    return 98;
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
    int clean=0, initialized=0, created=0;
    wchar_t cmd[]=L"\"C:\\Program Files\\dotnet\\dotnet.exe\" exec --fx-version 10.0.16 supervisor\\Supervisor.dll reviewed-north-only";
    if(argc!=2 || wcscmp(argv[1],L"reviewed-north-owner-only")) return 91;
    si.StartupInfo.cb=sizeof(si);
    si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput=GetStdHandle(STD_INPUT_HANDLE);
    si.StartupInfo.hStdOutput=GetStdHandle(STD_OUTPUT_HANDLE);
    si.StartupInfo.hStdError=GetStdHandle(STD_ERROR_HANDLE);
    if(!si.StartupInfo.hStdInput || !si.StartupInfo.hStdOutput || !si.StartupInfo.hStdError) return 93;
    HANDLE guard=CreateThread(NULL,0,watchdog,NULL,0,NULL);
    if(!guard || !CloseHandle(guard)) return 94;
    job=CreateJobObjectW(NULL,NULL);
    if(!job) return 92;
    limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    limits.BasicLimitInformation.ActiveProcessLimit=3;
    if(!SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits))) goto end;
    if(!GetHandleInformation(job,&flags) || (flags & HANDLE_FLAG_INHERIT)) goto end;
    if(InitializeProcThreadAttributeList(NULL,1,0,&bytes) ||
       GetLastError()!=ERROR_INSUFFICIENT_BUFFER || !bytes) goto end;
    si.lpAttributeList=HeapAlloc(GetProcessHeap(),0,bytes);
    if(!si.lpAttributeList || !InitializeProcThreadAttributeList(si.lpAttributeList,1,0,&bytes)) goto end;
    initialized=1;
    if(!UpdateProcThreadAttribute(si.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,
        &job,sizeof(job),NULL,NULL)) goto end;
    if(!CreateProcessW(L"C:\\Program Files\\dotnet\\dotnet.exe",cmd,NULL,NULL,TRUE,
        EXTENDED_STARTUPINFO_PRESENT|CREATE_SUSPENDED|CREATE_NO_WINDOW,NULL,NULL,&si.StartupInfo,&pi)) goto end;
    created=1;
    if(!IsProcessInJob(pi.hProcess,job,&member) || !member) goto end;
    if(!QueryInformationJobObject(job,JobObjectBasicProcessIdList,&ids,sizeof(ids),NULL) ||
       ids.NumberOfAssignedProcesses!=1 || ids.NumberOfProcessIdsInList!=1 ||
       ids.ProcessIdList[0]!=(ULONG_PTR)pi.dwProcessId) goto end;
    printf("WORKER_OWNED pid=%lu atomic=1 member=1 sole=1 suspended=1\n",pi.dwProcessId); fflush(stdout);
    if(ResumeThread(pi.hThread)!=1) goto end;
    waited=WaitForSingleObject(pi.hProcess,200000);
    if(waited!=WAIT_OBJECT_0 || !GetExitCodeProcess(pi.hProcess,&code) || code!=0) goto end;
    if(!QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&stats,sizeof(stats),NULL)) goto end;
    clean=(stats.ActiveProcesses==0 && stats.TotalProcesses==3);
end:
    if(!clean) TerminateJobObject(job,96);
    if(created && !clean) {
        if(!member) TerminateProcess(pi.hProcess,96);
        WaitForSingleObject(pi.hProcess,3000);
    }
    if(!QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&stats,sizeof(stats),NULL) ||
       stats.ActiveProcesses!=0) clean=0;
    if(initialized) DeleteProcThreadAttributeList(si.lpAttributeList);
    if(si.lpAttributeList && !HeapFree(GetProcessHeap(),0,si.lpAttributeList)) clean=0;
    if(created && !CloseHandle(pi.hThread)) clean=0;
    if(created && !CloseHandle(pi.hProcess)) clean=0;
    if(!CloseHandle(job)) clean=0;
    printf("JOB active=%lu total=%lu worker=%lu clean=%d\n",stats.ActiveProcesses,stats.TotalProcesses,code,clean);
    return clean?0:97;
}


