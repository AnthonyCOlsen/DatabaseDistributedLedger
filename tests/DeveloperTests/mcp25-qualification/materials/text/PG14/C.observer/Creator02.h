#pragma once
#include <windows.h>
#include <stdlib.h>
#include <wchar.h>
static int creatorInner03(unsigned role,HANDLE child,LONGLONG observed,ULONGLONG stop,HANDLE job){
    LARGE_INTEGER tick;
    FILETIME mine,born,exitTime,k,u;
    DWORD parent=GetCurrentProcessId(),pid=GetProcessId(child),got=0,mode=PIPE_NOWAIT;
    wchar_t name[96];
    if(!observed){
        if(!QueryPerformanceCounter(&tick))return 0;
        observed=tick.QuadPart;
    }
    if(!pid||!GetProcessTimes(GetCurrentProcess(),&mine,&exitTime,&k,&u)||
       !GetProcessTimes(child,&born,&exitTime,&k,&u)||GetTickCount64()>=stop)return 0;
    ULONGLONG a=((ULONGLONG)mine.dwHighDateTime<<32)|mine.dwLowDateTime;
    ULONGLONG b=((ULONGLONG)born.dwHighDateTime<<32)|born.dwLowDateTime;
    if(swprintf_s(name,_countof(name),L"\\\\.\\pipe\\UDDL-Origin02-%08lX-%016llX-%u",parent,a,role)<=0)return 0;
    HANDLE pipe=CreateFileW(name,GENERIC_READ|GENERIC_WRITE,0,NULL,OPEN_EXISTING,
                           SECURITY_SQOS_PRESENT|SECURITY_ANONYMOUS,NULL);
    if(pipe==INVALID_HANDLE_VALUE)return 0;
    ULONGLONG packet[8]={role,parent,a,(ULONGLONG)(ULONG_PTR)child,pid,b,(ULONGLONG)observed,(ULONGLONG)(ULONG_PTR)job};
    int ok=0;
    if(SetNamedPipeHandleState(pipe,&mode,NULL,NULL)&&
       WriteFile(pipe,packet,sizeof(packet),&got,NULL)&&got==sizeof(packet)){
        while(GetTickCount64()<stop){
            BYTE ack=0;
            if(ReadFile(pipe,&ack,1,&got,NULL)){ok=got==1&&ack==role+1;break;}
            if(GetLastError()!=ERROR_NO_DATA)break;
            Sleep(1);
        }
    }
    if(ok){BYTE seen=0xa5;ok=WriteFile(pipe,&seen,1,&got,NULL)&&got==1;}
    return CloseHandle(pipe)&&ok&&GetTickCount64()<stop;
}

static int creator02(unsigned i,HANDLE child,LONGLONG observed,ULONGLONG end){return creatorInner03(i,child,observed,end,NULL);}
