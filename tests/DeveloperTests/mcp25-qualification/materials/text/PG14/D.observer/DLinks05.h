#pragma once
#include "Evidence.h"
namespace stage_d {
namespace ev=evidence01;
using evidence01::fixed;
inline bool identity05(BYTE (&value)[32]) noexcept {
    return BCryptGenRandom(nullptr,value,32,BCRYPT_USE_SYSTEM_PREFERRED_RNG)>=0&&ev::nonzero(value);
}
// The one real serialized pump is the reader for both channels. Retain a
// distinct thread handle per server, never invent a thread or join by TID.
struct JoinedPipe final {
    HANDLE reader=nullptr;
    DWORD pid=0,tid=0,code=MAXDWORD,error=0;
    FILETIME created{};
    BYTE server[32]{},key[32]{};
    bool joined=false,readerClosed=false,recorded=false,ok=false;
    bool open(ev::Trace& t,unsigned role,HANDLE pipe) noexcept {
        if(reader||!pipe||pipe==INVALID_HANDLE_VALUE||!identity05(server)||
           !t.put(ev::ServerOpen,role,{fixed(pipe),fixed(server)})||!identity05(key))return false;
        HANDLE self=GetCurrentProcess();
        if(!DuplicateHandle(self,GetCurrentThread(),self,&reader,
             THREAD_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,0)){reader=nullptr;return false;}
        FILETIME a{},b{},c{};
        pid=GetCurrentProcessId();tid=GetCurrentThreadId();
        return GetThreadId(reader)==tid&&GetProcessIdOfThread(reader)==pid&&
            GetThreadTimes(reader,&created,&a,&b,&c)&&t.put(ev::ReaderOpen,role,
                {fixed(reader),fixed(pid),fixed(tid),fixed(created),fixed(key)});
    }
    // After the common pump has stopped. No blocking on the timer thread.
    // A failed close is immutable, including in a later adverse snapshot.
    template<class Peer> bool drain(ev::Trace& t,unsigned role,Peer& peer) noexcept {
        if(recorded)return ok;
        if(!joined&&reader){
            if(WaitForSingleObject(reader,0)!=WAIT_OBJECT_0)return false;
            const bool known=GetExitCodeThread(reader,&code)!=FALSE;
            if(!known)code=MAXDWORD;
            joined=true;
            readerClosed=CloseHandle(reader)!=FALSE;
            error=readerClosed?0:GetLastError();
            DWORD status=readerClosed?1u:0u;
            ok=t.put(ev::Reader,role,{fixed(reader),fixed(pid),fixed(tid),fixed(created),
                   fixed(key),fixed(code),fixed(status),fixed(error)})&&known&&readerClosed;
        }
        auto& e=peer.io.end;
        peer.retire();
        if(!peer.io.retired)return false;
        recorded=true;
        const ULONGLONG row[]={e.original,(ULONGLONG)e.submitted,(ULONGLONG)e.completed,
           (ULONGLONG)e.cancelAttempted,(ULONGLONG)e.cancelIssued,e.cancelError,e.lastError,
           e.completionError,(ULONGLONG)e.closeAttempted,(ULONGLONG)e.closed,e.closeError};
        ok=t.put(ev::Server,role,{fixed(row),fixed(server)})&&ok;
        return ok;
    }
    template<class Peer> bool snapshot(ev::Trace& t,unsigned role,const Peer& peer) const noexcept {
        if(!recorded)return true; // no fabricated outcome on a pending cut
        const auto& e=peer.io.end;
        const ULONGLONG row[]={e.original,(ULONGLONG)e.submitted,(ULONGLONG)e.completed,
            (ULONGLONG)e.cancelAttempted,(ULONGLONG)e.cancelIssued,e.cancelError,e.lastError,
            e.completionError,(ULONGLONG)e.closeAttempted,(ULONGLONG)e.closed,e.closeError};
        return t.put(ev::LedgerServer,role,{fixed(row),fixed(server)});
    }
};
struct Links05 final {
    ev::Trace& trace;
    JoinedPipe sup{},own{};
    BYTE token[32]{};
    static constexpr DWORD kind=4,index=0; // D duplicate, separate from original five
    explicit Links05(ev::Trace& t):trace(t){}
    bool take(HANDLE h) noexcept {
        return identity05(token)&&trace.put(ev::Take,6,{fixed(kind),fixed(index),fixed(h),fixed(token)});
    }
    bool released(HANDLE h,bool closed,DWORD error) noexcept {
        const DWORD success=closed?1u:0u;
        return trace.put(ev::Released,6,{fixed(kind),fixed(index),fixed(h),fixed(success),fixed(error)});
    }
};
}
