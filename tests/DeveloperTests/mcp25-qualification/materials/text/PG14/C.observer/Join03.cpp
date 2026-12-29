#include "Pump03.h"
namespace stage_d {
// Static storage for the one authorized D stage. No destructor may discard
// unsettled I/O, or copy an in-flight OVERLAPPED or its associated buffers.
struct Join03 {
    BYTE* page=nullptr;
    ev::Trace trace;
    Retirement::Slot slots[519]{};
    Retirement ledger{slots,519};
    Pin all[512]{},mapped[4][6]{};
    unsigned count=0;
    Tick cutoff=0;
    HANDLE thread=nullptr,port=nullptr;
    DWORD tid=0,code=MAXDWORD,error=0;
    std::optional<Pump03> pump;
    bool started=false,waited=false,closed=false,readers=false,complete=false,retired=false,proven=false;
    bool bind(BYTE* view,const BYTE(&scope)[32]){
        if(page||!view||!trace.bind(view,scope,'C'))return false;
        page=view;
        auto m=view+33579008;
        if(InterlockedCompareExchange((LONG*)m,0,0)!=1||memcmp(m+16,scope,32))return false;
        count=*(DWORD*)(m+4);cutoff=*(Tick*)(m+8);
        return count&&count<=512&&cutoff>now();
    }
    bool start(HANDLE job,volatile LONG* loss,volatile LONG* ended,ULONGLONG until){
        if(started||!page||!loss||!ended||!job||!count||count>512||now()>=cutoff||GetTickCount64()>=until)return false;
        started=true;
        port=CreateIoCompletionPort(INVALID_HANDLE_VALUE,nullptr,0,1);
        if(!port)return false;
        pump.emplace(trace,ledger,page,mapped,job,port,*loss,*ended,until,cutoff);
        ledger.tap=&*pump;
        if(!ledger.take(port,Retirement::Port,0))return false;
        auto m=page+33579008;
        bool valid=true;
        for(unsigned i=0;i<count;i++){
            auto r=m+2048+1056*i;
            HANDLE h=*(HANDLE*)r;
            if(!ledger.take(h,Retirement::LockedFile,i)){valid=false;continue;}
            auto name=(const wchar_t*)(r+32);
            FILE_ID_INFO id{};
            wchar_t path[32768];
            DWORD length=GetFinalPathNameByHandleW(h,path,32768,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
            if(!*name||wcsnlen_s(name,512)>=512||length<=4||length>=32768||
               wcsncmp(path,L"\\\\?\\",4)||wcscmp(name,path+4)||
               !GetFileInformationByHandleEx(h,FileIdInfo,&id,sizeof(id))||memcmp(r+8,&id,sizeof(id)))valid=false;
            all[i]={h,name,id};
        }
        if(!valid||ledger.invalid||!pump->healthyNoLoss())return false;
        const unsigned sizes[]={1,4,4,6};
        for(unsigned i=0;i<4;i++)for(unsigned j=0;j<sizes[i];j++){
            unsigned k=*(DWORD*)(m+1072+4*(6*i+j));
            if(k>=count)return false;
            mapped[i][j]=all[k];
        }
        if(!pump->arm())return false;
        thread=CreateThread(nullptr,0,Pump03::run,&*pump,0,&tid);
        return thread&&tid&&pump->healthyNoLoss();
    }
    bool missed04=false,observed04=false;
    bool settle(ULONGLONG until){
        if(!thread||waited||!pump)return false;
        auto t=GetTickCount64();
        if(WaitForSingleObject(thread,t<until?(DWORD)(std::min)(until-t,210000ULL):0)!=WAIT_OBJECT_0)return false;
        const bool known=GetThreadId(thread)==tid&&GetExitCodeThread(thread,&code);
        if(!known)missed04=true;
        readers=pump->after(thread);
        waited=true;
        closed=CloseHandle(thread)!=FALSE;error=closed?0:GetLastError();
        const ULONGLONG v[]={(ULONG_PTR)thread,known?code:MAXDWORD,(ULONGLONG)closed,error};
        const bool recorded=trace.put(ev::Pump,6,{fixed(v)});
        observed04=recorded&&known&&!missed04&&readers&&closed&&!error;
        complete=observed04&&!code&&
                 pump->empty&&GetTickCount64()<until&&pump->healthyNoLoss();
        return complete;
    }
    // Invoke exactly once after the physical drains and provisional receipt.
    // A partial pump keeps its original pending state until settled externally.
    bool release(bool adverse){
        if(retired||!waited||!readers||!pump||(!adverse&&!complete))return false;
        retired=true;
        bool ok=ledger.finish(true,true);
        for(unsigned i=0;i<ledger.count;i++){
            const auto& s=ledger.rows[i];
            const ULONGLONG v[]={i,(ULONGLONG)s.kind,s.index,(ULONG_PTR)s.h,
                (ULONGLONG)s.attempted,(ULONGLONG)s.closed,s.error,(ULONGLONG)adverse};
            if(!trace.put(ev::Book,6,{fixed(v)}))ok=false;
        }
        // Success requires every planned slot. On failure compare the actual
        // prefix including every transferred pin. Lost registration cannot retire.
        unsigned files=0,ports=0;
        for(unsigned i=0;i<ledger.count;i++){
            const auto& a=ledger.rows[i];
            files+=(a.kind==Retirement::LockedFile);
            ports+=(a.kind==Retirement::Port);
            ok=ok&&a.attempted&&a.closed&&!a.error;
        }
        proven=ok&&closed&&!error&&ledger.finalized&&!ledger.invalid&&files==count&&ports==1&&
               (adverse||ledger.complete(count));return proven;
    }
};
static Join03 once;
}
extern "C" int bind_pump03(BYTE* view,const BYTE* authorizedScope){
    return authorizedScope&&stage_d::once.bind(view,*reinterpret_cast<const BYTE(*)[32]>(authorizedScope));
}
extern "C" int arm_pump03(HANDLE job,volatile LONG* veto,volatile LONG* end,ULONGLONG until){
    return stage_d::once.start(job,veto,end,until);
}
extern "C" int wrapper_ready03(HANDLE h){
    auto& j=stage_d::once;
    return j.pump&&j.thread&&j.pump->wrapper(h);
}
extern "C" int joined_pump03(ULONGLONG end){return stage_d::once.settle(end);}
extern "C" int retire_pump03(int adverse){return stage_d::once.release(adverse!=0);}
