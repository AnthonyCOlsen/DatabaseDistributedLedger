#pragma once
#include <optional>
#include <algorithm>
#include "DReceiver.cpp"
#include "OriginalD06.h"
#include "DInputs02.h"
#include "Book03.h"
namespace stage_d {
// A single owner of the authenticated producer, outside both fixture jobs.
// The watchdog keeps the supplied stage, pipes, pin table and pump alive
// through join. No reopening, lifetime inference by PID or detached reader.
struct Pump03 final:Custody, ReceiptTap01 {
    ev::Trace& tr;
    Retirement& book;
    BYTE* page;
    const Pin (&pin)[5][6];
    HANDLE job,port;
    volatile LONG& veto;
    volatile LONG& stdoutEnded;
    ULONGLONG end;
    Tick limit;
    Watch w;
    Child roles[4]{};
    std::optional<OriginalD06<Retirement>> channel;
    HANDLE inner=nullptr;
    std::atomic<bool> first{false},lost{false};
    DWORD reader=0,started=0,exited=0;
    bool armed=false,empty=false;
    Pump03(ev::Trace& t,Retirement& r,BYTE* p,const Pin (&paths)[5][6],
           HANDLE outer,HANDLE events,volatile LONG& reject,volatile LONG& done,
           ULONGLONG tickEnd,Tick qpcEnd):tr(t),book(r),page(p),pin(paths),
        job(outer),port(events),veto(reject),stdoutEnded(done),end(tickEnd),limit(qpcEnd),w(*this){}
    Pump03(const Pump03&)=delete;
    bool take01(unsigned k,unsigned i,HANDLE h) noexcept override {
        BYTE id[32]{};
        return identity05(id)&&tr.put(ev::Take,6,{fixed(k),fixed(i),fixed(h),fixed(id)});
    }
    bool close01(unsigned k,unsigned i,HANDLE h,bool ok,DWORD error) noexcept override {
        DWORD success=ok?1u:0u;
        return tr.put(ev::Released,6,{fixed(k),fixed(i),fixed(h),fixed(success),fixed(error)});
    }
    bool owns(Retirement::Kind k,HANDLE h,unsigned id=MAXDWORD) const {
        if(!h||h==INVALID_HANDLE_VALUE||!book.rows||book.invalid||book.finalized)return false;
        for(unsigned j=0;j<book.count;j++){
            const auto& x=book.rows[j];
            if(x.kind==k&&x.h==h&&!x.attempted&&(id==MAXDWORD||x.index==id))return true;
        }
        return false;
    }
    bool elapsedWatchdogHealthy(Tick t) override {
        const auto q=now();
        return !lost.load()&&!InterlockedCompareExchange(&veto,0,0)&&tr.healthy()
            &&GetTickCount64()<end&&q>0&&q<t&&t<=limit;
    }
    bool healthyNoLoss()override{return elapsedWatchdogHealthy(limit);}
    void poison()override{lost.store(true);InterlockedCompareExchange(&veto,1,0);}
    bool reject(){poison();return false;}
    // Called before the watchdog may create the wrapper.
    bool subscribeBeforeCreation()override{
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION info{};DWORD actual=0,flags=0;
        if(armed||!page||!healthyNoLoss()||!owns(Retirement::Port,port,0)||book.tap!=this||
            !outside(GetCurrentProcess(),job)||!GetHandleInformation(port,&flags)||(flags&HANDLE_FLAG_INHERIT)||
            !QueryInformationJobObject(job,JobObjectExtendedLimitInformation,&info,sizeof(info),&actual)||
            actual!=sizeof(info)||info.BasicLimitInformation.ActiveProcessLimit!=5||
            (info.BasicLimitInformation.LimitFlags&(JOB_OBJECT_LIMIT_ACTIVE_PROCESS|JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE))
              !=(JOB_OBJECT_LIMIT_ACTIVE_PROCESS|JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)||
            (info.BasicLimitInformation.LimitFlags&(JOB_OBJECT_LIMIT_BREAKAWAY_OK|JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK)))return false;
        JOBOBJECT_ASSOCIATE_COMPLETION_PORT assoc{this,port};
        armed=SetInformationJobObject(job,JobObjectAssociateCompletionPortInformation,&assoc,sizeof(assoc))!=FALSE;
        return armed;
    }
    bool arm(){return bindDrain02(tr)&&w.arm('D',limit);}
    // A missing job event cannot be supplied from an offer. This stage has
    // exactly five original starts, no new child after the helper.
    bool event(const Child* next){
        while(healthyNoLoss()&&(!next||elapsedWatchdogHealthy(next->until))){
            DWORD msg=0;ULONG_PTR key=0;LPOVERLAPPED value=nullptr;
            if(!GetQueuedCompletionStatus(port,&msg,&key,&value,1)){
                if(!value&&GetLastError()==WAIT_TIMEOUT)continue;
                return false;
            }
            if(key!=(ULONG_PTR)this||empty)return false;
            if(next)return msg==JOB_OBJECT_MSG_NEW_PROCESS&&next->index==started&&
                (ULONG_PTR)value==next->pid&&++started<=5;
            if(msg==JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO){
                empty=started==5&&exited==31;return empty;
            }
            if(msg!=JOB_OBJECT_MSG_EXIT_PROCESS)return false;
            unsigned i=0;while(i<5&&(ULONG_PTR)value!=ids[i])++i;
            if(i==5||(exited&(1u<<i)))return false;
            exited|=1u<<i;
        }
        return false;
    }
    DWORD ids[5]{};
    bool originalCreatorAndJobEvent(const Child& c)override{
        if(reader!=GetCurrentThreadId()||!event(&c)||c.index>=5||!inJob(c.process,job))return false;
        for(unsigned j=0;j<c.index;j++)if(ids[j]==c.pid)return false;
        ids[c.index]=c.pid;
        const ULONGLONG v[]={c.pid,c.ppid,c.birth,c.parentBirth,(ULONGLONG)c.created,
            (ULONGLONG)c.until,(ULONG_PTR)c.process,(ULONG_PTR)c.outer,(ULONG_PTR)c.inner};
        return tr.put(ev::Started,c.index,{fixed(v)});
    }
    bool beforeOutputEof(unsigned i)override{
        // For owner and writer the final comparison with their consuming
        // supervisor's original QPC reads is mandatory in Runtime03.
        return i<4&&healthyNoLoss()&&!InterlockedCompareExchange(&stdoutEnded,0,0)
            &&(i<2||live(roles[i].process,roles[i].pid,roles[i].birth));
    }
    bool lockedSourcesAndEntry(const Child& c)override{
        for(unsigned k=0;k<c.count;k++){
            auto& p=c.pins[k];FILE_ID_INFO id{};
            if(!owns(Retirement::LockedFile,p.held)||
               !GetFileInformationByHandleEx(p.held,FileIdInfo,&id,sizeof(id))||
               memcmp(&p.id,&id,sizeof(id))||!tr.put(ev::Image,c.index,{fixed(k),fixed(id)}))return false;
        }
        return healthyNoLoss();
    }
    bool listRecord(unsigned i,unsigned pass,bool second,const HMODULE* a,DWORD n)override{
        return tr.list(i,pass,second,a,n);
    }
    bool pathRecord(unsigned i,unsigned pass,int ordinal,HMODULE h,const wchar_t* a,int k,
                    const wchar_t* path,const FILE_ID_INFO* id)override{
        return tr.path(i,pass,ordinal,h,a,k,path,id);
    }
    bool retain(const Child& c,const Raw& r)override{return tr.store(c,r);}
    bool acquireInner(){
        auto v=(ULONGLONG*)(page+34627584-768+128);
        while(healthyNoLoss()&&!InterlockedCompareExchange((LONG*)v,0,0))Sleep(1);
        if(!healthyNoLoss()||v[0]!=1||v[6]!=roles[0].pid||v[7]!=roles[0].birth||
            !v[10]||v[10]>MAXDWORD||book.count>=book.capacity)return false;
        if(!DuplicateHandle(roles[0].process,(HANDLE)(ULONG_PTR)v[10],GetCurrentProcess(),
            &inner,JOB_OBJECT_QUERY,FALSE,0))return false;
        unsigned old=book.count;
        if(!book.take(inner,Retirement::InnerJob,0)){
            book.invalid=true;
            if(old==book.count)book.rows[book.count++]={inner,Retirement::InnerJob,0,false,false,0};
            return false;
        }
        return !book.invalid&&!CompareObjectHandles(job,inner)&&outside(roles[0].process,inner)
            &&outside(GetCurrentProcess(),inner);
    }
    bool capture(){
        if(reader||!armed||!healthyNoLoss())return reject();
        reader=GetCurrentThreadId();
        FILETIME created{},exit{},k{},u{};
        if(!GetProcessTimes(GetCurrentProcess(),&created,&exit,&k,&u))return reject();
        ULONGLONG birth=((ULONGLONG)created.dwHighDateTime<<32)|created.dwLowDateTime;
        unsigned count[4]={1,4,4,6};
        for(unsigned i=0;i<4;i++){
            HANDLE parent=i?roles[i==1?0:1].process:GetCurrentProcess();
            if(i)birth=roles[i==1?0:1].birth;
            if(i==1&&!acquireInner())return reject();
            if(!getOriginal02(w,book,page,34627584,i,parent,birth,job,inner,pin[i],count[i],end,roles[i])
               ||!w.capture(roles[i]))return reject();
            const Tick saved=w.lastRetained();
            if(!tr.put(ev::Retained,i,{fixed(saved)}))return reject();
            if(!i)first.store(true,std::memory_order_release);
            if(i==2){
                channel.emplace(book,tr,roles[2],w,pin[4],page,34627584);
                if(!channel->reserve(roles[1]))return reject();
            }
        }
        const auto offers=(std::min)(end,GetTickCount64()+50000ULL);
        if(!channel->helper(offers)||!channel->finish(offers)||!w.complete())return reject();
        for(int i=3;i>=0;i--){
            DWORD code=MAXDWORD,ms=0;auto& c=roles[i];
            if(!offer_left((std::min)(end,GetTickCount64()+50000ULL),&ms)||WaitForSingleObject(c.process,ms)!=WAIT_OBJECT_0||
               !GetExitCodeProcess(c.process,&code)||code)return reject();
            Tick stamp=now();if(stamp<=0||stamp>=c.until||
                !tr.put(ev::Exited,i,{fixed(c.pid),fixed(code),fixed(stamp)}))return reject();
        }
        return event(nullptr)||reject();
    }
    // Called on the existing watchdog before its one resume operation.
    bool wrapper(HANDLE original){
        while(healthyNoLoss()&&!first.load(std::memory_order_acquire))Sleep(1);
        return first.load()&&healthyNoLoss()&&CompareObjectHandles(roles[0].process,original);
    }
    static DWORD WINAPI run(void* p){
        auto& t=*static_cast<Pump03*>(p);
        try{return t.capture()?0:1;}catch(...){t.poison();return 1;}
    }
    // Preserve this exact handle in the watch ledger through all reader joins.
    // Never wait for child I/O or re-close an acquired slot on the pump itself.
    bool after(HANDLE thread){
        if(!thread||WaitForSingleObject(thread,0)!=WAIT_OBJECT_0||!channel)return reject();
        return channel->afterPump(thread);
    }
};
}
