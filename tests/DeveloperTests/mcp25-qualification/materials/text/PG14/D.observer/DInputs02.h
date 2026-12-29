#pragma once
// Include after observer.cpp, evidence and OriginalD06. Never used for helper 4.
namespace stage_d {
template<class Ledger>
static bool getOriginal02(Watch& w,Ledger& book,BYTE* page,size_t bytes,unsigned role,
        HANDLE parent,ULONGLONG parentBirth,HANDLE outer,HANDLE inner,
        const Pin* pins,unsigned n,ULONGLONG end,Child& child){
    const unsigned wanted[4]={1,4,4,6};
    if(!page||bytes!=34627584||role>=4||w.stage!='D'||!parent||!outer||!pins||n!=wanted[role]||
       !book.rows||!book.tap||book.finalized||book.invalid||book.count>=book.capacity)return false;
    auto cell=page+bytes-768+128*role;
    auto check=[&](Tick deadline){
        auto t=now();return !w.failed&&GetTickCount64()<end&&t>0&&t<deadline&&
            w.source.elapsedWatchdogHealthy(deadline)&&w.source.healthyNoLoss();
    };
    for(;;){
        if(!check(w.deadline))return false;
        LONG v=InterlockedCompareExchange((LONG*)cell,0,0);
        if(v==1)break;
        if(v)return false;
        Sleep(1);
    }
    auto v=(ULONGLONG*)cell;
    if(!v[1]||v[1]>MAXDWORD||!v[2]||v[2]>MAXDWORD||!v[3]||!v[4]||v[4]>=(ULONGLONG)now()||
       v[4]<=(ULONGLONG)w.armed||v[5]>(ULONGLONG)w.deadline||!check((Tick)v[5])||
       v[6]!=GetProcessId(parent)||v[7]!=parentBirth)return false;
    for(unsigned i=0;i<book.count;i++)if(book.rows[i].kind==Ledger::Process&&book.rows[i].index==role)return false;
    HANDLE h=nullptr;
    DWORD access=PROCESS_QUERY_INFORMATION|PROCESS_VM_READ|SYNCHRONIZE;
    if(role<3)access|=PROCESS_DUP_HANDLE;
    if(!DuplicateHandle(parent,(HANDLE)(ULONG_PTR)v[1],GetCurrentProcess(),&h,access,FALSE,0))return false;
    unsigned pos=book.count;
    if(!book.take(h,Ledger::Process,role)){
        book.invalid=true;
        if(book.count==pos)book.rows[book.count++]={h,Ledger::Process,role,false,false,0};
        return false;
    }
    if(book.count!=pos+1||book.rows[pos].h!=h||book.invalid||!live(h,(DWORD)v[2],v[3])||
       !inJob(h,outer)||(role&&(!inner||!inJob(h,inner))))return false;
    while(check((Tick)v[5])){
        LONG done=InterlockedCompareExchange((LONG*)(cell+64),0,0);
        if(done==1){
            if(v[9]!=(ULONG_PTR)h||!live(h,(DWORD)v[2],v[3]))return false;
            child={h,parent,outer,inner,(DWORD)v[2],(DWORD)v[6],v[3],v[7],(Tick)v[4],(Tick)v[5],role,n,pins};
            return true;
        }
        if(done)return false;
        Sleep(1);
    }
    return false;
}
}
// The serialized D pump registers its owner once. Emit only after drain
// retirement on the original watchdog. Object lifetime extends past both joins.
namespace stage_d {
static std::atomic<ev::Trace*> drainTarget02{nullptr};
static std::atomic_flag usedDrain02=ATOMIC_FLAG_INIT;
static bool bindDrain02(ev::Trace& trace){
    ev::Trace* prior=nullptr;
    return trace.healthy()&&drainTarget02.compare_exchange_strong(prior,&trace);
}
}
extern "C" int retain_drain02(const ULONGLONG* h,const BYTE* bytes){
    auto* trace=stage_d::drainTarget02.load();
    return !stage_d::usedDrain02.test_and_set()&&trace&&h&&bytes&&h[2]&&h[2]<=8192&&!h[3]&&
        trace->put(evidence01::Drain02,6,{{h,56},{bytes,(size_t)h[2]}});
}
