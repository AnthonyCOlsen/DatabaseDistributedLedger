#pragma once
// Include after DReceiver.cpp. Use the existing, single Helper02 slot.
#include "Helper02.h"
namespace stage_d {
// Called on the serialized pump after ACK 1 and BEFORE reading the query
// offer. RecordHelper publishes the independent creator handle, with its lifetime
// held through duplication. A job PID, trace timestamp or DOffer is not it.
struct Creator06 {
    HANDLE inNorth;
    DWORD pid;
    ULONGLONG birth;
    Tick created,until;
};
template<class Ledger>
class OriginalD06 final {
    Ledger& ledger;
    const Child& owner;
    Watch& watch;
    const Pin* pins;
    BYTE* cell;
    Helper02 slot;
    bool issued=false;
    Tick roleLimit=0;
    bool current(ULONGLONG end,Tick until)const noexcept {
        const Tick q=now();
        return GetTickCount64()<end&&q>0&&q<until&&!watch.failed&&watch.stage=='D'&&
               watch.source.elapsedWatchdogHealthy(until)&&watch.source.healthyNoLoss();
    }
    bool acquire(ULONGLONG end) noexcept {
        if(issued||!cell||!pins||!current(end,watch.deadline)||watch.accepted!=15u||
           !ledger.rows||ledger.finalized||ledger.invalid||ledger.count>=ledger.capacity||
           !ledger.tap||InterlockedCompareExchange((LONG*)cell,0,0))return false;
        issued=true;
        for(unsigned i=0;i<ledger.count;i++)
            if(ledger.rows[i].kind==Ledger::Process&&ledger.rows[i].index==4)return false;
        for(;;){
            if(!current(end,watch.deadline))return false;
            const LONG published=InterlockedCompareExchange((LONG*)(cell+64),0,0);
            if(published==1)break;
            if(published)return false;
            Sleep(1);
        }
        const auto src=reinterpret_cast<const ULONGLONG*>(cell+64);
        if(src[1]>MAXDWORD||src[2]>MAXDWORD||src[6]!=owner.pid)return false;
        const Creator06 e{reinterpret_cast<HANDLE>(src[1]),(DWORD)src[2],src[3],(Tick)src[4],(Tick)src[5]};
        if(!e.inNorth||e.inNorth==INVALID_HANDLE_VALUE||
           !e.pid||!e.birth||e.created<=watch.armed||e.created>=now()||e.until>watch.deadline||
           !current(end,e.until)||!live(owner.process,owner.pid,owner.birth))return false;
        HANDLE h=nullptr;
        if(!DuplicateHandle(owner.process,e.inNorth,GetCurrentProcess(),&h,
             PROCESS_QUERY_INFORMATION|PROCESS_VM_READ|SYNCHRONIZE,FALSE,0))return false;
        // No other writer. Capacity prechecked. A tap loss leaves custody in
        // the same book, even if the publication or subsequent join fails.
        const unsigned index=ledger.count;
        if(!ledger.take(h,Ledger::Process,4)){
            // Keep the newly acquired handle on the adverse retirement path.
            ledger.invalid=true;
            if(ledger.count==index&&index<ledger.capacity)
                ledger.rows[ledger.count++]={h,Ledger::Process,4,false,false,0};
            return false;
        }
        if(ledger.invalid||ledger.count!=index+1||ledger.rows[index].h!=h||
           !live(h,e.pid,e.birth)||!current(end,e.until))return false;
        // The coordinator's release-store only follows VerifyTake06 of
        // Process.4. No offer may stand in for that independent comparison.
        for(;;){
            if(!current(end,e.until))return false;
            const LONG ready=InterlockedCompareExchange((LONG*)cell,0,0);
            if(ready==1)break;
            if(ready)return false;
            Sleep(1);
        }
        const auto v=reinterpret_cast<const ULONGLONG*>(cell);
        if(v[1]!=reinterpret_cast<uintptr_t>(h)||v[2]!=e.pid||v[3]!=e.birth||
           v[4]!=static_cast<ULONGLONG>(e.created)||v[5]!=static_cast<ULONGLONG>(e.until)||
           !current(end,e.until))return false;
        const Child original{h,owner.process,owner.outer,owner.inner,e.pid,owner.pid,
                             e.birth,owner.birth,e.created,e.until,4,6,pins};
        roleLimit=e.until;
        return slot.retain(original,ledger.rows[index].h)&&current(end,e.until);
    }
public:
    OriginalD06(Ledger& book,ev::Trace& trace,const Child& north,Watch& w,
                const Pin (&required)[6],BYTE* page,size_t size)
        :ledger(book),owner(north),watch(w),pins(required),
         cell(page&&size==34627584u?page+34627584u-128u:nullptr),slot(trace,north,w){}
    OriginalD06(const OriginalD06&)=delete;
    bool reserve(const Child& supervisor){return cell&&slot.receiver.reserve(supervisor);}
    bool helper(ULONGLONG end){
        struct Hooks {
            OriginalD06& d;
            bool operator()(ULONGLONG cutoff)noexcept{return d.acquire(cutoff);}
            bool compared(HANDLE h,ULONGLONG cutoff)noexcept{
                for(;;){
                    if(!d.current(cutoff,d.roleLimit))return false;
                    const LONG flag=InterlockedCompareExchange((LONG*)(d.cell+48),0,0);
                    if(flag)return flag==1&&*(HANDLE*)(d.cell+56)==h&&d.current(cutoff,d.roleLimit);
                    Sleep(1);
                }
            }
        } bind{*this};
        return slot.receiver.helper(end,bind);
    }
    bool finish(ULONGLONG end){return slot.receiver.finish(end);}
    bool waiting04()const noexcept{return slot.receiver.capture.waiting04;}
    bool normal04()const noexcept{return slot.receiver.capture.normal04;}
    bool afterPump(HANDLE thread)noexcept{return slot.receiver.capture.afterPump(thread);}
    bool inventory(bool adverse)const noexcept{return slot.receiver.capture.inventory(adverse);}
    // On the normal cut the D book owns the port, inner job, five
    // originals and locks. DLinks05 has the distinct one-slot offer book.
    bool originalsClosed(unsigned locks)const noexcept {
        if(!ledger.rows||!ledger.finalized||ledger.invalid||!locks||locks>512||
           ledger.count!=locks+7||ledger.count>ledger.capacity)return false;
        for(unsigned i=0;i<ledger.count;i++){
            const auto& r=ledger.rows[i];
            if(!r.h||r.h==INVALID_HANDLE_VALUE||!r.attempted||!r.closed||r.error||
               r.kind>Ledger::LockedFile||r.index>=(r.kind==Ledger::Process?5u:
               r.kind==Ledger::LockedFile?locks:1u))return false;
            for(unsigned j=0;j<i;j++)if(ledger.rows[j].h==r.h||
               (ledger.rows[j].kind==r.kind&&ledger.rows[j].index==r.index))return false;
        }
        return true;
    }
};
}
