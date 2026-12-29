#include "Binding.cpp" // exact StageB03 single translation unit; do not compile twice
#include "OfferIO.h"
namespace stage_b {
// One instance shared by both offers. Bind on the serialized Binding pump
// before starting either reader. Neither pipe reader can acquire a ledger slot.
class PumpOwner final {
    const DWORD id;
public:
    Retirement& owned;
    explicit PumpOwner(Retirement& r):id(GetCurrentThreadId()),owned(r){}
    PumpOwner(const PumpOwner&)=delete;
    bool current() const noexcept {return id==GetCurrentThreadId();}
};
class Offers final {
    PumpOwner& pump;
    enum State { Idle, Posted, Running, Accepted, Lost };
    std::atomic<State> state{Idle};
    unsigned role=0,seen=0;
    bool eof=false;
    uint64_t request[6]{};
    OfferIO io{};
    HANDLE source=nullptr;
    Retirement& owned;
public:
    explicit Offers(PumpOwner& p):pump(p),owned(p.owned){}
    Offers(const Offers&)=delete;
    Offers& operator=(const Offers&)=delete;
    // Must be called BEFORE the original wrapper/Proof resume, for exactly one peer.
    bool reserve(HANDLE original,ULONGLONG end){
        wchar_t name[96];
        if(source||!offer_name(original,name)||WaitForSingleObject(original,0)!=WAIT_TIMEOUT)return false;
        source=original;io.until=end;
        io.pipe=CreateNamedPipeW(name,PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE|FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT|PIPE_REJECT_REMOTE_CLIENTS,1,256,256,0,nullptr);
        return io.pipe!=INVALID_HANDLE_VALUE;
    }
private:
    bool accept(bool wrapper){
        ULONG id=0;
        if(!offer_io(&io,0,nullptr,0)||!GetNamedPipeClientProcessId(io.pipe,&id)||
           id!=GetProcessId(source)||WaitForSingleObject(source,0)!=WAIT_TIMEOUT)return false;
        // Internal pump message only. No new on-wire frame.
        if(!wrapper&&!submit(1,0,true))return false;
        io.ack=io.until;return offer_io(&io,2,&io.ack,8)!=0;
    }
    // A duplicate is owned immediately, even on a subsequent validation error.
    // Reserve ledger slots before issuing DuplicateHandle. Never close a source.
    bool take(uint64_t value,Retirement::Kind kind,unsigned ix,HANDLE& out){
        if(!pump.current()||!value||value>MAXDWORD||owned.finalized||owned.invalid||!owned.rows||
           owned.count>=owned.capacity||WaitForSingleObject(source,0)!=WAIT_TIMEOUT)return false;
        for(unsigned i=0;i<owned.count;++i)if(owned.rows[i].kind==kind&&owned.rows[i].index==ix)return false;
        HANDLE h=nullptr;
        DWORD rights=kind==Retirement::InnerJob?JOB_OBJECT_QUERY:
          PROCESS_QUERY_INFORMATION|PROCESS_VM_READ|SYNCHRONIZE|(ix==1?PROCESS_DUP_HANDLE:0);
        if(!DuplicateHandle(source,reinterpret_cast<HANDLE>((uintptr_t)value),GetCurrentProcess(),
                            &h,rights,FALSE,0))return false;
        // Only the serialized pump acquires slots. Retain any impossible ledger
        // inconsistency as a failed acquisition requiring an independent close record.
        if(!owned.take(h,kind,ix)){
            owned.invalid=true;owned.rows[owned.count++]={h,kind,ix,false,false,0};return false;
        }
        out=h;return true;
    }
    // Reader posts by value. A timeout poisons this slot even if the pump
    // is inside capture. No borrowed stack arguments or delayed ACK.
    bool submit(unsigned next,unsigned mask,bool end) noexcept {
        if(state.load()!=Idle||GetTickCount64()>=io.until)return false;
        role=next;seen=mask;eof=end;
        CopyMemory(request,io.frame,sizeof(request));
        state.store(Posted);
        for(;;){
            State v=state.load();
            if(v==Lost||GetTickCount64()>=io.until){state.store(Lost);return false;}
            if(v==Accepted){state.store(Idle);return true;}
            Sleep(1);
        }
    }
    template<class Sink> bool deliver(Sink& sink) {
        if(!pump.current()||GetTickCount64()>=io.until)return false;
        if(eof)return role==1?sink.workerLive():sink.offersComplete();
        const auto* f=request;
        if(f[0]!=role||f[1]>4||!f[5]||f[5]>INT64_MAX||
           !sink.current(role,static_cast<Tick>(f[5])))return false;
        unsigned kind=(unsigned)f[1];
        if(!kind){
            HANDLE process=nullptr,job=nullptr;
            if(seen||f[2]>MAXDWORD||((role==1)!=(f[4]!=0))||
               !take(f[3],Retirement::Process,role,process))return false;
            DWORD pid=GetProcessId(process);
            if(!pid||WaitForSingleObject(process,0)!=WAIT_TIMEOUT)return false;
            if(role==1){
                if(pid!=f[2]||!take(f[4],Retirement::InnerJob,0,job)||
                   !sink.worker(process,job,pid,f[5]))return false;
            }else if(f[2]||!sink.capture(role,process,pid,f[5]))return false;
        }else if(kind==4||kind==3){
            const unsigned expected=(role==1?1u:7u)|(kind==3?16u:0u);
            if(seen!=expected||((kind==4||role!=1)&&(f[2]||f[3]||f[4]))||
               !sink.boundary06(role,kind,f))return false;
        }else{
            if(role==1||!(seen&1u)||(seen&(1u<<kind))||
               f[2]||f[3]||f[4]||!sink.stream(role,kind,f[5]))return false;
        }
        return true;
    }
public:
    // Nonblocking idle poll. Only false is failure. Poll both slots from
    // the existing pump. A caller must rejectOnce on either thread's failure.
    template<class Sink> bool service(Sink& sink) noexcept {
        if(!pump.current())return false;
        State posted=Posted;
        if(!state.compare_exchange_strong(posted,Running))return posted==Idle||posted==Accepted;
        bool ok=false;
        try{ok=deliver(sink);}catch(...){ok=false;}
        State running=Running;
        if(!ok||GetTickCount64()>=io.until){state.store(Lost);return false;}
        return state.compare_exchange_strong(running,Accepted);
    }
    bool receive(bool wrapper) noexcept {
        if(pump.current()||!accept(wrapper))return false;
        for(unsigned i=wrapper?1u:2u;i<=(wrapper?1u:5u);++i){
            unsigned mask=0;
            while(mask!=(wrapper?25u:31u)){
                if(!offer_io(&io,1,io.frame,sizeof(io.frame))||
                   !submit(i,mask,false))return false;
                unsigned kind=(unsigned)io.frame[1]; // validated by pump
                mask|=1u<<kind;
                io.ack=8u*i+kind;
                if(!offer_io(&io,2,&io.ack,8))return false;
            }
        }
        if(!offer_eof(&io))return false;
        return wrapper||submit(0,0,true);
    }
    // Record the actual server acquisition on the pump before starting a reader.
    HANDLE originalPipe() const noexcept {return pump.current()?io.pipe:nullptr;}
    // After both joins. Pending storage belongs to the custodian until terminal.
    int retire(){return offer_retire(&io);}
    OfferEnd outcome() const noexcept {return io.end;}
};
}
