#include "observer.cpp" // StageD02 version, exactly once
#include "OfferIO.h"  // StageB04/left exact, no change to B
#include "DLinks05.h"
namespace stage_d {
using namespace observer02;
// Nonmoving retained storage. The serialized observer owns both pipes and
// duplicates. Never transfer handles to the journal or reopen by PID.
struct Peer {
    OfferIO io{};
    HANDLE process=nullptr; DWORD pid=0; ULONGLONG birth=0;
    bool started=false,complete=false,closed=false;
    DWORD error=0;
    bool reserve(HANDLE original,DWORD id,ULONGLONG born) {
        wchar_t name[96];
        if(process||!live(original,id,born)||!offer_name(original,name))return false;
        process=original;pid=id;birth=born;
        io.pipe=CreateNamedPipeW(name,PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE|FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT|PIPE_REJECT_REMOTE_CLIENTS,1,1024,1024,0,nullptr);
        return io.pipe && io.pipe!=INVALID_HANDLE_VALUE;
    }
    bool ack(uint64_t n) {
        io.ack=n;
        return live(process,pid,birth)&&offer_io(&io,2,&io.ack,8);
    }
    bool accept(ULONGLONG expiry) {
        if(started||!io.pipe||io.pipe==INVALID_HANDLE_VALUE)return false;
        started=true;
        io.until=expiry;
        ULONG peer=0;
        return offer_io(&io,0,nullptr,0)&&GetNamedPipeClientProcessId(io.pipe,&peer)&&
            peer==pid&&ack(io.until=(std::min)(expiry,GetTickCount64()+15000ULL));
    }
    bool read(void* p,DWORD n) {
        return live(process,pid,birth)&&offer_io(&io,1,p,n)&&live(process,pid,birth);
    }
    bool settled() const {return complete && closed && io.end.submitted>0 &&
        io.end.completed==io.end.submitted && !io.end.cancelAttempted && !io.pending && !io.failed;}
    bool end(){complete=offer_eof(&io)!=0;return complete;}
    // On adverse paths call again only while pending and no close attempted.
    bool retire(){
        if(io.retired)return closed;
        if(!io.pipe||io.pipe==INVALID_HANDLE_VALUE)return false;
        closed=offer_retire(&io)!=0;
        if(io.retired&&!closed)error=io.end.closeError;
        return closed;
    }
};
struct Capture {
    Peer owner,supervisor;
    HANDLE child=nullptr;
    bool attempted=false,closed=false,failed=false;
    DWORD closeError=0;
    BYTE selection[88]{},header[104]{},receipt[262144]{};
    uint64_t handleValue=0;
    // Natural aligned positive 64-bit integer fields in this order, little endian.
    enum Field { Pid,Birth,Parent,ParentBirth,Created,Retained,Exited,Closed,ExitCode,SupervisorId,SupervisorBirth,Fields };
    ULONGLONG observed[Fields]{};
    DWORD reader=GetCurrentThreadId();
    Links05 links;
    explicit Capture(ev::Trace& source):links(source){}
    Capture(const Capture&)=delete;
    Capture& operator=(const Capture&)=delete;
    bool retireChild(){
        if(!child||attempted)return closed;
        attempted=true;
        closed=CloseHandle(child)!=FALSE;
        closeError=closed?0:GetLastError();
        const Tick stamp=now();
        if(closed&&stamp>0)observed[Closed]=static_cast<ULONGLONG>(stamp);
        return links.released(child,closed,closeError)&&closed;
    }
    Watch* active=nullptr;
    // On the existing serialized pump once the original supervisor and owner
    // have been captured, before the writer is released to run the query.
    bool reserve(Watch& w,const Child& sup,const Child& north){
        if(failed||active||reader!=GetCurrentThreadId()||w.stage!='D'||w.failed||
           (w.accepted&7u)!=7u||sup.index!=1||north.index!=2||sup.parent!=w.wrapper||
           north.parent!=sup.process||north.ppid!=sup.pid||north.parentBirth!=sup.birth||
           !w.source.healthyNoLoss()||!inJob(sup.process,w.inner)||!inJob(north.process,w.inner)||
           !inJob(sup.process,w.outer)||!inJob(north.process,w.outer)||sup.pid==north.pid||
           !supervisor.reserve(sup.process,sup.pid,sup.birth)||
           !links.sup.open(links.trace,1,supervisor.io.pipe)||
           !owner.reserve(north.process,north.pid,north.birth)||
           !links.own.open(links.trace,2,owner.io.pipe))return reject(w.source);
        observed[SupervisorId]=sup.pid;observed[SupervisorBirth]=sup.birth;
        active=&w;
        return true;
    }
    // Call at owner_TYPED_WAIT after roles 0..3 on the prearmed D Watch.
    // Existing ordered event resolver supplies independent birth, creation QPC,
    // observed parent/child, both job identities, role expiry and six locked pins.
    // The monitor and acceptance deadline remain independent of these waits.
    template<class Events,class Bind>
    bool helper(Bind& bind,Watch& watch, Custody& custody, Events& events, const std::atomic<bool>& ready, ULONGLONG until) {
        if(failed||reader!=GetCurrentThreadId()||owner.started||child||active!=&watch||watch.accepted!=15u||watch.stage!='D'||&watch.source!=&custody)return reject(custody);
        if(!owner.accept(until)||!owner.read(selection,88)||!events.saveSelection(selection)||
           !owner.ack(1)||!bind(until)||!ready.load(std::memory_order_acquire)||!owner.read(&handleValue,8)||!handleValue||handleValue>MAXDWORD)
            return reject(custody);
        HANDLE h=nullptr;
        if(!DuplicateHandle(owner.process,reinterpret_cast<HANDLE>((uintptr_t)handleValue),
            GetCurrentProcess(),&h,PROCESS_QUERY_INFORMATION|PROCESS_VM_READ|SYNCHRONIZE,FALSE,0))
            return reject(custody);
        child=h; // immediate sole custody, including any later failure
        if(!links.take(child)||!bind.compared(child,until))return reject(custody);
        const DWORD id=GetProcessId(child);
        Child c{};
        if(!id||!ready.load(std::memory_order_acquire)||!events.resolveOriginal(child,id,c)||c.index!=4||c.count!=6||
           c.process!=child||c.pid!=id||c.parent!=owner.process||c.ppid!=owner.pid||
           c.parentBirth!=owner.birth||!c.outer||!c.inner||CompareObjectHandles(c.outer,c.inner)||
           !live(child,id,c.birth)||!watch.capture(c))return reject(custody);
        const Tick retained=watch.lastRetained();
        if(retained<=c.created||retained>=c.until||!live(child,id,c.birth))return reject(custody);
        observed[Pid]=id;observed[Birth]=c.birth;
        observed[Parent]=owner.pid;observed[ParentBirth]=owner.birth;
        observed[Created]=static_cast<ULONGLONG>(c.created);
        observed[Retained]=static_cast<ULONGLONG>(retained);
        if(!links.trace.put(ev::Retained,4,{fixed(retained)})||!owner.ack(2))return reject(custody);
        DWORD ms=0,code=STILL_ACTIVE;
        if(!offer_left(until,&ms)||WaitForSingleObject(child,ms)!=WAIT_OBJECT_0||
           !GetExitCodeProcess(child,&code)||code!=0)return reject(custody);
        const Tick exited=now(); // actual zero observed, no backdating
        observed[ExitCode]=code;
        if(exited<=retained||exited>=c.until)return reject(custody);
        observed[Exited]=static_cast<ULONGLONG>(exited);
        if(!retireChild()||observed[Closed]<observed[Exited]||
           observed[Closed]>=static_cast<ULONGLONG>(c.until)||!custody.elapsedWatchdogHealthy(c.until)||
           !events.saveExit(observed)||!owner.ack(5)||!owner.end())
            return reject(custody);
        return true;
    }
    // Call at postverify with the actual remaining audited phase deadline.
    template<class Events>
    bool finish(Custody& custody,Events& events,ULONGLONG until){
        if(failed||reader!=GetCurrentThreadId()||!active||&active->source!=&custody||!closed||!owner.complete||
           supervisor.started||!custody.healthyNoLoss()||!supervisor.accept(until)||
           !supervisor.read(header,104))return reject(custody);
        ULONGLONG consumed[2][6]{};
        if(!supervisor.read(consumed,sizeof(consumed))||
           !links.trace.put(ev::Offered,2,{fixed(consumed[0])})||
           !links.trace.put(ev::Offered,3,{fixed(consumed[1])}))return reject(custody);
        uint64_t size=0;
        memcpy(&size,header+40,8);
        if(size==0||size>sizeof(receipt)||!supervisor.ack(3))return reject(custody);
        const DWORD n=static_cast<DWORD>(size);
        for(DWORD offset=0;offset<n;offset+=1024)
            if(!supervisor.read(receipt+offset,n-offset>1024?1024:n-offset))return reject(custody);
        if(!events.saveLocked(header,receipt,n)||!supervisor.ack(4)||!supervisor.end()||
           !custody.healthyNoLoss())return reject(custody);
        return true;
    }
    bool reject(Custody& custody){failed=true;custody.poison();return false;}
    // Called by the serialized custodian after it has joined the original
    // pump. Keep this nonmoving object until all pending operations retire.
    // A failed ownership transfer never prevents independent cleanup attempts.
    bool normal04=false,waiting04=false,matched04=true;
    bool afterPump(HANDLE originalThread) noexcept {
        if(!originalThread||GetThreadId(originalThread)!=reader||
           GetProcessIdOfThread(originalThread)!=GetCurrentProcessId()||
           WaitForSingleObject(originalThread,0)!=WAIT_OBJECT_0)return false;
        if(child&&!attempted)retireChild();
        auto finishPeer=[&](JoinedPipe& j,unsigned role,Peer& p){
            if(!p.io.pipe&&!p.io.retired)return false;
            if(!j.joined&&(!j.reader||!CompareObjectHandles(originalThread,j.reader)))
                matched04=false;
            const bool observed=j.drain(links.trace,role,p);
            const auto& e=p.io.end;
            if(p.io.pending&&!p.io.retired&&!e.closeAttempted)waiting04=true;
            return observed&&j.joined&&j.readerClosed&&!j.error&&j.code!=MAXDWORD&&
                   j.recorded&&p.io.retired&&!p.io.pending&&p.closed&&e.original&&
                   e.submitted==e.completed&&e.closeAttempted&&e.closed&&!e.closeError;
        };
        waiting04=false;
        const bool one=finishPeer(links.sup,1,supervisor);
        const bool two=finishPeer(links.own,2,owner);
        const bool physical=matched04&&one&&two&&child&&attempted&&closed&&!closeError&&
                            links.sup.code==links.own.code&&links.trace.healthy();
        normal04=physical&&!failed&&links.sup.code==0&&links.own.code==0&&
                 owner.settled()&&supervisor.settled();
        return physical;
    }
    bool inventory(bool adverse) const noexcept {
        if(child&&attempted){
            const ULONGLONG v[]={0,Links05::kind,Links05::index,reinterpret_cast<uintptr_t>(child),
               1,(ULONGLONG)closed,closeError,(ULONGLONG)adverse};
            if(!links.trace.put(ev::Book,6,{fixed(v)}))return false;
        }
        return links.sup.snapshot(links.trace,1,supervisor)&&links.own.snapshot(links.trace,2,owner);
    }
};
}
#include "DCollector.h"
namespace stage_d {
// Stable pump storage, constructed by that pump. 'created' is the actual
// independently retained helper creator record. Its observer-owned original
// stays in the common process book, separate from the query-handle duplicate.
struct ReceivedD final {
    Capture capture;
    DCollector collector;
    const std::atomic<bool>& ready;
    ReceivedD(ev::Trace& t,const Child& north,Watch& w,const Child& created,
              const std::atomic<bool>& published)
        :capture(t),collector{t,north,w,created},ready(published){}
    bool reserve(const Child& supervisor) {
        return capture.reserve(collector.watch,supervisor,collector.north);
    }
    template<class Bind>
    bool helper(ULONGLONG end,Bind& bind) {
        auto& w=collector.watch;
        return capture.helper(bind,w,w.source,collector,ready,end);
    }
    bool finish(ULONGLONG end) {
        return capture.finish(collector.watch.source,collector,end);
    }
};
}
