// #error UNBOUND_STAGE_B_PUMP_AND_RETAINED_EVIDENCE
#include <new>
// Included exactly once by the Architect observer entry after its wmain.
extern "C" {
 int b_run_stage(BLink*,void*,const wchar_t*);
 int b_completed_streams(void*,const BYTE**,DWORD*,LONGLONG*,LONGLONG*,LONGLONG*);
 int b_shared_stream_live(void*);
 const void* b_stage_record(void*);
}
namespace stage_b {
 // Implement on the single existing custodian pump. No fixture-supplied authority.
 struct ReaderIdentity {
    DWORD process,tid;
    FILETIME created;
    BYTE token[32];
 };
 struct Site : Endpoint {
    // A frozen scope owns storage, locks and deadline. Lifetime through parent reply.
    virtual Retirement& ledger() noexcept=0;
    virtual Tick qpcLimit() noexcept=0;
    virtual const wchar_t* lockedStageDirectory() noexcept=0;
    virtual bool connect(Binding&) noexcept=0;
    virtual bool snapshot(unsigned,const void*,BYTE[32]) noexcept=0;
    virtual bool sealedHealth() noexcept=0;
    virtual bool finishAndJoin(int) noexcept=0;
    virtual bool checkBuffered(const BYTE*,DWORD,LONGLONG,LONGLONG,LONGLONG,
                               BYTE[32],BYTE[32]) noexcept=0;
    virtual bool inventoryId(BYTE[32]) noexcept=0;
    // Called only on the existing serialized pump; use actual frozen evidence.
    virtual bool resolveChild(unsigned,HANDLE,HANDLE,DWORD,Child&) noexcept=0;
    // Issue a retained acquisition identity before starting either reader.
    virtual bool acquirePipe(bool,HANDLE) noexcept=0;
    // Only acquireReader may inspect the live HANDLE. Never reopen by ID.
    virtual bool acquireReader(bool,HANDLE,DWORD,DWORD,FILETIME,BYTE[32]) noexcept=0;
    virtual bool readerOutcome(bool,const ReaderIdentity&,bool,DWORD,bool,DWORD) noexcept=0;
    virtual bool pipeOutcome(bool,const OfferEnd&) noexcept=0;
    virtual bool boundary06(unsigned,unsigned,const uint64_t*) noexcept=0;
    virtual bool retainStream(unsigned,unsigned,Tick) noexcept=0;
    virtual bool dedicatedLive(unsigned) noexcept=0;
    bool liveStream(unsigned i) noexcept final {
        return i?dedicatedLive(i):b_shared_stream_live(active)!=0;
    }
    bool pollAgain=false;
    bool scheduleDrain() noexcept final {
        if(!pumpStillCurrent()||pollAgain)return false;
        pollAgain=true;return true;
    }
    Binding *active=nullptr;
    BLink *wire=nullptr;
    bool bufferedAndIndependentReceiptsValid() noexcept final {
        const BYTE *raw=nullptr;DWORD n=0;LONGLONG last=0,out=0,err=0;
        BYTE stream[32]{},capture[32]{};
        return b_completed_streams(active,&raw,&n,&last,&out,&err)
            && checkBuffered(raw,n,last,out,err,stream,capture)
            && b_saved(wire,raw,n,stream,last,out,err,capture);
    }
    bool enqueueCandidate05() noexcept final {
        BYTE id[32]{};
        return inventoryId(id)&&b_propose(wire,id);
    }
 };
 // Construct and service only on the prearmed pump. Reader storage stays
 // with the custodian until both threads have joined and OfferEnd is retained.
 struct Reader final {
    Site& s;Offers& slot;const bool wrapper;
    HANDLE pipe=nullptr,thread=nullptr;
    ReaderIdentity original{};
    bool identified=false;
    bool joined=false,saved=false,closeAttempted=false,readerClosed=false,pipeClosed=false;
    Reader(Site& siteRef,Offers& offer,bool isWrapper):s(siteRef),slot(offer),wrapper(isWrapper){}
    static DWORD WINAPI work(void* value) noexcept {
        auto& x=*static_cast<Reader*>(value);
        if(x.slot.receive(x.wrapper))return 0;
        x.s.active->abort();return 1;
    }
    bool begin(HANDLE h){
        if(pipe||!slot.reserve(h,s.wire->until))return false;
        pipe=slot.originalPipe();
        if(!pipe||!s.acquirePipe(wrapper,pipe))return false;
        thread=CreateThread(nullptr,0,work,this,0,nullptr);
        if(!thread)return false;
        ReaderIdentity key{};
        key.process=GetProcessIdOfThread(thread);key.tid=GetThreadId(thread);
        FILETIME exited{},kernel{},user{};
        if(key.process==GetCurrentProcessId()&&key.tid&&
           GetThreadTimes(thread,&key.created,&exited,&kernel,&user)&&
           (key.created.dwLowDateTime||key.created.dwHighDateTime)&&
           s.acquireReader(wrapper,thread,key.process,key.tid,key.created,key.token)){
            for(BYTE byteValue:key.token)if(byteValue){identified=true;break;}
        }
        original=key;
        if(!identified)s.active->abort(); // still join and record the real close
        return identified;
    }
    // Single serialized owner. Do not wait behind an outstanding offer.
    bool join(){
        if(!thread)return true;
        if(closeAttempted)return joined&&readerClosed;
        DWORD status=WaitForSingleObject(thread,0);
        if(status==WAIT_TIMEOUT)return false;
        if(status!=WAIT_OBJECT_0){s.active->abort();return false;}
        joined=true;
        DWORD code=MAXDWORD;
        const bool known=GetExitCodeThread(thread,&code)!=FALSE;
        closeAttempted=true;
        const bool closed=CloseHandle(thread)!=FALSE;
        const DWORD error=closed?0:GetLastError();
        // A failed identification is still an outcome, never retirement credit.
        const bool recorded=s.readerOutcome(wrapper,original,identified,known?code:MAXDWORD,closed,error);
        readerClosed=identified&&closed&&recorded&&known;
        if(!readerClosed||code!=0)s.active->abort();
        return readerClosed;
    }
    bool end(){
        if(!pipe)return true;
        if(saved)return pipeClosed;
        if(GetTickCount64()>=s.wire->cleanup)return false;
        const bool ok=slot.retire()!=0;
        const OfferEnd result=slot.outcome();
        if(!result.closeAttempted)return false;
        saved=true;
        const bool recorded=s.pipeOutcome(wrapper,result);
        pipeClosed=recorded&&ok&&result.closed&&result.original==reinterpret_cast<uintptr_t>(pipe);
        if(!pipeClosed)s.active->abort();
        return pipeClosed;
    }
 };
 struct RoutedOffers final {
    Site& s;
    PumpOwner pump;
    Offers wrapperPipe,workerPipe;
    Reader first,second;
    HANDLE proof=nullptr,inner=nullptr,outer=nullptr,wrapper=nullptr;
    DWORD proofId=0;
    bool admitted=false;
    explicit RoutedOffers(Site& owner):s(owner),pump(s.ledger()),wrapperPipe(pump),workerPipe(pump),
        first(s,wrapperPipe,true),second(s,workerPipe,false){}
    // Only after the pump is joined. Try both sides even after a negative result.
    bool retire(){
        const bool a=first.join(),b=second.join();
        if(!first.joined&&first.thread)return false;
        if(!second.joined&&second.thread)return false;
        const bool x=first.end(),y=second.end();
        return a&&b&&x&&y;
    }
    bool suspended(const Child& c){
        if(!pump.current()||wrapper||c.index||!s.active->capture(c))return false;
        wrapper=c.process;outer=c.outer;
        return first.begin(wrapper);
    }
    bool current(unsigned role,Tick stamp){
        return pump.current()&&s.active->current()&&role>=1&&role<=5&&stamp>0&&stamp<=now();
    }
    bool worker(HANDLE p,HANDLE j,DWORD pid,uint64_t){
        if(!wrapper||proof||!inJob(p,j)||!inJob(p,outer)||!outside(wrapper,j)||
           CompareObjectHandles(outer,j)||GetProcessId(p)!=pid)return false;
        proof=p;inner=j;proofId=pid;
        return second.begin(p);
    }
    bool observe(unsigned i,HANDLE p,DWORD pid){
        Child c{};
        return s.resolveChild(i,p,inner,pid,c)&&c.index==i&&c.pid==pid&&c.process==p&&
            c.inner==inner&&CompareObjectHandles(outer,c.outer)&&
            CompareObjectHandles(i==1?wrapper:proof,c.parent)&&s.active->capture(c);
    }
    bool workerLive(){
        // The verified Proof connection proves it resumed. Hold the connection
        // response until native image/module capture succeeds, before Start.
        if(!proof||admitted||!observe(1,proof,proofId))return false;
        admitted=true;return true;
    }
    bool capture(unsigned i,HANDLE p,DWORD pid,uint64_t){
        return admitted&&i>=2&&i<=5&&observe(i,p,pid);
    }
    bool boundary06(unsigned i,unsigned kind,const uint64_t* f){
        return admitted&&s.boundary06(i,kind,f);
    }
    bool stream(unsigned i,unsigned kind,uint64_t tick){
        return admitted&&s.retainStream(i,kind,static_cast<Tick>(tick));
    }
    bool offersComplete(){return admitted&&s.active->offersComplete();}
    bool poll() noexcept {
        try{
            if(pump.current()&&s.active->current()&&wrapperPipe.service(*this)&&workerPipe.service(*this)){
                if(!s.pollAgain)return true;
                s.pollAgain=false;
                if(s.active->drain())return true;
            }
        }catch(...){}
        s.active->abort();return false;
    }
 };
 // External site supplies the verified frozen plan, not an argument from a role.
 extern Site* retainedSite(BLink&) noexcept;
 static Site *site=nullptr;
}
extern "C" int b_retained_snapshot(void *owner,unsigned i,BYTE id[32]) noexcept {
    auto *s=stage_b::site;
    auto *record=b_stage_record(owner);
    return s && owner==s->active && record && s->snapshot(i,record,id);
}
int retained_health_b(void){
    return stage_b::site && stage_b::site->sealedHealth();
}
static bool safeDetachB=true;
bool detach_allowed_b() noexcept {return safeDetachB;}
int supervise_bound_b(BLink& link) noexcept {
    using namespace stage_b;
    if(site||!b_open(&link)||b_read(&link.p->phase)!=3)return 87;
    site=retainedSite(link);
    if(!site)return 87;
    site->wire=&link;
    auto& book=site->ledger();
    int rc=87;
    if(!book.finalized&&!book.invalid&&book.rows&&book.count<book.capacity){
        HANDLE port=CreateIoCompletionPort(INVALID_HANDLE_VALUE,nullptr,0,1);
        if(port){
            if(book.take(port,Retirement::Port,0)){
                // One-shot, lifetime covers cancellation, late join and b_reply.
                alignas(Binding) static unsigned char stable[sizeof(Binding)];
                Binding& binding=*new(stable) Binding(*site,book,port,site->qpcLimit());
                site->active=&binding;
                if(site->connect(binding))
                    rc=b_run_stage(&link,&binding,site->lockedStageDirectory());
            }else{
                // Reserved before acquisition. Keep the real failed attempt in the ledger.
                book.invalid=true;book.rows[book.count++]={port,Retirement::Port,0,false,false,0};
            }
        }
    }
    if(rc!=0){b_fail(&link,0x42002);site->rejectOnce();}
    if(!site->finishAndJoin(rc)||rc==88){safeDetachB=false;b_fail(&link,0x42003);return 87;}
    return rc;
}

