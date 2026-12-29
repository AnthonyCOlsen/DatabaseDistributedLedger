// #error UNBOUND_SITE_REQUIRES_VERIFIED_PREARM_AND_AUDITOR
// Include immediately after StageB04 bound.inc, never as another translation unit.
#include "Evidence.h"
extern "C" int b_drain02(void*,ULONGLONG*,const BYTE**);
extern "C" int b_published01(void*,DWORD*,DWORD*);
extern "C" int b_terminal01(void*,DWORD*);
namespace stage_b {
namespace ev=evidence01;
using ev::fixed;
struct Original01 {
    HANDLE process,parent,outer,inner; // original held creation and job objects
    Tick created,until;                 // existing measured QPC and fixed cutoff
    unsigned count;
    const Pin* pins;                    // held image then modules from frozen plan
};
// Single upstream boundary for the real acquisition auditor. Never accepts
// data supplied by the subject as an independent reference. Never owns an ACK.
struct Audit01 {
    Retirement& book;
    const wchar_t* cwd;
    unsigned locks;
    Tick limit;
    Audit01(Retirement& r,const wchar_t* dir,unsigned count,Tick end,const HANDLE* held)
      :book(r),cwd(dir),locks(count),limit(end),lockedHandles(held){}
    virtual bool sameGrant(const BLink&) noexcept=0;
    virtual bool healthy() noexcept=0;
    virtual bool original(unsigned,HANDLE,DWORD,Original01&) noexcept=0;
    virtual bool stillOpen(unsigned) noexcept=0;
    virtual bool corroborate(unsigned,unsigned,Tick) noexcept=0;
    const HANDLE* lockedHandles; // acquired from the immutable physical lock set
    virtual bool verifiedLock(unsigned,HANDLE) noexcept=0;
};
// Must be the original already armed custodian, with all path/file locks
// and independent job/creator receipts. Missing prearm fails closed.
// One installation by the verified prearm code running inside the observer.
// Pin records point into storage retained through final retirement.
struct Frozen01 final:Audit01 {
    const Pin* files;
    const BLink& grant;
    BYTE expected[32]{};
    ULONGLONG end,cleanup;
    std::atomic<bool> veto{false};
    struct Role {
        Original01 record{};
        std::atomic<bool> ready{false};
        std::atomic<Tick> stream[3]{};
    } roles[6]{};
    Frozen01(Retirement& r,const wchar_t* dir,unsigned n,Tick deadline,const HANDLE* h,
             const Pin* pins,const BLink& link,const BYTE scope[32])
     :Audit01(r,dir,n,deadline,h),files(pins),grant(link),end(link.until),cleanup(link.cleanup){
        memcpy(expected,scope,32);
    }
    bool sameGrant(const BLink& link) noexcept override {
        return &link==&grant&&link.until==end&&link.cleanup==cleanup&&files&&
          ev::nonzero(expected)&&!memcmp(expected,link.scope,32);
    }
    bool healthy() noexcept override{return !veto.load()&&sameGrant(grant);}
    bool fail() noexcept {veto.store(true);return false;}
    bool verifiedLock(unsigned i,HANDLE h) noexcept override {
        if(i>=locks||!h||h!=files[i].held||!files[i].finalPath||!healthy())return false;
        FILE_ID_INFO id{};wchar_t name[32768];
        DWORD n=GetFinalPathNameByHandleW(h,name,32768,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
        return n>4&&n<32768&&!wcsncmp(name,L"\\\\?\\",4)&&!wcscmp(name+4,files[i].finalPath)&&
           GetFileInformationByHandleEx(h,FileIdInfo,&id,sizeof(id))&&!memcmp(&files[i].id,&id,sizeof(id));
    }
    // Single serialized publisher from the original trusted creator observation.
    // Never use a fixture PID or the time at which the offer arrived as birth.
    bool retainOriginal(unsigned i,const Original01& c) noexcept {
        if(!healthy()||i>=6||roles[i].ready.load()||!c.process||!c.parent||!c.outer||
           (i&&!c.inner)||!c.pins||!c.count||c.count>6||c.created<=0||c.created>now()||
           c.until>limit||c.created>=c.until||now()>=c.until)return fail();
        for(unsigned k=0;k<c.count;k++){
            bool match=false;
            for(unsigned j=0;j<locks;++j)if(c.pins[k].held==files[j].held){
                if(!verifiedLock(j,files[j].held)||!c.pins[k].finalPath||
                   wcscmp(c.pins[k].finalPath,files[j].finalPath)||
                   memcmp(&c.pins[k].id,&files[j].id,sizeof(FILE_ID_INFO)))return fail();
                match=true;break;
            }
            if(!match)return fail();
        }
        roles[i].record=c;roles[i].ready.store(true);return true;
    }
    bool original(unsigned i,HANDLE h,DWORD pid,Original01& c) noexcept override {
        if(i>=6||!roles[i].ready.load()||!healthy())return false;
        c=roles[i].record;
        return pid&&GetProcessId(c.process)==pid&&CompareObjectHandles(h,c.process)!=FALSE;
    }
    // Provisional only. Bind a single consumer report to the still-held
    // original and its observed lifetime. The authoritative buffered join
    // must corroborate it before success. Never invent a second EOF clock.
    bool retainStreamFact(unsigned i,unsigned kind,Tick stamp) noexcept {
        if(i<2||i>5||!roles[i].ready.load()||!healthy()||kind<1||kind>3||
           stamp<=roles[i].record.created||stamp>now()||stamp>=roles[i].record.until)return fail();
        Tick unset=0;
        return roles[i].stream[kind-1].compare_exchange_strong(unset,stamp)||fail();
    }
    bool stillOpen(unsigned i) noexcept override {
        return i>=2&&i<=5&&roles[i].ready.load()&&roles[i].stream[0].load()==0&&
               WaitForSingleObject(roles[i].record.process,0)==WAIT_TIMEOUT&&healthy();
    }
    bool corroborate(unsigned i,unsigned kind,Tick stamp) noexcept override {
        if(!retainStreamFact(i,kind,stamp))return false;
        if(kind!=3)return true;
        const auto& c=roles[i].record;
        DWORD code=MAXDWORD;
        return roles[i].stream[0].load()>0&&roles[i].stream[1].load()>0&&
           roles[i].stream[0].load()<stamp&&roles[i].stream[1].load()<stamp&&
           WaitForSingleObject(c.process,0)==WAIT_OBJECT_0&&GetExitCodeProcess(c.process,&code)&&
           code==(i==2?4u:0u);
    }
};
static std::atomic<Frozen01*> installed01{nullptr};
extern bool prearmMeasured01(const BLink&) noexcept;
bool installVerified01(Frozen01& facts) noexcept {
    Frozen01* empty=nullptr;
    return facts.healthy()&&installed01.compare_exchange_strong(empty,&facts);
}
static Audit01* acquisition04(const BLink& link) noexcept {
    Frozen01* a=installed01.load();
    return a&&a->sameGrant(link)&&a->healthy()?a:nullptr;
}

inline bool identity01(HANDLE h,DWORD id,ULONGLONG& born) noexcept {
    FILETIME b{},e{},k{},u{};
    if(!h||!id||GetProcessId(h)!=id||!GetProcessTimes(h,&b,&e,&k,&u))return false;
    born=(static_cast<ULONGLONG>(b.dwHighDateTime)<<32)|b.dwLowDateTime;
    return live(h,id,born);
}
static bool bindOriginal05(BLink&,unsigned,HANDLE,HANDLE,HANDLE,HANDLE) noexcept;
extern "C" int b_startup06(void*,LONGLONG*);
class Retained01 final:public Site, public ReceiptTap01 {
    Audit01& audit;
    ev::Trace trace;
    Child children[6]{};
    unsigned seen=0;
    HANDLE thread=nullptr;
    DWORD pumpId=0;
    bool started=false,joined=false,joinGood=false,offersEnded=false;
    std::atomic<bool> lost{false},posted{false},copied{false},ready{false};
    HANDLE original=nullptr;
    DWORD firstPid=0;
    static_assert(sizeof(DWORD)==4 && alignof(HANDLE)==8 && alignof(RoutedOffers)==8);
    DWORD storagePadding=0; // Explicit x64 gap before aligned placement storage.
    alignas(RoutedOffers) BYTE storage[sizeof(RoutedOffers)]{};
    RoutedOffers* routes=nullptr;
    HANDLE servers[2]{};
    DWORD facts[16384]{};
    struct ServerCopy {
        BYTE token[32]{};
        HANDLE reader=nullptr;
        ULONGLONG results[11]{};
        bool ended=false;
    } server[2]{};
    static bool token(BYTE (&id)[32]) noexcept {
        return BCryptGenRandom(nullptr,id,32,BCRYPT_USE_SYSTEM_PREFERRED_RNG)>=0&&ev::nonzero(id);
    }
    bool take01(unsigned kind,unsigned index,HANDLE h) noexcept override {
        DWORD flags=0;
        BYTE id[32]{};
        return h&&h!=INVALID_HANDLE_VALUE&&GetHandleInformation(h,&flags)&&!(flags&HANDLE_FLAG_INHERIT)&&
               token(id)&&trace.put(ev::Take,6,{fixed(kind),fixed(index),fixed(h),fixed(id)});
    }
    bool close01(unsigned kind,unsigned index,HANDLE h,bool ok,DWORD error) noexcept override {
        DWORD status=ok?1u:0u;
        return trace.put(ev::Released,6,{fixed(kind),fixed(index),fixed(h),fixed(status),fixed(error)});
    }
    bool stop() noexcept {rejectOnce();return false;}
    bool valid() noexcept {
        return !lost.load()&&wire&&b_open(wire)&&trace.healthy()&&audit.healthy();
    }
    bool published(DWORD step) noexcept {
        DWORD n=0;
        return b_published01(active,facts,&n)&&n<=16384&&n%9==0&&
            trace.put(ev::Stage,6,{fixed(step),{facts,n*sizeof(DWORD)}});
    }
    static DWORD WINAPI pumpProc(void* arg) noexcept {
        auto& s=*static_cast<Retained01*>(arg);
        try{if(s.loop())return 0;}catch(...){}
        s.stop();return 1;
    }
    bool loop(){
        routes=new(storage) RoutedOffers(*this);
        ready.store(true);
        while(valid()&&!posted.load())Sleep(1);
        if(!valid())return false;
        HANDLE wrapper=nullptr;
        if(!DuplicateHandle(GetCurrentProcess(),original,GetCurrentProcess(),&wrapper,
             SYNCHRONIZE|PROCESS_QUERY_INFORMATION|PROCESS_VM_READ|PROCESS_DUP_HANDLE,FALSE,0))return false;
        auto& r=ledger();
        if(!r.take(wrapper,Retirement::Process,0)){
            r.invalid=true;
            if(r.rows&&r.count<r.capacity)r.rows[r.count++]={wrapper,Retirement::Process,0,false,false,0};
            return false;
        }
        Child c{};
        if(!CompareObjectHandles(original,wrapper)||!resolveChild(0,wrapper,nullptr,firstPid,c)||
           !routes->suspended(c))return false;
        copied.store(true);
        while(valid()){
            if(!routes->poll())return false;
            if(active->terminal01())return true;
            Sleep(1);
        }
        return false;
    }
    bool settle(bool wait) noexcept {
        if(!joined&&thread){
            DWORD status=WAIT_TIMEOUT;
            do{
                status=WaitForSingleObject(thread,wait?1:0);
            }while(status==WAIT_TIMEOUT&&wait&&valid());
            if(status!=WAIT_OBJECT_0)return false;
            joined=true;
            DWORD code=MAXDWORD;
            const bool known=GetExitCodeThread(thread,&code)!=FALSE;
            const bool ok=CloseHandle(thread)!=FALSE;
            const DWORD error=ok?0:GetLastError();
            const ULONGLONG v[]={reinterpret_cast<uintptr_t>(thread),known?code:MAXDWORD,(ULONGLONG)ok,error};
            const bool saved=thread!=nullptr;
            const bool recorded=trace.put(ev::Pump,6,{fixed(v)});
            joinGood=known&&ok&&saved&&recorded;
            if(!joinGood||code!=0)stop();
        }
        if(!thread)return !started;
        if(!joined)return false;
        if(!offersEnded&&routes){
            do{
                offersEnded=routes->retire();
                if(offersEnded||!wait||!valid())break;
                Sleep(1);
            }while(true);
        }
        return joinGood&&offersEnded;
    }
public:
    explicit Retained01(Audit01& a):audit(a){}
    bool begin(BLink& link) noexcept {
        wire=&link;
        auto& r=audit.book;
        if(audit.limit<=now()||!audit.cwd||!*audit.cwd||!audit.sameGrant(link)||!audit.lockedHandles||
           !r.rows||r.invalid||r.finalized||r.count||!audit.locks||audit.locks>r.capacity||
           r.capacity-audit.locks<8||!trace.bind(link.p,link.scope,'B')||!valid())return false;
        r.tap=this;
        for(unsigned k=0;k<audit.locks;++k){
            HANDLE h=audit.lockedHandles[k];
            if(!audit.verifiedLock(k,h)||!r.take(h,Retirement::LockedFile,k))return stop();
        }
        return true;
    }
    Retirement& ledger() noexcept override{return audit.book;}
    Tick qpcLimit() noexcept override{return audit.limit;}
    const wchar_t* lockedStageDirectory() noexcept override{return audit.cwd;}
    unsigned plannedLocks() noexcept override{return audit.locks;}
    void rejectOnce() noexcept override {
        b_fail(wire,0x44001);
        lost.store(true);
    }
    bool connect(Binding& b) noexcept override{return &b==active&&valid();}
    bool bindPump() noexcept override {
        if(started||!valid())return false;
        started=true;
        thread=CreateThread(nullptr,0,pumpProc,this,0,&pumpId);
        if(!thread)return stop();
        while(!ready.load()&&valid())Sleep(1);
        return ready.load()&&valid();
    }
    bool pumpStillCurrent() noexcept override{return ready.load()&&GetCurrentThreadId()==pumpId&&valid();}
    bool subscribedAndHealthy(Tick t) noexcept override{return t>0&&t<=audit.limit&&valid();}
    bool submitSuspendedAndAwaitCapture(HANDLE h,DWORD pid,Tick end) noexcept override {
        if(!h||!pid||GetProcessId(h)!=pid||posted.load()||end!=audit.limit||!valid())return false;
        original=h;firstPid=pid;posted.store(true);
        while(!copied.load()&&valid()&&now()<end)Sleep(1);
        return copied.load()&&valid()&&now()<end;
    }
    bool resolveChild(unsigned i,HANDLE h,HANDLE inner,DWORD pid,Child& c) noexcept override {
        if(!pumpStillCurrent()||i>=6||seen!=i||!h||!pid)return false;
        if(!active||!bindOriginal05(*wire,i,h,i?children[i==1?0:1].process:GetCurrentProcess(),active->measuredOuter05(),inner))return false;
        Original01 o{};
        if(!audit.original(i,h,pid,o)||!o.process||!o.parent||!o.outer||!o.pins||
           !CompareObjectHandles(h,o.process)||o.created<=0||o.created>=now()||
           o.until>audit.limit||o.until<=now()||!o.count||o.count>6)return false;
        HANDLE parent=i?children[i==1?0:1].process:GetCurrentProcess();
        const DWORD ppid=GetProcessId(parent);
        ULONGLONG birth=0,pbirth=0;
        if(!CompareObjectHandles(parent,o.parent)||!identity01(h,pid,birth)||
           !identity01(parent,ppid,pbirth)||!inJob(h,o.outer))return false;
        if(i&&(!inner||!o.inner||!CompareObjectHandles(inner,o.inner)||!inJob(h,inner)))return false;
        c={h,parent,o.outer,inner,pid,ppid,birth,pbirth,o.created,o.until,i,o.count,o.pins};
        children[i]=c;
        return true;
    }
    bool creatorEvent(const Child& c) noexcept override {
        if(!pumpStillCurrent()||c.index!=seen||seen>=6||children[seen].process!=c.process)return false;
        const ULONGLONG v[]={c.pid,c.ppid,c.birth,c.parentBirth,(ULONGLONG)c.created,(ULONGLONG)c.until,
            reinterpret_cast<uintptr_t>(c.process),reinterpret_cast<uintptr_t>(c.outer),reinterpret_cast<uintptr_t>(c.inner)};
        return trace.put(ev::Started,c.index,{fixed(v)});
    }
    bool lockedPlanAndEntry(const Child& c) noexcept override {
        if(!pumpStillCurrent()||c.index!=seen||seen>=6||c.pins!=children[seen].pins)return false;
        for(unsigned k=0;k<c.count;++k){
            FILE_ID_INFO actual{};
            if(!GetFileInformationByHandleEx(c.pins[k].held,FileIdInfo,&actual,sizeof(actual))||
                memcmp(&actual,&c.pins[k].id,sizeof(actual)))return false;
            if(!trace.put(ev::Image,c.index,{fixed(k),fixed(actual)}))return false;
        }
        return true;
    }
    bool copyList(unsigned i,unsigned p,bool b,const HMODULE* h,DWORD n) noexcept override {
        return pumpStillCurrent()&&trace.list(i,p,b,h,n);
    }
    bool copyPath(unsigned i,unsigned p,int k,HMODULE m,const wchar_t* path,int pin,
                  const wchar_t* finalName,const FILE_ID_INFO* id) noexcept override {
        return pumpStillCurrent()&&trace.path(i,p,k,m,path,pin,finalName,id);
    }
    bool store(const Child& c,const Raw& r) noexcept override {
        if(!pumpStillCurrent()||!trace.store(c,r))return false;
        ++seen;return true;
    }
    bool retained01(unsigned i,Tick stamp) noexcept override {
        return pumpStillCurrent()&&i<6&&seen==i+1&&stamp>0&&trace.put(ev::Retained,i,{fixed(stamp)});
    }
    Tick end06[5]{},closed06[5]{};
    DWORD inner06[6]{};
    bool boundary06(unsigned i,unsigned kind,const uint64_t* f) noexcept override {
        if(!pumpStillCurrent()||!i||i>=seen||i>5||!f)return false;
        const auto j=i-1;
        HANDLE h=children[i].process;
        DWORD code=MAXDWORD;
        if(WaitForSingleObject(h,0)!=WAIT_OBJECT_0||!GetExitCodeProcess(h,&code)||
           code!=(i==2?4u:0u))return false;
        Tick measured=now(),offered=static_cast<Tick>(f[5]);
        if(offered<=children[i].created||offered>measured||measured>=children[i].until)return false;
        // ACK 4 is a barrier. The sender still owns the original handle.
        if(kind==4){
            if(end06[j])return false;
            end06[j]=measured;
            return true;
        }
        if(kind!=3||!end06[j]||closed06[j]||offered<end06[j])return false;
        if(i==1){
            memcpy(inner06,f+2,sizeof(inner06));
            for(unsigned k=0;k<6;k+=3)
                if(inner06[k]!=(5u|(48u<<8)|(1u<<24))||inner06[k+1]||inner06[k+2])return false;
        }else if(!retainStream(i,3,offered))return false;
        closed06[j]=offered;
        return true;
    }
    bool times06() noexcept {
        LONGLONG startup[8]{};
        if(!b_startup06(active,startup))return false;
        for(unsigned i=0;i<5;++i)if(!end06[i]||closed06[i]<end06[i])return false;
        return trace.put(ev::Boundary06,6,{fixed(startup),fixed(end06),fixed(closed06),fixed(inner06)});
    }
    // IOCP consumption remains a mandatory independent census. Its tick
    // describes only dequeue and corroboration, never the exit boundary.
    bool exited01(unsigned i,DWORD pid) noexcept override {
        if(!pumpStillCurrent()||i>=seen||children[i].pid!=pid)return false;
        DWORD code=MAXDWORD;
        HANDLE h=children[i].process;
        if(WaitForSingleObject(h,0)!=WAIT_OBJECT_0||!GetExitCodeProcess(h,&code))return false;
        const Tick t=now();
        return t>0&&trace.put(ev::Exited,i,{fixed(pid),fixed(code),fixed(t)})&&code==(i==2?4u:0u);
    }
    bool dedicatedLive(unsigned i) noexcept override{return i>=1&&i<=4&&audit.stillOpen(i+1);}
    bool retainStream(unsigned i,unsigned kind,Tick value) noexcept override {
        return pumpStillCurrent()&&i>=2&&i<6&&kind>=1&&kind<=3&&value>0&&value<=now()&&
            audit.corroborate(i,kind,value)&&trace.put(ev::Offered,i,{fixed(kind),fixed(value)});
    }
    bool acquirePipe(bool wrapper,HANDLE pipe) noexcept override {
        unsigned k=wrapper?0u:1u;
        if(servers[k]||!pipe||!pumpStillCurrent())return false;
        servers[k]=pipe;
        return token(server[k].token)&&trace.put(ev::ServerOpen,k,{fixed(pipe),fixed(server[k].token)});
    }
    bool acquireReader(bool wrapper,HANDLE h,DWORD pid,DWORD tid,FILETIME created,BYTE* id) noexcept override {
        const unsigned k=wrapper?0u:1u;
        BYTE t[32]{};
        if(!pumpStillCurrent()||!h||server[k].reader||!token(t)||pid!=GetCurrentProcessId()||
           GetThreadId(h)!=tid||!GetProcessIdOfThread(h)||GetProcessIdOfThread(h)!=pid)return false;
        server[k].reader=h;memcpy(id,t,32);
        return trace.put(ev::ReaderOpen,k,{fixed(h),fixed(pid),fixed(tid),fixed(created),fixed(t)});
    }
    bool readerOutcome(bool wrapper,const ReaderIdentity& key,bool identified,DWORD code,bool ok,DWORD error) noexcept override {
        const unsigned k=wrapper?0u:1u;
        DWORD status=ok?1u:0u;
        return identified&&server[k].reader&&trace.put(ev::Reader,k,{fixed(server[k].reader),fixed(key.process),
            fixed(key.tid),fixed(key.created),fixed(key.token),fixed(code),fixed(status),fixed(error)});
    }
    bool pipeOutcome(bool wrapper,const OfferEnd& e) noexcept override {
        unsigned k=wrapper?0u:1u;
        HANDLE h=servers[k];
        if(!h||e.original!=reinterpret_cast<uintptr_t>(h))return false;
        const ULONGLONG v[]={e.original,(ULONGLONG)e.submitted,(ULONGLONG)e.completed,
           (ULONGLONG)e.cancelAttempted,(ULONGLONG)e.cancelIssued,e.cancelError,e.lastError,
           e.completionError,(ULONGLONG)e.closeAttempted,(ULONGLONG)e.closed,e.closeError};
        auto& x=server[k];
        if(x.ended)return false;
        x.ended=true;memcpy(x.results,v,sizeof(v));
        return trace.put(ev::Server,k,{fixed(v),fixed(x.token)})&&e.submitted>0&&e.completed==e.submitted&&
            e.closeAttempted&&e.closed&&!e.closeError;
    }
    bool pumpJoined() noexcept override{return settle(false)&&(!thread||joined);}
    bool readersJoined() noexcept override{return settle(false)&&(!thread||offersEnded);}
    bool beforeProvisional01() noexcept override {return settle(true)&&valid();}
    bool checkBuffered(const BYTE* bytes,DWORD n,LONGLONG last,LONGLONG out,LONGLONG err,
                       BYTE stream[32],BYTE capture[32]) noexcept override {
        ULONGLONG hdr[7]={};const BYTE* originalBytes=nullptr;
        return valid()&&joined&&offersEnded&&seen==6&&b_drain02(active,hdr,&originalBytes)&&
            hdr[2]==n&&n&&n<=8192&&trace.put(ev::Drain02,6,{fixed(hdr),{originalBytes,n}})&&times06()&&published(0)&&n&&n<=8192&&
            trace.put(ev::Buffered,6,{fixed(last),fixed(out),fixed(err),{bytes,n}})&&
            trace.response(false,wire->until,capture,stream)&&valid();
    }
    bool persistRetirement(const Retirement& r,bool adverse) noexcept override {
        if(&r!=&ledger()||!r.finalized||r.count>r.capacity)return false;
        for(unsigned i=0;i<r.count;++i){
            const auto& x=r.rows[i];
            const ULONGLONG v[]={i,(ULONGLONG)x.kind,x.index,reinterpret_cast<uintptr_t>(x.h),
                (ULONGLONG)x.attempted,(ULONGLONG)x.closed,x.error,(ULONGLONG)adverse};
            if(!trace.put(ev::Book,6,{fixed(v)}))return false;
        }
        for(unsigned k=0;k<2;++k)if(server[k].ended&&
           !trace.put(ev::LedgerServer,k,{fixed(server[k].results),fixed(server[k].token)}))return false;
        return true;
    }
    // Only local readiness here. The independent audit runs on the parent
    // before inventoryId returns, or before any adverse credit.
    bool independentRetirement(bool adverse) noexcept override{
        return !ledger().invalid&&ledger().finalized&&trace.healthy()&&
               (adverse||ledger().complete(audit.locks));
    }
    bool inventoryId(BYTE output[32]) noexcept override {
        return valid()&&published(1)&&trace.response(true,wire->until,output)&&valid();
    }
    bool snapshot(unsigned i,const void* stage,BYTE output[32]) noexcept override {
        if(!stage||stage!=b_stage_record(active)||i>=128||!published(2+i))return false;
        DWORD final=0;
        return b_terminal01(active,&final)&&trace.put(ev::Adverse,6,{fixed(i),fixed(final)})&&trace.adverseId(i,output);
    }
    bool sealedHealth() noexcept override{return valid()&&joined&&joinGood&&offersEnded;}
    bool finishAndJoin(int rc) noexcept override {
        if(rc!=0)stop();
        const bool done=settle(false);
        if(done)trace.erase();
        return done&&(rc!=0||sealedHealth());
    }
};
Site* retainedSite(BLink& link) noexcept {
    static std::atomic_flag once=ATOMIC_FLAG_INIT;
    if(once.test_and_set()||!b_open(&link))return nullptr;
    if(!prearmMeasured01(link))return nullptr;
    auto* a=acquisition04(link);
    if(!a)return nullptr;
    static Retained01 real(*a);
    return real.begin(link)?&real:nullptr;
}
}
