// #error UNBOUND_STAGE_B_SOURCE_ONLY
#include "observer.cpp" // exact Observer03, guard intact
#include <atomic>
namespace stage_b {
using namespace observer02;
// External verifier owns the attempt and every borrowed handle. Synchronous
// authenticated calls, no credential, authority or receiver in Proof.exe.
// Private owner-side ledger. Use on the serialized custodian only. Each slot
// takes sole ownership at acquisition, never the source handle from a fixture.
// No discovery, reopen, retry, or authority inferred from a PID.
struct ReceiptTap01 {
 virtual bool take01(unsigned,unsigned,HANDLE) noexcept=0;
 virtual bool close01(unsigned,unsigned,HANDLE,bool,DWORD) noexcept=0;
};
struct Retirement final {
 ReceiptTap01* tap=nullptr;
 enum Kind {Port,Process,InnerJob,LockedFile};
 struct Slot { HANDLE h; Kind kind; unsigned index; bool attempted,closed; DWORD error; };
 Slot* rows; unsigned capacity;
 unsigned count=0;
 bool invalid=false,finalized=false;
 Retirement(Slot* storage,unsigned limit):rows(storage),capacity(limit){}
 Retirement(const Retirement&)=delete;
 bool take(HANDLE h,Kind kind,unsigned index){
  if(finalized||!h||h==INVALID_HANDLE_VALUE||!rows||count>=capacity||kind>LockedFile){invalid=true;return false;}
  for(unsigned i=0;i<count;++i)
   if(rows[i].h==h||(rows[i].kind==kind&&rows[i].index==index)){invalid=true;return false;}
  if(!tap||!tap->take01(kind,index,h))invalid=true;
  // Keep the handle even on lost evidence. Never duplicate the owning slot.
  rows[count++]={h,kind,index,false,false,0};return true;
 }
 // Invoked only once the receiver has stopped using the handles. Store every
 // actual CloseHandle result before returning, including failures.
 bool finish(bool pumpJoined,bool readersJoined){
  if(!pumpJoined||!readersJoined)return false;
  if(!finalized){
   finalized=true;
   for(unsigned i=count;i>0;--i){
    Slot& s=rows[i-1];
    s.attempted=true;
    const BOOL ok=CloseHandle(s.h);
    s.error=ok?0:GetLastError();
    s.closed=ok!=FALSE;
    if(!tap||!tap->close01(s.kind,s.index,s.h,s.closed,s.error))invalid=true;
   }
  }
  if(invalid)return false;
  for(unsigned i=0;i<count;++i)if(!rows[i].attempted||!rows[i].closed)return false;
  return true;
 }
 bool complete(unsigned lockedCount) const {
  if(!finalized||invalid||!lockedCount||count<8||count-8!=lockedCount)return false;
  for(unsigned i=0;i<count;++i){
   const Slot& s=rows[i];
   if(!s.closed||!s.attempted||s.error||
      s.index>=(s.kind==Process?6u:s.kind==LockedFile?lockedCount:1u))return false;
  }
  return true;
 }
};

struct Endpoint {
 virtual bool retained01(unsigned,Tick) noexcept=0;
 virtual bool exited01(unsigned,DWORD) noexcept=0;
 virtual bool beforeProvisional01() noexcept=0;
 virtual void rejectOnce() noexcept=0; // local irreversible latch even on transport loss
 virtual bool subscribedAndHealthy(Tick) noexcept=0;
 virtual bool liveStream(unsigned) noexcept=0; // physical stdout index
 virtual bool creatorEvent(const Child&) noexcept=0;
 virtual bool lockedPlanAndEntry(const Child&) noexcept=0;
 virtual bool copyList(unsigned,unsigned,bool,const HMODULE*,DWORD) noexcept=0;
 virtual bool copyPath(unsigned,unsigned,int,HMODULE,const wchar_t*,int,const wchar_t*,const FILE_ID_INFO*) noexcept=0;
 virtual bool store(const Child&,const Raw&) noexcept=0;
 virtual bool bufferedAndIndependentReceiptsValid() noexcept=0;
 // Endpoint is the existing authenticated observer pump, never the worker.
 virtual bool submitSuspendedAndAwaitCapture(HANDLE,DWORD,Tick) noexcept=0; // already suspended
 virtual bool bindPump() noexcept=0;
 virtual bool independentRetirement(bool adverse) noexcept=0; // external complete inventory, outcomes and no untracked ownership
 virtual bool pumpJoined() noexcept=0;
 virtual bool readersJoined() noexcept=0;
 virtual bool persistRetirement(const Retirement&,bool) noexcept=0;
 virtual unsigned plannedLocks() noexcept=0;
 virtual bool scheduleDrain() noexcept=0; // enqueue only, never call drain inline
 virtual bool pumpStillCurrent() noexcept=0;
 virtual bool enqueueCandidate05() noexcept=0;
};
class Binding final : private Custody {
 Endpoint& channel;
 Retirement& owned;
 Watch watch;
 HANDLE job,port; // dedicated non-inheritable outer JOB and empty IOCP
 Tick deadline;
 std::atomic<bool> lost{false};
 enum Phase {Idle,Ready,Provisional,Queued};
 Phase phase=Idle;
 std::atomic<bool> wrapperReady{false},terminal{false};
 HANDLE heldWrapper=nullptr;
 unsigned next=0;
 DWORD pid[6]{};
 unsigned exits=0;
 bool empty=false,offersClosed=false;
 bool reject() noexcept {
  if(!lost.exchange(true))channel.rejectOnce();
  return false;
 }
 void poison() override {reject();}
 bool subscribeBeforeCreation() override {
  JOBOBJECT_BASIC_ACCOUNTING_INFORMATION a{};
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};
  DWORD n=0,f=0;
  if(!GetHandleInformation(job,&f)||(f&HANDLE_FLAG_INHERIT)||
     !GetHandleInformation(port,&f)||(f&HANDLE_FLAG_INHERIT)||
     !QueryInformationJobObject(job,JobObjectExtendedLimitInformation,&lim,sizeof(lim),&n)||
     n!=sizeof(lim)||lim.BasicLimitInformation.ActiveProcessLimit!=3||
     !(lim.BasicLimitInformation.LimitFlags&JOB_OBJECT_LIMIT_ACTIVE_PROCESS)||
     !(lim.BasicLimitInformation.LimitFlags&JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE))return false;
  JOBOBJECT_ASSOCIATE_COMPLETION_PORT info{this,port};
  return SetInformationJobObject(job,JobObjectAssociateCompletionPortInformation,&info,sizeof(info)) &&
     QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&a,sizeof(a),&n) &&
     n==sizeof(a)&&!a.TotalProcesses&&!a.ActiveProcesses&&!a.TotalTerminatedProcesses;
 }
 bool elapsedWatchdogHealthy(Tick until) override {
  if(lost.load()||until>deadline||!channel.subscribedAndHealthy(until))return false;
  const Tick t=now();return t>0&&t<until;
 }
 bool healthyNoLoss() override {return elapsedWatchdogHealthy(deadline);}
 bool originalCreatorAndJobEvent(const Child& c) override {
  return c.index==next&&pid[next]==c.pid&&CompareObjectHandles(job,c.outer)&&channel.creatorEvent(c);
 }
 bool beforeOutputEof(unsigned i) override {return channel.liveStream(i?i-1:0);}
 bool lockedSourcesAndEntry(const Child& c) override {
  for(unsigned j=0;j<c.count;j++){
   bool found=false;
   for(unsigned k=0;k<owned.count;k++)if(owned.rows[k].kind==Retirement::LockedFile&&owned.rows[k].h==c.pins[j].held)found=true;
   if(!found)return false;
  }
  return channel.lockedPlanAndEntry(c);
 }
 bool listRecord(unsigned i,unsigned pass,bool second,const HMODULE* h,DWORD bytes) override {
  return channel.copyList(i,pass,second,h,bytes);
 }
 bool pathRecord(unsigned i,unsigned pass,int k,HMODULE m,const wchar_t* p,int pin,const wchar_t* path,const FILE_ID_INFO* id) override {
  return channel.copyPath(i,pass,k,m,p,pin,path,id);
 }
 bool retain(const Child& c,const Raw& r) override {return channel.store(c,r);}
 // No OpenProcess by PID. Match an independent original held child to
 // the job event. A lost message cannot be replaced by a census alone.
 bool receive(const Child* child) {
  while(channel.pumpStillCurrent() && healthyNoLoss() && (!child||elapsedWatchdogHealthy(child->until))){
   DWORD msg=0; ULONG_PTR key=0; OVERLAPPED* value=nullptr;
   if(!GetQueuedCompletionStatus(port,&msg,&key,&value,child?1:0)){
    if(!value&&GetLastError()==WAIT_TIMEOUT){
     if(!child)return true; // yield to pump, not a terminal sample
     continue;
    }
    return false;
   }
   if(key!=reinterpret_cast<ULONG_PTR>(this)||!healthyNoLoss())return false;
   const auto id=reinterpret_cast<ULONG_PTR>(value);
   if(msg==JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO)
    return !child&&next==6&&exits==63&&!empty&&(empty=true);
   if(!id||id>MAXDWORD)return false;
   unsigned i=0;while(i<next&&pid[i]!=id)i++;
   if(msg==JOB_OBJECT_MSG_EXIT_PROCESS){
    if(i==next||(exits&(1u<<i)))return false;
    if(!channel.exited01(i,pid[i]))return false;
    exits|=1u<<i;continue;
   }
   if(msg!=JOB_OBJECT_MSG_NEW_PROCESS||!child||i!=next||id!=child->pid)return false;
   pid[next]=child->pid;return true;
  }
  return false;
 }
public:
 HANDLE measuredOuter05() const noexcept{return job;}
 Binding(Endpoint& e,Retirement& book,HANDLE completion,Tick end):
  channel(e),owned(book),watch(*this),job(nullptr),port(completion),deadline(end){}
 ~Binding(){if(phase!=Queued)reject();}
 // Only abort is callable concurrently by the pre-existing watchdog.
 void abort() noexcept {reject();}
 bool owns(HANDLE h,Retirement::Kind k,unsigned index) const {
  if(owned.invalid||owned.finalized)return false;
  for(unsigned i=0;i<owned.count;i++){
   const auto& s=owned.rows[i];
   if(s.h==h&&s.kind==k&&s.index==index)return true;
  }
  return false;
 }
 bool prearm(HANDLE outer){
  if(!outer||job||!owns(port,Retirement::Port,0))return reject();
  job=outer;
  if(phase!=Idle||!watch.arm('B',deadline)||!healthyNoLoss())return reject();
  phase=Ready;
  if(!channel.bindPump())return reject();
  return true;
 }
 // Called on creator supervisor thread. Never consumes a completion itself.
 bool beforeResume(HANDLE original,DWORD id){
  if(!healthyNoLoss()||!channel.submitSuspendedAndAwaitCapture(original,id,deadline)||
     !wrapperReady.load()||pid[0]!=id||!CompareObjectHandles(original,heldWrapper)||
     WaitForSingleObject(heldWrapper,0)!=WAIT_TIMEOUT||!healthyNoLoss())return reject();
  return true;
 }
 bool current(){return healthyNoLoss()||reject();}
 bool retired(bool adverse){
  const bool closed=owned.finish(channel.pumpJoined(),channel.readersJoined());
  if(!owned.finalized)return false;
  const bool saved=channel.persistRetirement(owned,adverse);
  return saved&&closed&&(adverse||owned.complete(channel.plannedLocks()))&&channel.independentRetirement(adverse);
 }
 // Existing external pump exclusively owns capture through terminal publication.
 bool capture(const Child& c){
  if(phase!=Ready||next>=6||c.index!=next||!owns(c.process,Retirement::Process,c.index)||
     (c.index&&!owns(c.inner,Retirement::InnerJob,0))||!receive(&c)||!watch.capture(c)||!channel.retained01(c.index,watch.retained)||!healthyNoLoss())return reject();
  ++next;
  if(next==1){heldWrapper=c.process;wrapperReady.store(true);}
  // The receiver must ACK capture and all final stream/close facts first.
  return true;
 }
 // Only on the serialized pump, after role 5 close ACK and offer-pipe EOF.
 bool offersComplete(){
  if(phase!=Ready||offersClosed||next!=6||!healthyNoLoss())return reject();
  offersClosed=true;
  return channel.scheduleDrain()||reject();
 }
 // A successful poll can mean pending. Only terminal authorizes provisional.
 bool drain(){
  if(phase!=Ready||!offersClosed||next!=6||terminal.load()||!receive(nullptr)||!healthyNoLoss())return reject();
  if(!empty)return channel.scheduleDrain()||reject();
  if(!watch.complete()||!healthyNoLoss())return reject();
  terminal.store(true);return true;
 }
 bool terminal01() const noexcept {return terminal.load();}
 bool join01() noexcept {return channel.beforeProvisional01();}
 bool provisional(){
  if(!terminal.load()||phase!=Ready||
     !channel.bufferedAndIndependentReceiptsValid()||!healthyNoLoss())return reject();
  phase=Provisional;return true;
 }
 bool enqueueAfterCleanup(){
  if(phase!=Provisional||!healthyNoLoss()||!retired(false)||
     !healthyNoLoss()||!channel.enqueueCandidate05()||!healthyNoLoss())return reject();
  phase=Queued;return true; // external post-enqueue clock check and ACK still required
 }
};
}


// C linkage for the guarded HQ05 B translation unit. No exported product ABI.
using B=stage_b::Binding;
extern "C" void b_abort(void* p) noexcept {if(p)static_cast<B*>(p)->abort();}
extern "C" int b_arm(void* p,HANDLE job) noexcept {
 try{return p&&static_cast<B*>(p)->prearm(job);}catch(...){b_abort(p);return 0;}
}
extern "C" int b_join01(void* p) noexcept {return p&&static_cast<B*>(p)->join01();}
extern "C" int b_provisional(void* p) noexcept {
 try{return p&&static_cast<B*>(p)->provisional();}catch(...){b_abort(p);return 0;}
}
extern "C" int b_enqueue(void* p) noexcept {
 try{return p&&static_cast<B*>(p)->enqueueAfterCleanup();}catch(...){b_abort(p);return 0;}
}
extern "C" int b_wrapper(void* p,HANDLE h,DWORD id) noexcept {
 try{return p&&static_cast<B*>(p)->beforeResume(h,id);}catch(...){b_abort(p);return 0;}
}
extern "C" int b_current(void* p) noexcept {return p&&static_cast<B*>(p)->current();}
extern "C" int b_retired_only(void* p) noexcept {return p&&static_cast<B*>(p)->retired(true);}
