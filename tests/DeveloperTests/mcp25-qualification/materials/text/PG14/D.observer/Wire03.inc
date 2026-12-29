// Private D translation unit only. BLink defines the shared transport; this
// executable cannot grant B, allocate a journal head or accept a typed result.
extern "C" {
int b_run_stage(BLink*,void*,const wchar_t*,const wchar_t*);
int b_published01(void*,DWORD*,DWORD*);
int b_terminal01(void*,DWORD*);
int b_startup06(void*,LONGLONG[8]);
int b_completed_streams(void*,const BYTE**,DWORD*,LONGLONG*,LONGLONG*,LONGLONG*);
int b_drain02(void*,ULONGLONG[7],const BYTE**);
}
namespace stage_d {
static BLink* control=nullptr;
static std::atomic<bool> veto03{false};
static bool returned=false,enqueued=false,provisional=false;
static bool current03(void* p){
    return p==&once&&control&&b_open(control)&&once.trace.healthy()&&
           now()>0&&now()<once.cutoff&&!veto03.load();
}
static bool snapshot(DWORD step){
    DWORD facts[16384],n=0;
    return b_published01(&once,facts,&n)&&n&&n<=16384&&
        once.trace.put(ev::Stage,6,{fixed(step),{facts,n*sizeof(DWORD)}});
}
}
extern "C" void b_abort(void*){stage_d::veto03.store(true);}
extern "C" int b_current(void* p){return stage_d::current03(p);}
extern "C" int b_wrapper(void* p,HANDLE h,DWORD pid){
    return b_current(p)&&pid&&GetProcessId(h)==pid&&wrapper_ready03(h);
}
extern "C" int b_join01(void* p){
    return b_current(p)&&joined_pump03(stage_d::control->until)&&b_current(p);
}
extern "C" int b_provisional(void* p){
    using namespace stage_d;
    const BYTE *raw=nullptr,*again=nullptr;DWORD n=0;
    ULONGLONG hdr[7]{};LONGLONG startup[8]{},last=0,out=0,err=0;
    BYTE id[32]{},stream[32]{};
    if(provisional||!current03(p)||!once.complete||!b_startup06(p,startup)||
       !b_drain02(p,hdr,&again)||!b_completed_streams(p,&raw,&n,&last,&out,&err)||raw!=again||
       n!=hdr[2]||!n||n>8192||!retain_drain02(hdr,again)||
       !once.trace.put(ev::Offered,6,{fixed(startup)})||!snapshot(0)||
       !once.trace.put(ev::Buffered,6,{fixed(last),fixed(out),fixed(err),{raw,n}})||
       !once.trace.response(false,control->until,id,stream)||!current03(p))return 0;
    provisional=b_saved(control,raw,n,stream,last,out,err,id)!=0;return provisional;
}
extern "C" int b_enqueue(void* p){
    using namespace stage_d;
    BYTE inventory[32]{};
    if(!current03(p)||!provisional||enqueued||!retire_pump03(0)||!snapshot(1)||
       !once.trace.response(true,control->until,inventory)||!current03(p))return 0;
    enqueued=b_propose(control,inventory)!=0;return enqueued;
}
extern "C" int b_retired_only(void* p){
    using namespace stage_d;
    if(p!=&once||!control||!veto03.load()||!once.thread||GetTickCount64()>=control->cleanup)return 0;
    // Adverse retirement can drain a returned pump even after the stage
    // expired. Never close an unfinished reader or grant a late proposal.
    if(!once.waited&&WaitForSingleObject(once.thread,0)==WAIT_OBJECT_0)
        (void)once.settle(GetTickCount64());
    if(!once.waited||!once.closed||!once.readers||once.error)return 0;
    if(!once.retired&&!once.release(true))return 0;
    return once.observed04&&GetTickCount64()<control->cleanup&&once.proven&&once.ledger.finalized&&!once.ledger.invalid&&once.pump->channel&&
           once.pump->channel->originalsClosed(once.count);
}
extern "C" int b_retained_snapshot(void* p,unsigned i,BYTE id[32]){
    using namespace stage_d;
    DWORD final=0;
    if(p!=&once||!control||i>=128||GetTickCount64()>=control->cleanup||
       !once.waited||!once.closed||!once.readers||!snapshot(i+2)||!b_terminal01(p,&final))return 0;
    return once.trace.put(ev::Adverse,6,{fixed(i),fixed(final)})&&once.trace.adverseId(i,id);
}
int retained_health_b(){
    using namespace stage_d;
    return returned&&provisional&&enqueued&&once.complete&&once.retired&&once.proven&&current03(&once);
}
bool detach_allowed_b()noexcept{
    using namespace stage_d;
    return returned&&once.waited&&once.closed&&once.readers&&once.retired&&once.proven&&once.ledger.finalized;
}
int supervise_bound_b(BLink& link)noexcept{
    using namespace stage_d;
    if(control||!b_open(&link)||!bind_pump03((BYTE*)link.p,link.scope))return 87;
    control=&link;
    BYTE* m=once.page+33579008;
    auto cwd=(const wchar_t*)(m+48);
    const DWORD k=*(DWORD*)(m+1072);
    if(!*cwd||wcsnlen_s(cwd,512)>=MAX_PATH||k>=once.count)return 87;
    const auto wrapper=(const wchar_t*)(m+2048+k*1056+32);
    if(!*wrapper||wcsnlen_s(wrapper,512)>=MAX_PATH)return 87;
    int rc=b_run_stage(&link,&once,cwd,wrapper);
    returned=rc!=88;return rc;
}
