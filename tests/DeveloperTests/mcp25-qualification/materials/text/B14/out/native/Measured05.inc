// #error PRIVATE_MEASURED_INPUT_BINDING_REVIEW_ONLY
namespace stage_b {
static constexpr unsigned offset05=33579008;
struct MeasuredStorage05 {
    Retirement::Slot slots[520]{};
    Retirement ledger{slots,520};
    HANDLE held[512]{};
    Pin pins[512]{},roles[6][5]{};
    alignas(Frozen01) BYTE stable[sizeof(Frozen01)]{};
    BYTE* m=nullptr;
};
static MeasuredStorage05 store05;
bool prearmMeasured01(const BLink& link) noexcept {
    auto& s=store05;
    if(!link.p||s.m)return false;
    BYTE* m=s.m=reinterpret_cast<BYTE*>(link.p)+offset05;
    if(InterlockedCompareExchange((LONG*)m,1,1)!=1||memcmp(m+16,link.scope,32))return false;
    const auto n=*(DWORD*)(m+4);
    const auto limit=*(Tick*)(m+8);
    if(!n||n>512||now()>=limit)return false;
    for(unsigned i=0;i<n;i++){
        BYTE* row=m+2048+i*1056;
        s.held[i]=*(HANDLE*)row;
        auto path=(const wchar_t*)(row+32);
        if(!*path||wcsnlen_s(path,512)>=512)return false;
        s.pins[i]={s.held[i],path,*(FILE_ID_INFO*)(row+8)};
    }
    auto dir=(const wchar_t*)(m+48);
    if(!*dir||wcsnlen_s(dir,512)>=512)return false;
    auto frozen=new(s.stable) Frozen01(s.ledger,dir,n,limit,s.held,s.pins,link,m+16);
    for(unsigned i=0;i<n;i++)if(!frozen->verifiedLock(i,s.held[i]))return frozen->fail();
    return installVerified01(*frozen);
}
static bool bindOriginal05(BLink& link,unsigned i,HANDLE h,HANDLE parent,HANDLE outer,HANDLE inner) noexcept {
    auto f=installed01.load();
    if(!f||!store05.m||i>=6||!h||!parent||!outer||!f->sameGrant(link))return false;
    const unsigned counts[]={1,4,1,5,5,5};
    auto v=(ULONGLONG*)(store05.m+1200+64*i);
    while(!InterlockedCompareExchange((LONG*)v,0,0)){
        if(!b_open(&link)||!f->healthy()||now()>=f->limit)return f->fail();
        Sleep(1);
    }
    if(v[0]!=1||!b_open(&link)||v[1]>MAXDWORD||v[2]>MAXDWORD||
       !live(h,(DWORD)v[1],v[3])||!live(parent,(DWORD)v[2],v[4])||!inJob(h,outer)||
       (i&&(!inJob(h,inner)||CompareObjectHandles(outer,inner))))return f->fail();
    for(unsigned j=0;j<counts[i];++j){
        unsigned k=((DWORD*)(store05.m+1072))[i*5+j];
        if(k>=f->locks)return f->fail();
        store05.roles[i][j]=store05.pins[k];
    }
    return f->retainOriginal(i,{h,parent,outer,inner,(Tick)v[5],(Tick)v[6],counts[i],store05.roles[i]});
}
}
