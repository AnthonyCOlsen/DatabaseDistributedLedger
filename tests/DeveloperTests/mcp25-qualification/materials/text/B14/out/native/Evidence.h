// #error PRIVATE_COLLECTOR_REQUIRES_INDEPENDENT_ADMISSION
#pragma once
#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <cstring>
#include <cwchar>
#include <atomic>
#include <cstddef>
#include <type_traits>
#include <initializer_list>

// Same non-named mapping held only by supervisor and admitted observer.
// The protected 16 KiB prefix remains the original control page. No role
// inherits this mapping. One serialized writer, one external parent reader.
namespace evidence01 {
constexpr DWORD Base=16384, Header=8192, Capacity=32u<<20, Frames=131072;
enum Type : DWORD { Image=1,Modules,ModulePath,Captured,Retained,Offered,Exited,
    Buffered,Book,Server,Reader,Pump,Stage,Adverse,Selection,HelperExit,Drained,Started,Take,Released,ReaderOpen,ServerOpen,LedgerServer,Boundary06,Drain02 };
struct Packet {
    DWORD length,seq,type,role,stage,writer;
    ULONGLONG tick;
    BYTE scope[32],prior[32];
};
static_assert(sizeof(Packet)==96);
struct Area {
    volatile LONG issued,limit,error,answer;
    BYTE secret[32],scope[32],stream[32],capture[32],inventory[32],adverse[128][32];
    DWORD stage,observer;
};
static_assert(sizeof(Area)<Header && offsetof(Area,stage)==4272);
struct Slice { const void* p; size_t n; };
template<class T> Slice fixed(const T& x){
    static_assert(std::is_trivially_copyable_v<T>);return {&x,sizeof(x)};
}
inline bool nonzero(const BYTE* p){BYTE z[32]{};return memcmp(p,z,32)!=0;}
inline LONG read(volatile LONG* p){return InterlockedCompareExchange(p,0,0);}
class Trace final {
    Area* a=nullptr;BYTE key[32]{},scope[32]{},previous[32]{};
    DWORD stage=0,writer=0,used=0,sequence=0;
    std::atomic_flag busy=ATOMIC_FLAG_INIT;
    std::atomic<bool> lost{false};
    bool fail() noexcept {
        lost.store(true);if(a)InterlockedCompareExchange(&a->error,1,0);return false;
    }
public:
    Trace()=default;
    Trace(const Trace&)=delete;
    ~Trace(){SecureZeroMemory(key,32);}
    bool bind(void* view,const BYTE expected[32],char part) noexcept {
        if(a||!view||part<'B'||part>'D')return false;
        a=reinterpret_cast<Area*>(static_cast<BYTE*>(view)+Base);
        stage=static_cast<DWORD>(part);writer=GetCurrentProcessId();
        if(read(&a->issued)||read(&a->answer)||read(&a->error)||read(&a->limit)||
           a->stage!=stage||a->observer!=writer||!nonzero(a->secret)||memcmp(expected,a->scope,32))return fail();
        memcpy(scope,expected,32);memcpy(key,a->secret,32);SecureZeroMemory(a->secret,32);
        return true;
    }
    bool healthy() const noexcept {return a&&!lost.load()&&!read(&a->error);}
    void erase() noexcept {SecureZeroMemory(key,32);}
    bool put(Type t,unsigned role,std::initializer_list<Slice> parts) noexcept {
        if(!healthy()||busy.test_and_set())return fail();
        struct Unlock { std::atomic_flag& b; ~Unlock(){b.clear();} } unlock{busy};
        LARGE_INTEGER q{};
        if(!QueryPerformanceCounter(&q)||q.QuadPart<=0||sequence>=Frames||role>6||!nonzero(key))return fail();
        DWORD n=0;
        for(auto x:parts){
            if((x.n&&!x.p)||x.n>524288u-n)return fail();
            n+=static_cast<DWORD>(x.n);
        }
        if(!n||used>Capacity-128u-n)return fail();
        Packet h{n,sequence+1,static_cast<DWORD>(t),role,stage,writer,static_cast<ULONGLONG>(q.QuadPart),{},{}};
        memcpy(h.scope,scope,32);memcpy(h.prior,previous,32);
        BYTE* b=reinterpret_cast<BYTE*>(a)+Header+used;
        memcpy(b,&h,sizeof(h));BYTE* cursor=b+sizeof(h);
        for(auto x:parts)if(x.n){memcpy(cursor,x.p,x.n);cursor+=x.n;}
        BYTE tag[32]{};
        if(BCryptHash(BCRYPT_HMAC_SHA256_ALG_HANDLE,key,32,b,96+n,tag,32)<0)return fail();
        memcpy(cursor,tag,32);memcpy(previous,tag,32);
        used+=128+n;++sequence;
        InterlockedExchange(&a->limit,static_cast<LONG>(used));
        InterlockedExchange(&a->issued,static_cast<LONG>(sequence));
        return healthy();
    }
    // Success replies are written only after the independent verifier retained
    // the source records. Failure snapshot identifiers were reserved in advance.
    bool response(bool last,ULONGLONG end,BYTE* id,BYTE* token=nullptr) noexcept {
        const LONG wanted=last?2:1;
        while(healthy()&&GetTickCount64()<end){
            LONG v=read(&a->answer);
            if(v==wanted){
                memcpy(id,last?a->inventory:a->capture,32);
                if(!last){if(!token)return fail();memcpy(token,a->stream,32);}
                return nonzero(id)&&(last||nonzero(token))&&healthy()&&GetTickCount64()<end;
            }
            if(v!=wanted-1)return fail();
            Sleep(1);
        }
        return fail();
    }
    bool adverseId(unsigned i,BYTE* out) noexcept {
        if(!healthy()||i>=128||!nonzero(a->adverse[i]))return false;
        memcpy(out,a->adverse[i],32);return true;
    }
    bool list(unsigned i,unsigned pass,bool second,const HMODULE* items,DWORD bytes) noexcept {
        DWORD v[]={pass,second?1u:0u,bytes};
        return bytes&&bytes<=512u*sizeof(HMODULE)&&bytes%sizeof(HMODULE)==0&&
            put(Modules,i,{fixed(v),{items,bytes}});
    }
    bool path(unsigned i,unsigned pass,int k,HMODULE module,const wchar_t* p,int pin,
              const wchar_t* finalPath,const FILE_ID_INFO* id) noexcept {
        if(!p||(pin>=0&&(!id||!finalPath))||(pin<0&&(finalPath||id)))return false;
        const size_t n=wcsnlen_s(p,32768),m=finalPath?wcsnlen_s(finalPath,32768):0;
        if(!n||n==32768||m==32768)return false;
        const DWORD v[]={pass,(DWORD)k,(DWORD)pin,(DWORD)n,(DWORD)m};
        return put(ModulePath,i,{fixed(v),fixed(module),{p,2*n},{finalPath,2*m},{id,id?sizeof(*id):0}});
    }
    template<class Child,class Raw>
    bool store(const Child& c,const Raw& raw) noexcept {
        const ULONGLONG values[]={raw.pid,raw.ppid,raw.birth,raw.parentBirth,(ULONGLONG)c.created,
            (ULONGLONG)c.until,(ULONGLONG)raw.begin,(ULONGLONG)raw.end,raw.mask,c.count};
        return c.index==raw.index&&c.pid==raw.pid&&c.birth==raw.birth&&put(Captured,c.index,{fixed(values)});
    }
    // DReceiver.cpp calls these at actual boundaries. Its helper stays with
    // the original Watch and must pass resolveOriginal before saveExit.
    bool saveSelection(const BYTE (&b)[88]) noexcept {return stage=='D'&&put(Selection,2,{fixed(b)});}
    bool saveExit(const ULONGLONG (&b)[11]) noexcept {return stage=='D'&&put(HelperExit,4,{fixed(b)});}
    bool saveLocked(const BYTE (&h)[104],const BYTE* bytes,DWORD n) noexcept {
        return stage=='D'&&n&&n<=262144&&put(Drained,1,{fixed(h),{bytes,n}});
    }
};
}
