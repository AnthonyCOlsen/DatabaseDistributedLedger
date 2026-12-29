// #error UNBOUND_STAGE_B_REQUIRES_REAL_ENDPOINT_AND_VERIFIER
#define _WIN32_WINNT 0x0A00
#include "BLink.h"
#include "OfferReceiver.cpp" // StageB03 Binding.cpp and Observer03 once
#include <cwchar>

// Supplied by the supervised pump translation bundle. No fixture fallback.
// Return only after all callbacks, transfer readers and the watchdog have joined.
// 0 = proposed, 86 = verified complete adverse retirement, everything else unresolved.
extern int supervise_bound_b(BLink&) noexcept;
extern int retained_health_b(void);
extern bool detach_allowed_b() noexcept;
static bool number_b(const wchar_t* text,unsigned radix,ULONGLONG& value){
    value=0;
    if(!text||!*text||*text==L'0')return false;
    for(;*text;++text){
        unsigned digit=*text>=L'0'&&*text<=L'9'?(unsigned)(*text-L'0'):
                       *text>=L'A'&&*text<=L'F'?(unsigned)(*text-L'A')+10u:16u;
        if(digit>=radix||value>(UINT64_MAX-digit)/radix)return false;
        value=value*radix+digit;
    }
    return true;
}
int wmain(int argc,wchar_t** argv){
    ULONGLONG map=0,parent=0,pid=0,until=0,cleanup=0;
    BYTE scope[32]{};
    if(argc!=7||!number_b(argv[1],16,map)||!number_b(argv[2],16,parent)||
       map==parent||map>MAXDWORD||parent>MAXDWORD||
       !number_b(argv[3],10,pid)||pid>MAXDWORD||wcslen(argv[4])!=64||
       !number_b(argv[5],10,until)||!number_b(argv[6],10,cleanup)||until>=cleanup)return 87;
    for(unsigned i=0;i<64;++i){
        const wchar_t* alphabet=L"0123456789ABCDEF";
        const wchar_t* digit=wcschr(alphabet,argv[4][i]);
        if(!digit)return 87;
        scope[i/2]=(BYTE)(scope[i/2]*16+(digit-alphabet));
    }
    static BLink link{};
    int status=87;
    if(b_attach(&link,reinterpret_cast<HANDLE>(map),reinterpret_cast<HANDLE>(parent),
                (DWORD)pid,scope,until,cleanup)&&b_granted(&link)){
        const int rc=supervise_bound_b(link);
        if(rc==0&&b_reply(&link,retained_health_b))status=0;
        if(rc==86&&b_read(&link.p->gate)>0&&GetTickCount64()<cleanup){
            LONG n=b_read(&link.p->snapshots);
            if(n>0&&n<=128&&link.p->adverse[n-1].terminal==1)status=86;
        }
    }
    if(status!=0)b_fail(&link,0x42001);
    if(!detach_allowed_b())return 87; // unresolved, leave mapping in process custody
    return b_detach(&link)?status:87;
}

#include "bound.inc"

#include "Site01.inc"

#include "Measured05.inc"
