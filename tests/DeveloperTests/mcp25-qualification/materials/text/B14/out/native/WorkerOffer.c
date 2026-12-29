#define _WIN32_WINNT 0x0A00
#include "OfferIO.h"
#include <string.h>
/* Private wrapper. Only the fixture's borrowed handles cross this wire. */
static OfferIO offer;
int offer_worker_b(HANDLE process,HANDLE job,DWORD pid){
    wchar_t name[96];
    LARGE_INTEGER stamp={0};
    if(!offer_name(GetCurrentProcess(),name))return 0;
    offer.pipe=CreateFileW(name,GENERIC_READ|GENERIC_WRITE,0,NULL,OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED|SECURITY_SQOS_PRESENT|SECURITY_ANONYMOUS,NULL);
    if(offer.pipe==INVALID_HANDLE_VALUE)return 0;
    /* Only bootstrap reads the observer's pre-existing absolute budget. */
    offer.until=GetTickCount64()+50000;
    int ok=offer_io(&offer,1,&offer.ack,8)&&offer.ack<=offer.until&&offer.ack>GetTickCount64();
    if(ok){
        offer.until=offer.ack;
        ok=QueryPerformanceCounter(&stamp)!=0;
    }
    if(ok){
        offer.frame[0]=1;offer.frame[1]=0;offer.frame[2]=pid;
        offer.frame[3]=(uintptr_t)process;offer.frame[4]=(uintptr_t)job;
        offer.frame[5]=(uint64_t)stamp.QuadPart;
        ok=offer_io(&offer,2,offer.frame,sizeof(offer.frame))&&
           offer_io(&offer,1,&offer.ack,8)&&offer.ack==8;
    }
    if(!ok){(void)offer_retire(&offer);return 0;}
    return 1;
}
int after_worker06(unsigned kind,const DWORD* samples){
    LARGE_INTEGER stamp;
    if(!offer.pipe||offer.pipe==INVALID_HANDLE_VALUE||offer.retired||offer.failed||
       !QueryPerformanceCounter(&stamp)||stamp.QuadPart<=0)return 0;
    ZeroMemory(offer.frame,sizeof(offer.frame));
    offer.frame[0]=1;offer.frame[1]=kind;offer.frame[5]=(uint64_t)stamp.QuadPart;
    if(samples)memcpy(offer.frame+2,samples,6*sizeof(DWORD));
    return offer_io(&offer,2,offer.frame,sizeof(offer.frame))&&
        offer_io(&offer,1,&offer.ack,8)&&offer.ack==8u+kind;
}
int end_worker06(void){
    return offer.pipe&&offer.pipe!=INVALID_HANDLE_VALUE&&!offer.retired&&offer_retire(&offer);
}
