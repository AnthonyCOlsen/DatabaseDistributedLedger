// Private x64 test adapter, inside the pre-existing external custodian.
// No discovery by PID, launch, authority, job control, or ownership transfer.
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <psapi.h>
#include <cstring>
#include <cwchar>
static_assert(sizeof(void*)==8);
namespace observer02 {
using Tick=LONGLONG;
struct Pin { HANDLE held; const wchar_t *finalPath; FILE_ID_INFO id; };
struct Child {
 HANDLE process, parent, outer, inner; // borrowed through retirement
 DWORD pid, ppid; ULONGLONG birth, parentBirth;
 Tick created, until;
 unsigned index, count;
 const Pin *pins; // image first, then required native DLLs only
};
struct Raw { Tick begin,end; DWORD pid,ppid; ULONGLONG birth,parentBirth; unsigned index,mask; };
struct Custody {
 // All methods fail closed. Exact role mapping, plan and job IDs prebound.
 virtual bool subscribeBeforeCreation()=0;
 virtual bool healthyNoLoss()=0;
 virtual bool originalCreatorAndJobEvent(const Child&)=0;
 virtual bool beforeOutputEof(unsigned)=0;
 virtual bool lockedSourcesAndEntry(const Child&)=0;
 // Synchronously deep-copy into the authenticated role bundle before returning.
 // Retain both API byte lengths and ordered addresses, every observed path,
 // pin match (0=image, -1=unmatched), canonical path and actual locked file ID.
 virtual bool listRecord(unsigned,unsigned,bool,const HMODULE*,DWORD)=0;
 virtual bool pathRecord(unsigned,unsigned,int,HMODULE,const wchar_t*,int,const wchar_t*,const FILE_ID_INFO*)=0;
 // Independent timer already armed. Verify original absolute stage and role expiry.
 virtual bool elapsedWatchdogHealthy(Tick)=0;
 virtual bool retain(const Child&,const Raw&)=0;
 virtual void poison()=0;
};
static Tick now(){LARGE_INTEGER q{};return QueryPerformanceCounter(&q)?q.QuadPart:0;}
static bool live(HANDLE p,DWORD pid,ULONGLONG birth){
 FILETIME f{},e{},k{},u{}; USHORT process=1,machine=0;
 return pid && birth && GetProcessId(p)==pid && WaitForSingleObject(p,0)==WAIT_TIMEOUT
  && GetProcessTimes(p,&f,&e,&k,&u) && (((ULONGLONG)f.dwHighDateTime<<32)|f.dwLowDateTime)==birth
  && IsWow64Process2(p,&process,&machine) && !process && machine==IMAGE_FILE_MACHINE_AMD64;
}
static bool inJob(HANDLE p,HANDLE j){
 BOOL yes=FALSE;return j && IsProcessInJob(p,j,&yes) && yes;
}
static bool outside(HANDLE p,HANDLE job){
 BOOL yes=TRUE;return job && IsProcessInJob(p,job,&yes) && !yes;
}
static bool same(const Pin& p,const wchar_t *loaded,Custody& sink,unsigned role,unsigned pass,int ordinal,HMODULE base,int pin){
 FILE_ID_INFO id{}; const FILE_ID_128 zero{}; wchar_t finalName[32768];
 DWORD n=GetFinalPathNameByHandleW(p.held,finalName,32768,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
 return n>4 && n<32768 && !wcsncmp(finalName,L"\\\\?\\",4)
  && !wcscmp(finalName+4,p.finalPath) && !wcscmp(loaded,p.finalPath)
  && GetFileInformationByHandleEx(p.held,FileIdInfo,&id,sizeof(id))
  && id.VolumeSerialNumber && memcmp(&id.FileId,&zero,sizeof(zero))!=0 && !memcmp(&id,&p.id,sizeof(id))
  && sink.pathRecord(role,pass,ordinal,base,loaded,pin,finalName,&id);
}
static const wchar_t *leaf(const wchar_t *p){auto s=wcsrchr(p,L'\\');return s?s+1:p;}
static bool equalName(const wchar_t *a,const wchar_t *b){
 return CompareStringOrdinal(a,-1,b,-1,TRUE)==CSTR_EQUAL;
}
struct Watch final {
 Custody& source;
 char stage=0;
 Tick armed=0,deadline=0;
 bool used=false,failed=false;
 unsigned accepted=0;
 unsigned remaining=16u*1024u*1024u;
 bool charge(unsigned bytes){if(bytes>remaining)return false;remaining-=bytes;return true;}
 HANDLE wrapper=nullptr,outer=nullptr,inner=nullptr;
 Tick retained=0;
 explicit Watch(Custody& s):source(s){}
 Watch(const Watch&)=delete;
 bool fail(){failed=true;source.poison();return false;}
 // Serialized by custodian; this readiness is additional to HQ05's timer.
 bool arm(char part,Tick end){
  if(used||failed)return fail();
  used=true; deadline=end;
  if(part!='B'&&part!='C'&&part!='D')return fail();
  stage=part;
  if(!source.elapsedWatchdogHealthy(deadline)||!source.subscribeBeforeCreation()||!source.healthyNoLoss())return fail();
  armed=now();return (armed>0 && armed<deadline)||fail();
 }
 bool fresh(const Child& c){
  Tick q=now();
  return !failed && armed>0 && armed<c.created && c.created<q && q<c.until && c.until<=deadline
   && source.elapsedWatchdogHealthy(c.until) && source.healthyNoLoss() // D helper streams are private. Join actual capture retention
   // strictly before the callback at verification. Never report fake EOF.
   && ((stage=='D' && c.index==4) || source.beforeOutputEof(c.index))
   && c.pid!=c.ppid && c.birth>=c.parentBirth && live(c.process,c.pid,c.birth)
   && live(c.parent,c.ppid,c.parentBirth) && inJob(c.process,c.outer)
   && (!c.index || (CompareObjectHandles(outer,c.outer) && CompareObjectHandles(inner,c.inner)
       && WaitForSingleObject(wrapper,0)==WAIT_TIMEOUT && inJob(wrapper,outer)
       && outside(wrapper,inner) && inJob(c.process,c.inner) && inJob(c.parent,c.outer)));
 }
 // For only the custodian's admitted child. Missing modules may still be
 // loading. API failure, ambiguity, late evidence or instability is terminal.
 bool capture(const Child& c){
  // B wrapper, worker, refusal helper, three probes. C/D wrapper,
  // supervisor, owner, writer, and only D has a hosted helper.
  const unsigned counts[3][6]={{1,4,1,5,5,5},{1,4,4,6,0,0},{1,4,4,6,6,0}};
  if(failed || !armed || c.index>=6 || accepted!=((1u<<c.index)-1))return fail();
  if(!c.index){wrapper=c.process;outer=c.outer;}
  if(c.index==1)inner=c.inner;
  if(!outer || (c.index && !inner) || c.count!=counts[stage-'B'][c.index] || (accepted&(1u<<c.index)) || !c.pins || !c.count || c.count>6 ||
     !fresh(c) || !source.originalCreatorAndJobEvent(c))return fail();
  const Tick cutoff=c.until;
  const Tick start=now();
  if(start<=retained || start<=c.created)return fail();
  for(unsigned pass=0;pass<128;pass++){
   Raw r{start,0,c.pid,c.ppid,c.birth,c.parentBirth,c.index,0};
   if(c.until!=cutoff || r.begin<=c.created || !fresh(c))return fail();
   wchar_t path[32768]; DWORD len=32768;
   if(!QueryFullProcessImageNameW(c.process,0,path,&len)||!len||len>=32768||!charge(128+4*len)
      ||!same(c.pins[0],path,source,c.index,pass,-1,nullptr,0))return fail();
   r.mask=1;
   if(c.count>1){
    HMODULE list[512],again[512]; DWORD bytes=0,other=0;
    if(!EnumProcessModulesEx(c.process,list,sizeof(list),&bytes,LIST_MODULES_64BIT)
       || !bytes || bytes>sizeof(list) || bytes%sizeof(HMODULE) || !charge(64+2*bytes) || !source.listRecord(c.index,pass,false,list,bytes))return fail();
    for(unsigned i=0;i<bytes/sizeof(HMODULE);i++){
     if(!fresh(c))return fail();
     DWORD n=GetModuleFileNameExW(c.process,list[i],path,32768);
     if(!n||n>=32768||!list[i]||!charge(128+4*n))return fail();
     for(unsigned k=0;k<i;k++)if(list[k]==list[i])return fail();
     if(!i){
      if(!same(c.pins[0],path,source,c.index,pass,0,list[0],0))return fail();
      continue;
     }
     const auto name=leaf(path);
     bool known=false;
     for(unsigned j=1;j<c.count;j++)if(equalName(name,leaf(c.pins[j].finalPath))){
      if((r.mask&(1u<<j))||!same(c.pins[j],path,source,c.index,pass,i,list[i],j))return fail();
      r.mask|=1u<<j;known=true;
     }
     if(!known && !source.pathRecord(c.index,pass,i,list[i],path,-1,nullptr,nullptr))return fail();
     if(!known && (equalName(name,L"hostfxr.dll")||equalName(name,L"coreclr.dll")||
        equalName(name,L"hostpolicy.dll")||equalName(name,L"nethost.dll")||
        equalName(name,L"sqlite3.dll")))return fail();
    }
    if(!EnumProcessModulesEx(c.process,again,sizeof(again),&other,LIST_MODULES_64BIT)
       || other>sizeof(again) || !source.listRecord(c.index,pass,true,again,other) || other!=bytes || memcmp(list,again,bytes))return fail();
   }
   if(!fresh(c))return fail();
   if(r.mask!=((1u<<c.count)-1)){Sleep(1);continue;}
   if(!source.lockedSourcesAndEntry(c)||!fresh(c))return fail();
   r.end=now();
   if(r.end<r.begin||r.end>=c.until||!source.retain(c,r)||!fresh(c))return fail();
   const Tick done=now();
   if(done<r.end||done>=cutoff||c.until!=cutoff||!source.elapsedWatchdogHealthy(c.until))return fail();
   retained=done;
   accepted|=1u<<c.index;
   return true;
  }
  return fail();
 }
 Tick lastRetained() const noexcept {return retained;}
 bool complete(){
  const unsigned want=stage=='B'?63u:stage=='C'?15u:31u;
  const bool healthy=source.healthyNoLoss() && source.elapsedWatchdogHealthy(deadline);
  const Tick q=now();
  if(!armed||failed||accepted!=want||!healthy||q<=armed||q>=deadline)return fail();
  armed=0;return true;
 }
};
}


