/* Private one-process initializer observation. No calls to Invoke or SQL. */
#include <stddef.h>
typedef int (__stdcall *Loader)(const wchar_t*,const wchar_t*,const wchar_t*,
                                const wchar_t*,void*,void**);
typedef void *(__cdecl *Report)(const void*,int);
static int observe(Loader,const wchar_t*,const wchar_t*,const wchar_t*,
                   const wchar_t*,void*,void**);
static void *report(Report,const void*,int);
#define loadAssembly(...) observe(loadAssembly,__VA_ARGS__)
#define role(...) report(role,__VA_ARGS__)
#include "sqlite3.c"
#undef role
#undef loadAssembly
#include <stdio.h>

enum { GOOD, ORDINARY, MISSING, BAD_ID, CROSSED };
static int mode, calls, reports, bad, invokeRc, roleRc, diagRc;
static void *entry, *probe, *reported, *returned;
static wchar_t expected[32768];

static int observe(Loader fn,const wchar_t *path,const wchar_t *type,
                   const wchar_t *method,const wchar_t *delegateType,void *reserved,void **out){
  int rc;
  ++calls;
  if( calls>3 || wcscmp(path,expected) ||
      wcscmp(type,L"UserDimensions.Ledger.MutationNativeBridge, UserDimensions.Ledger") ||
      wcscmp(method,calls==1?L"Invoke":calls==2?L"EmbeddedReadRoleV1":L"EmitDiagnostic") ||
      delegateType!=(const wchar_t*)-1 || reserved ){
    bad=1;
    return -1;
  }
  rc=fn(path,type,method,delegateType,reserved,out);
  if( calls==1 ){ invokeRc=rc; entry=*out; }
  if( calls==2 ){ roleRc=rc; probe=*out; }
  if( calls==3 ) diagRc=rc;
  return rc;
}

static void *report(Report fn,const void *pin,int size){
  unsigned char copy[16];
  reports++;
  if( (void*)fn!=probe || !probe || probe==entry || size!=16 ||
      memcmp(pin,uddlMcpMvid,16) ){ bad=1; return 0; }
  memcpy(copy,pin,16);
  if( mode==BAD_ID ) copy[0]^=1;
  reported=fn(copy,16);
  /* Only this synthetic negative substitutes a different non-null address. */
  returned=mode==CROSSED ? probe : reported;
  return returned;
}

static int moduleAt(HMODULE mod,const wchar_t *path){
  wchar_t got[32768];
  DWORD n=mod ? GetModuleFileNameW(mod,got,32768) : 0;
  return n && n<32768 && !_wcsicmp(got,path);
}
static int entered;
static BOOL CALLBACK countOnce(PINIT_ONCE once,PVOID arg,PVOID *ctx){
  entered++;
  return uddlInitializeHost(once,arg,ctx);
}

int wmain(int argc,wchar_t **argv){
  int i, before=0;
  wchar_t host[32768];
  if( argc!=4 || wcscmp(argv[1],L"reviewed-initializer-only") ||
      wcslen(argv[2])!=1 || argv[2][0]<'0' || argv[2][0]>'4' ) return 2;
  mode=argv[2][0]-'0';
  if( !uddlHostPath(expected,argv[3],L"UserDimensions.Ledger.dll") ||
      !uddlHostPath(host,argv[3],L"nethost.dll") ) return 3;
  for(i=0;i<2;i++){
    if( !InitOnceExecuteOnce(&uddlHostOnce,countOnce,0,0) ) return 4;
    printf("mode=%d pass=%d entered=%d loads=%d reports=%d result=%d invokeRc=%d roleRc=%d diagRc=%d entry=%p probe=%p reported=%p returned=%p retained=%p\n",
           mode,i,entered,calls,reports,uddlHostResult,invokeRc,roleRc,diagRc,
           entry,probe,reported,returned,(void*)uddlManagedInvoke);
    fflush(stdout);
    if( bad || entered!=1 || (i && before!=calls) ) return 5;
    before=calls;
    if( !moduleAt(uddlNetHostModule,host) ||
        !moduleAt(uddlHostFxrModule,L"C:\\Program Files\\dotnet\\host\\fxr\\11.0.1\\hostfxr.dll") ||
        !moduleAt(GetModuleHandleW(L"coreclr.dll"),L"C:\\Program Files\\dotnet\\shared\\Microsoft.NETCore.App\\10.0.16\\coreclr.dll") ||
        !moduleAt(GetModuleHandleW(L"hostpolicy.dll"),L"C:\\Program Files\\dotnet\\shared\\Microsoft.NETCore.App\\10.0.16\\hostpolicy.dll") ) return 6;
    if( mode==GOOD ){
      if( uddlHostResult!=SQLITE_OK || calls!=3 || diagRc || !uddlManagedLog ||
          !entry || (void*)uddlManagedInvoke!=entry || returned!=entry ) return 7;
    }else if( uddlHostResult!=SQLITE_CANTOPEN || uddlManagedInvoke || uddlManagedLog ) return 8;
    if( mode==MISSING ){
      if( calls!=1 || invokeRc>=0 || entry || reports ) return 9;
      continue;
    }
    if( invokeRc || !entry ) return 10;
    if( mode==ORDINARY ){
      if( calls!=2 || roleRc>=0 || probe || reports ) return 11;
      continue;
    }
    if( roleRc || !probe || reports!=1 || (mode!=GOOD && calls!=2) ) return 12;
    if( mode==BAD_ID ? (reported!=0 || returned!=0) : reported!=entry ) return 13;
    if( mode==CROSSED && (!returned || returned==entry) ) return 14;
  }
  puts("PASS INITIALIZER ONLY");
  return 0;
}

