#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "RegisteredWalWindowsFile.inc"
/* Only file handles are real. The pager/VFS structures below are synthetic;
** no UDDL registered state is constructed or any SQLite database opened. */
typedef struct sqlite3_file { const int *pMethods; } sqlite3_file;
static const int winIoMethod=1;
static const int otherIoMethod=2;
#define WINFILE_RDONLY 0x02
typedef struct winShmNode {
  HANDLE hSharedShm;
  int bUseSharedLockHandle,isUnlocked,isReadonly;
} winShmNode;
typedef struct winShm { winShmNode *pShmNode; HANDLE hShm; int bReadonly; } winShm;
typedef struct winFile { const int *pMethod; HANDLE h; int ctrlFlags; winShm *pShm; } winFile;
typedef struct Pager { sqlite3_file *mainFile,*walFile; int wal; } Pager;
static int pagerUseWal(Pager *p){ return p->wal; }
static sqlite3_file *sqlite3PagerFile(Pager *p){ return p->mainFile; }
static sqlite3_file *sqlite3PagerJrnlFile(Pager *p){ return p->walFile; }
#include "RegisteredWalWindowsPager.inc"

static int pagerFacts(HANDLE mainHandle,HANDLE walHandle,HANDLE shmHandle){
  winShmNode node={shmHandle,0,0,0};
  winShm shm={&node,shmHandle,0};
  winFile mainFile={&winIoMethod,mainHandle,0,&shm};
  winFile walFile={&winIoMethod,walHandle,0,0};
  Pager pager={(sqlite3_file*)&mainFile,(sqlite3_file*)&walFile,1};
  UddlWinWalFileFacts set;
  if(!uddlWinObserveWriterPager(&pager,&set)) return 0;
  node.bUseSharedLockHandle=1;
  if(!uddlWinObserveWriterPager(&pager,&set)) return 0;
  node.bUseSharedLockHandle=0;
  shm.hShm=walHandle;
  if(uddlWinObserveWriterPager(&pager,&set)) return 0;
  shm.hShm=shmHandle;
  node.isReadonly=1;
  if(uddlWinObserveWriterPager(&pager,&set)) return 0;
  node.isReadonly=0;
  node.isUnlocked=1;
  if(uddlWinObserveWriterPager(&pager,&set)) return 0;
  node.isUnlocked=0;
  walFile.ctrlFlags=WINFILE_RDONLY;
  if(uddlWinObserveWriterPager(&pager,&set)) return 0;
  walFile.ctrlFlags=0;
  walFile.pMethod=&otherIoMethod;
  if(uddlWinObserveWriterPager(&pager,&set)) return 0;
  walFile.pMethod=&winIoMethod;
  pager.wal=0;
  if(uddlWinObserveWriterPager(&pager,&set)) return 0;
  return 1;
}

int wmain(int argc,wchar_t **argv){
  HANDLE a=INVALID_HANDLE_VALUE,b=INVALID_HANDLE_VALUE,c=INVALID_HANDLE_VALUE;
  HANDLE d=INVALID_HANDLE_VALUE;
  UddlWinFileFacts first,second,other;
  UddlWinWalFileFacts set,emptySet;
  LARGE_INTEGER zero={0},pos;
  DWORD n;
  int rc=1;
  const DWORD share=FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE;
  if(argc!=4) return 2;
  a=CreateFileW(argv[1],GENERIC_READ|GENERIC_WRITE,share,NULL,CREATE_NEW,
      FILE_ATTRIBUTE_NORMAL,NULL);
  if(a==INVALID_HANDLE_VALUE) goto done;
  if(!WriteFile(a,"wal",3,&n,NULL)||n!=3) goto done;
  b=CreateFileW(argv[1],GENERIC_READ,share,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
  if(b==INVALID_HANDLE_VALUE) goto done;
  c=CreateFileW(argv[2],GENERIC_READ|GENERIC_WRITE,share,NULL,CREATE_NEW,
      FILE_ATTRIBUTE_NORMAL,NULL);
  if(c==INVALID_HANDLE_VALUE) goto done;
  d=CreateFileW(argv[3],GENERIC_READ|GENERIC_WRITE,share,NULL,CREATE_NEW,
      FILE_ATTRIBUTE_NORMAL,NULL);
  if(d==INVALID_HANDLE_VALUE) goto done;
  if(!uddlWinObserveFile(a,&first)||!uddlWinObserveFile(b,&second)||
      !uddlWinObserveFile(c,&other)) goto done;
  if(first.length!=3||second.length!=3||other.length!=0||
      first.links!=1||second.links!=1||other.links!=1||
      first.directory||second.directory||other.directory) goto done;
  if(!uddlWinSameObject(&first,&second)||uddlWinSameObject(&first,&other)) goto done;
  if(!SetFilePointerEx(a,zero,&pos,FILE_CURRENT)||pos.QuadPart!=3) goto done;
  if(uddlWinObserveFile(INVALID_HANDLE_VALUE,&other)) goto done;
  if(!uddlWinObserveWalFiles(a,c,d,&set) || set.mainFile.length!=3 ||
      set.walFile.length!=0 || set.shmFile.length!=0) goto done;
  ZeroMemory(&emptySet,sizeof(emptySet));
  if(uddlWinObserveWalFiles(a,b,d,&set) ||
      memcmp(&set,&emptySet,sizeof(set))!=0) goto done;
  if(uddlWinObserveWalFiles(a,c,INVALID_HANDLE_VALUE,&set) ||
      memcmp(&set,&emptySet,sizeof(set))!=0) goto done;
  if(!pagerFacts(a,c,d)) goto done;
  puts("PASS synthetic pager observation, distinct mapping/locking facts, read-only/unlocked/wrong-method refusal.");
  puts("PASS same/distinct file identities, size/link facts, unchanged offset, invalid handle failure, distinct WAL set, duplicate and missing-handle refusal.");
  rc=0;
done:
  /* Delete only exact paths for which CREATE_NEW succeeded in this run. */
  if(b!=INVALID_HANDLE_VALUE) CloseHandle(b);
  if(d!=INVALID_HANDLE_VALUE){ CloseHandle(d); if(!DeleteFileW(argv[3])) rc=1; }
  if(c!=INVALID_HANDLE_VALUE){ CloseHandle(c); if(!DeleteFileW(argv[2])) rc=1; }
  if(a!=INVALID_HANDLE_VALUE){ CloseHandle(a); if(!DeleteFileW(argv[1])) rc=1; }
  return rc;
}
