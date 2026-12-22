/* Windows borrowed-handle metadata for the registered WAL port.
** The caller owns the handle and any required synchronization.
** This reports file facts only; it does not open files, confer authority,
** validate a namespace, establish admission or replace access checks.
** Independent of SQLite's file/SHM structures. */
#ifndef UDDL_REGISTERED_WAL_WINDOWS_FILE_INC
#define UDDL_REGISTERED_WAL_WINDOWS_FILE_INC

typedef struct UddlWinFileFacts UddlWinFileFacts;
struct UddlWinFileFacts {
  ULONGLONG volume;
  FILE_ID_128 id;
  LONGLONG length;
  DWORD links;
  DWORD attributes;
  BOOL directory;
  BOOL deletePending;
  DWORD reparseTag;
};

/* Do not create another handle or change the borrowed handle's file offset.
** A partial result is never returned. The caller must establish its own
** validated storage context and reject unsuitable objects. */
static BOOL uddlWinObserveFile(HANDLE h,UddlWinFileFacts *out){
  FILE_ID_INFO identity;
  FILE_STANDARD_INFO standard;
  FILE_ATTRIBUTE_TAG_INFO tag;
  UddlWinFileFacts facts;
  if( !out ) return FALSE;
  ZeroMemory(out,sizeof(*out));
  if( h==NULL || h==INVALID_HANDLE_VALUE || GetFileType(h)!=FILE_TYPE_DISK )
    return FALSE;
  if( !GetFileInformationByHandleEx(h,FileIdInfo,&identity,sizeof(identity)) ||
      !GetFileInformationByHandleEx(h,FileStandardInfo,&standard,sizeof(standard)) ||
      !GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag)) )
    return FALSE;
  ZeroMemory(&facts,sizeof(facts));
  facts.volume=identity.VolumeSerialNumber;
  facts.id=identity.FileId;
  facts.length=standard.EndOfFile.QuadPart;
  facts.links=standard.NumberOfLinks;
  facts.attributes=tag.FileAttributes;
  facts.directory=standard.Directory;
  facts.deletePending=standard.DeletePending;
  facts.reparseTag=tag.ReparseTag;
  *out=facts;
  return TRUE;
}
/* Same-object comparison is a storage fact, not proof of trust. */
static BOOL uddlWinSameObject(const UddlWinFileFacts *a,
                              const UddlWinFileFacts *b){
  return a->volume==b->volume &&
      memcmp(&a->id,&b->id,sizeof(a->id))==0;
}

static BOOL uddlWinWalFileFactsUsable(const UddlWinFileFacts *f){
  FILE_ID_128 zero;
  ZeroMemory(&zero,sizeof(zero));
  return f->volume!=0 && memcmp(&f->id,&zero,sizeof(zero))!=0 &&
      f->length>=0 && f->links==1 && !f->directory && !f->deletePending &&
      !(f->attributes & (FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT|
                          FILE_ATTRIBUTE_DEVICE)) && f->reparseTag==0;
}

typedef struct UddlWinWalFileFacts UddlWinWalFileFacts;
struct UddlWinWalFileFacts {
  UddlWinFileFacts mainFile, walFile, shmFile;
};

/* Check only same-volume, distinct regular-file facts for three held handles.
** No path is trusted or opened here. The verified namespace, service access,
** writer/reader role, durable evidence and serialized ownership must remain
** independently established before a caller can accept a registered file set.
** The caller retains all original synchronization and handle lifetimes. */
static BOOL uddlWinObserveWalFiles(HANDLE mainFile,HANDLE walFile,
                                    HANDLE shmFile,UddlWinWalFileFacts *out){
  UddlWinWalFileFacts facts;
  if( !out ) return FALSE;
  ZeroMemory(out,sizeof(*out));
  if( !uddlWinObserveFile(mainFile,&facts.mainFile) ||
      !uddlWinObserveFile(walFile,&facts.walFile) ||
      !uddlWinObserveFile(shmFile,&facts.shmFile) ||
      !uddlWinWalFileFactsUsable(&facts.mainFile) ||
      !uddlWinWalFileFactsUsable(&facts.walFile) ||
      !uddlWinWalFileFactsUsable(&facts.shmFile) ||
      facts.mainFile.volume!=facts.walFile.volume ||
      facts.mainFile.volume!=facts.shmFile.volume ||
      uddlWinSameObject(&facts.mainFile,&facts.walFile) ||
      uddlWinSameObject(&facts.mainFile,&facts.shmFile) ||
      uddlWinSameObject(&facts.walFile,&facts.shmFile) )
    return FALSE;
  *out=facts;
  return TRUE;
}

#endif
