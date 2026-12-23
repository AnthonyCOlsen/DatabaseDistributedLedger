/* Private Win32 stage only. No capability is granted by the trace.
** The admitted caller keeps these records alive through final cleanup. */
#if !defined(UDDL_WIN_OWNER_COMPONENT) || !defined(UDDL_WIN_SHM_COMPONENT_CHECK)
# error "Requires the matching private stage and SHM observers"
#endif
typedef struct UddlStageFiles UddlStageFiles;
typedef struct UddlMainTrace {
  winFile *slot;
  HANDLE handle;
  int opened,closed,uncertain;
  UddlStageFiles *files;
#ifdef UDDL_WIN_ISSUED_STAGE_COMPONENT
  sqlite3 *opening;
  const char *filename,*packed,*removing;
  sqlite3_file *dispatch;
  int openFlags,fromSweep,drained;
#endif
} UddlMainTrace;
static __declspec(thread) UddlMainTrace *uddlMainTrace;
static int uddlStageRefuse(void);
static int uddlStageOpenPlan(sqlite3_vfs*,const char*,int,DWORD*);
static int uddlStageAccess(sqlite3_vfs*,const char*);
static int uddlRecordMainOpen(winFile*,int);
static void uddlRecordMainClose(winFile*,int);
static int uddlStageAcquireShm(winFile*,winShmNode**);
#ifdef UDDL_WIN_REGISTERED_WAL
static DWORD uddlWriterShmDisposition(int);
#endif
static int uddlStageShmPlan(const char*,int,int);
static int uddlStageShmOpened(HANDLE,int);
static void uddlStageRefusedClose(HANDLE,int);
static void uddlStageRefusedDelete(void);
#ifdef UDDL_WIN_ISSUED_STAGE_COMPONENT
static int uddlRemoveIssued(sqlite3_vfs*,const char*,int);
#endif
