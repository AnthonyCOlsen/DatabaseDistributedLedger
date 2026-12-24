#if !defined(UDDL_REPLAY_TEST) || !defined(UDDL_WIN_REGISTERED_WAL)
#error Foreground replay observer requires the private registered test build
#endif
// Keep the proof decoder and PID-filtered session byte-identical to ClrRundown.cpp.
// Test only. Read .NET 10 loader rundown from one already identified fixture PID.
// In-memory session only. Do not save traces, enumerate sessions or acquire privileges.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <objbase.h>
#include <cstdio>
#include <cwchar>
#include <cstring>
#include <string_view>

using View = std::wstring_view;
constexpr GUID Provider = {0xa669021c,0xc450,0x4609,{0xa0,0x35,0x5a,0xf5,0x9a,0xf4,0xdf,0x18}};
constexpr ULONGLONG LoaderStart = 0x8 | 0x40;
constexpr View Simple = L"UserDimensions.Ledger";
constexpr View Leaf = L"UserDimensions.Ledger.dll";

struct Proof {
    bool invalid{};
    unsigned begins{}, ends{}, assemblies{}, modules{};
    USHORT runtime{};
    ULONGLONG assembly{}, moduleAssembly{};
    constexpr void observe(USHORT instance) {
        if (!instance || (runtime && instance != runtime)) invalid = true;
        runtime = instance;
    }
    constexpr bool valid() const {
        return !invalid && runtime && begins == 1 && ends == 1 &&
            modules == 1 && assemblies == 1 && assembly && moduleAssembly == assembly;
    }
};
static_assert(Proof{false,1,1,1,1,2,7,7}.valid());
static_assert(!Proof{false,1,0,1,1,2,7,7}.valid());
static_assert(!Proof{false,1,1,1,2,2,7,7}.valid());
static_assert(!Proof{false,1,1,1,1,2,7,8}.valid());
static_assert(!Proof{false,1,1,0,1,2,7,7}.valid());
static_assert(!Proof{true,1,1,1,1,2,7,7}.valid());

// Manifest: dotnet/runtime v10.0.0 src/coreclr/vm/ClrEtwAll.man,
// Microsoft-Windows-DotNETRuntimeRundown, DCStartEnd, ModuleLoadUnloadRundown_V2
// and AssemblyLoadUnloadRundown_V1. Copy to aligned storage before decoding.
struct Record {
    const BYTE* bytes;
    size_t remaining;
    bool take(void* out, size_t n) {
        if (remaining < n) return false;
        if (out) std::memcpy(out, bytes, n);
        bytes += n;
        remaining -= n;
        return true;
    }
    bool string(wchar_t* buffer, size_t capacity) {
        wchar_t ch{};
        for (size_t i=0; i<capacity; ++i) {
            if (!take(&ch, sizeof(ch))) return false;
            if (buffer) buffer[i]=ch;
            if (!ch) return true;
        }
        return false;
    }
};

struct Observer {
    ULONG pid{};
    const wchar_t* expected{};
    Proof proof{};
    HANDLE complete{};
    TRACEHANDLE reader{INVALID_PROCESSTRACE_HANDLE};
    wchar_t text[32768]{};

    bool decode(const EVENT_RECORD& e) {
        const auto& h = e.EventHeader;
        if (!IsEqualGUID(h.ProviderId, Provider)) return true;
        if (h.ProcessId != pid || !e.UserData) return false;
        const auto& d = h.EventDescriptor;
        Record r{static_cast<const BYTE*>(e.UserData), e.UserDataLength};
        USHORT clr{};
        ULONGLONG id{};
        switch (d.Id) {
        case 147: // DCStartInit
        case 145: // DCStartComplete
            if (d.Version != 1 || !r.take(&clr,2) || r.remaining) return false;
            proof.observe(clr);
            if (d.Id == 147) ++proof.begins;
            else { ++proof.ends; SetEvent(complete); }
            break;
        case 155: // AssemblyDCStart
            if (d.Version != 1 || !r.take(&id,8) || !r.take(nullptr,20) ||
                !r.string(text,32768) || !r.take(&clr,2) || r.remaining) return false;
            if (View(text).substr(0,View(text).find(L',')) == Simple) {
                proof.observe(clr);
                ++proof.assemblies;
                proof.assembly=id;
            }
            break;
        case 153: { // ModuleDCStart
            if (d.Version != 2 || !r.take(nullptr,8) || !r.take(&id,8) || !r.take(nullptr,8) ||
                !r.string(text,32768) || !r.string(nullptr,32768) || !r.take(&clr,2)) return false;
            for (int i=0; i<2; ++i)
                if (!r.take(nullptr,20) || !r.string(nullptr,32768)) return false;
            if (r.remaining) return false;
            const auto path=View(text);
            const auto leaf=path.substr(path.find_last_of(L"\\/")+1);
            if (CompareStringOrdinal(leaf.data(),-1,Leaf.data(),-1,TRUE)==CSTR_EQUAL) {
                if (CompareStringOrdinal(text,-1,expected,-1,TRUE)!=CSTR_EQUAL) return false;
                proof.observe(clr);
                ++proof.modules;
                proof.moduleAssembly=id;
            }
            break;
        }
        }
        return true;
    }
};
static void WINAPI onEvent(EVENT_RECORD* e) {
    auto& o=*static_cast<Observer*>(e->UserContext);
    if (!o.decode(*e)) o.proof.invalid=true;
}
static DWORD WINAPI consume(void* context) {
    auto& o=*static_cast<Observer*>(context);
    return ProcessTrace(&o.reader,1,nullptr,nullptr);
}

static int capture(ULONG pid, const wchar_t* expected) {
    static Observer o;
    o.pid=pid;
    o.expected=expected;
    GUID unique{};
    wchar_t name[80]=L"UDDL-Fixture-";
    if (FAILED(CoCreateGuid(&unique)) || !StringFromGUID2(unique,name+13,60)) return 1;
    struct Session { EVENT_TRACE_PROPERTIES p; wchar_t names[2048]; } session{};
    auto& p=session.p;
    p.Wnode.BufferSize=sizeof(session);
    p.Wnode.Flags=WNODE_FLAG_TRACED_GUID;
    p.Wnode.ClientContext=1;
    p.LoggerNameOffset=sizeof(p);
    p.LogFileMode=EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_INDEPENDENT_SESSION_MODE;
    p.FlushTimer=1;
    p.BufferSize=64;
    TRACEHANDLE trace{};
    if (StartTraceW(&trace,name,&p)!=ERROR_SUCCESS) return 2;
    EVENT_TRACE_LOGFILEW log{};
    log.LoggerName=name;
    log.ProcessTraceMode=PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    log.EventRecordCallback=onEvent;
    log.Context=&o;
    o.complete=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    o.reader=OpenTraceW(&log);
    HANDLE worker=o.complete && o.reader!=INVALID_PROCESSTRACE_HANDLE
        ? CreateThread(nullptr,0,consume,&o,0,nullptr) : nullptr;
    bool complete=false;
    if (worker) {
        EVENT_FILTER_DESCRIPTOR filter{reinterpret_cast<ULONGLONG>(&pid),sizeof(pid),EVENT_FILTER_TYPE_PID};
        ENABLE_TRACE_PARAMETERS options{};
        options.Version=ENABLE_TRACE_PARAMETERS_VERSION_2;
        options.FilterDescCount=1;
        options.EnableFilterDesc=&filter;
        if (EnableTraceEx2(trace,&Provider,EVENT_CONTROL_CODE_ENABLE_PROVIDER,TRACE_LEVEL_INFORMATION,
                           LoaderStart,0,4000,&options)==ERROR_SUCCESS)
            complete=WaitForSingleObject(o.complete,6000)==WAIT_OBJECT_0;
    }
    // Always stop our exact handle, never by provider or by another session's name.
    ULONG stopped=ControlTraceW(trace,nullptr,&p,EVENT_TRACE_CONTROL_STOP);
    DWORD status=ERROR_INVALID_DATA;
    if (worker) {
        if (WaitForSingleObject(worker,5000)!=WAIT_OBJECT_0) {
            CloseTrace(o.reader);
            ExitProcess(3);
        }
        if (!GetExitCodeThread(worker,&status)) status=ERROR_INVALID_DATA;
        CloseHandle(worker);
    }
    if (o.complete) CloseHandle(o.complete);
    if (o.reader==INVALID_PROCESSTRACE_HANDLE || CloseTrace(o.reader)!=ERROR_SUCCESS ||
        stopped!=ERROR_SUCCESS || p.EventsLost || p.RealTimeBuffersLost || p.LogBuffersLost ||
        log.EventsLost || status!=ERROR_SUCCESS || !complete || !o.proof.valid()) return 4;
    return 0;
}


// Foreground-only entry. Independent from the installed SCM test release.
// B04 retains and verifies the same image, account and PID around collection.
static bool in_scope(const wchar_t* name, View expected) {
    wchar_t buffer[128]{};
    const DWORD n = GetEnvironmentVariableW(name,buffer,128);
    return n && n < 128 && View(buffer,n) == expected;
}

int wmain(int argc, wchar_t** argv) {
    if (argc != 4 || !in_scope(L"UDDL_REPLAY_RESERVATION",L"REVIEWED_DISPOSABLE_ONCE") ||
        !in_scope(L"GITHUB_REPOSITORY",L"AnthonyCOlsen/DatabaseDistributedLedger") ||
        !in_scope(L"RUNNER_ENVIRONMENT",L"github-hosted") ||
        !in_scope(L"GITHUB_EVENT_NAME",L"workflow_dispatch") ||
        !in_scope(L"GITHUB_RUN_ATTEMPT",L"1") ||
        GetEnvironmentVariableW(L"UDDL_TEST_RELEASE",nullptr,0)) return 1;
    wchar_t* end=nullptr;
    const auto pid=std::wcstoul(argv[1],&end,10);
    if (!pid || !end || *end || pid==MAXDWORD || pid==GetCurrentProcessId()) return 1;
    const auto stamp=std::wcstoull(argv[2],&end,10);
    if (!stamp || !end || *end) return 1;
    const View path(argv[3]);
    if (path.size()<4 || path[1]!=L':' || path[2]!=L'\\' ||
        path.substr(path.find_last_of(L"\\/")+1)!=Leaf) return 1;
    HANDLE held=OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
    if (!held) return 1;
    FILETIME start{},stop{},kernel{},user{};
    ULARGE_INTEGER birth{};
    bool ok=GetProcessTimes(held,&start,&stop,&kernel,&user)!=0;
    birth.LowPart=start.dwLowDateTime;
    birth.HighPart=start.dwHighDateTime;
    ok=ok && birth.QuadPart+504911232000000000ULL==stamp &&
        WaitForSingleObject(held,0)==WAIT_TIMEOUT;
    const int rc=ok ? capture(pid,argv[3]) : 1;
    const bool alive=WaitForSingleObject(held,0)==WAIT_TIMEOUT;
    if (!CloseHandle(held) || !alive || rc!=0) return 1;
    std::puts("REPLAY_CLR_MATCH_NO_LOSS_STOPPED");
    return 0;
}
