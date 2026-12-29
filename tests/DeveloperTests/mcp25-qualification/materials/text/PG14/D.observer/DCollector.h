#pragma once
#include "Evidence.h"
// Include after QA A DReceiver.cpp. One original Watch and one Trace bound
// to D. No competing read or second observer. The original process creator
// record must be observed independently before this callback is attempted.
namespace stage_d {
struct DCollector final {
    evidence01::Trace& trace;
    const Child& north;
    Watch& watch;
    const Child& original; // retained native creator event and immutable pins
    bool saveSelection(const BYTE (&src)[88]) noexcept {return trace.saveSelection(src);}
    bool resolveOriginal(HANDLE h,DWORD id,Child& result) noexcept {
        if(!h||!original.process||watch.stage!='D'||watch.failed||watch.accepted!=15u||
           original.index!=4||original.count!=6||!original.pins||
           id!=original.pid||!CompareObjectHandles(h,original.process)||
           !live(h,id,original.birth)||!live(north.process,north.pid,north.birth)||
           north.index!=2||original.ppid!=north.pid||original.parentBirth!=north.birth||
           original.parent!=north.process||!CompareObjectHandles(original.inner,watch.inner)||
           !CompareObjectHandles(original.outer,watch.outer)||!inJob(h,watch.inner)||!inJob(h,watch.outer)||
           original.created<=watch.armed||original.created>=now()||now()>=original.until||
           original.until>watch.deadline||!watch.source.elapsedWatchdogHealthy(original.until))return false;
        result=original;result.process=h;return true;
    }
    bool saveExit(const ULONGLONG (&src)[11]) noexcept {
        return src[Capture::Pid]==original.pid&&src[Capture::Birth]==original.birth&&
           src[Capture::Retained]==static_cast<ULONGLONG>(watch.lastRetained())&&
           src[Capture::ExitCode]==0&&trace.saveExit(src);
    }
    bool saveLocked(const BYTE (&head)[104],const BYTE* data,DWORD n) noexcept {
        return trace.saveLocked(head,data,n);
    }
};
}
