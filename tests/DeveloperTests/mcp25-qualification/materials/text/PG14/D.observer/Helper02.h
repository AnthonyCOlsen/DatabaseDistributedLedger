#pragma once
// Include once after DReceiver.cpp. The trusted prearmed creator writer owns
// the sole publication. This slot borrows original common-ledger handles and
// locked pin storage through the end of the pump. It never opens a PID.
namespace stage_d {
class Helper02 final {
    Child held{};
    std::atomic_flag issued=ATOMIC_FLAG_INIT;
    std::atomic<bool> published{false};
    const Child& north;
    const Tick armed,until;
public:
    ReceivedD receiver;
    Helper02(ev::Trace& trace,const Child& owner,Watch& w)
        :north(owner),armed(w.armed),until(w.deadline),receiver(trace,north,w,held,published){}
    Helper02(const Helper02&)=delete;
    // Call when Process.4 is retained by the independent creation source,
    // never from the subsequent query offer or its HelperDuplicate.0.
    bool retain(const Child& original,HANDLE registeredProcess4) noexcept {
        if(issued.test_and_set()||!registeredProcess4||!original.process||
           original.process!=registeredProcess4||original.index!=4||original.count!=6||
           !original.pins||north.index!=2||original.parent!=north.process||
           original.parentBirth!=north.birth||original.ppid!=north.pid||
           !live(original.process,original.pid,original.birth)||!live(north.process,north.pid,north.birth)||
           !CompareObjectHandles(original.outer,north.outer)||!CompareObjectHandles(original.inner,north.inner)||
           !inJob(original.process,original.outer)||!inJob(original.process,original.inner)||
           armed<=0||original.created<=armed||original.created>=now()||original.until>until)return false;
        held=original;
        const Tick checked=now();
        if(checked<=held.created||checked>=held.until)return false;
        published.store(true,std::memory_order_release);
        return true;
    }
};
}
