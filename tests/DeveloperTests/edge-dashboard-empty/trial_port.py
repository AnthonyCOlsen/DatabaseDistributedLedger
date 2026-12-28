"""Host02 native boundary. Admission remains closed in the private draft."""
from dataclasses import dataclass
from typing import NamedTuple, Protocol


@dataclass(frozen=True)
class Admission:
    """Reviewed single fresh integrated job. No transferable prior instance."""
    merge: str
    run: int
    source: str
    pr: int


# Intentionally no accepted run, engine selection, executable or grant here.
QUALIFIED: Admission | None = None


class Resources(NamedTuple):
    """Owner-retained objects, never reconstructed from names, IDs or handle numbers."""
    process: object
    job: object
    dispatcher: object
    channel: object              # this exact NativePort, holding the live private pipe endpoints
    profile: object
    fixture: object              # synthetic host, CLI, output drains and file inventory
    watchdog: object             # independent outer deadline and forced-release journal


@dataclass(frozen=True)
class Blank:
    lifetime: object             # private one-use capability, never serialized
    owner: tuple                 # PID, birth, retained job and profile custody identities
    handles: Resources
    target: str
    sid: str
    loader: str
    retired: str
    tick: float
    ingress: int                 # absolute next byte in existing dispatcher, never reset
    last_id: int
    operation_end: int           # absolute native monotonic_ns
    cleanup_end: int
    host: dict                   # built package, empty registry and three actual CLI receipts


@dataclass(frozen=True)
class Cut:
    lifetime: object
    identifier: int
    watermark: int               # includes native unread suffix and partial frames
    sent_ns: int                 # monotonic sample immediately before sole write


@dataclass(frozen=True)
class Received:
    lifetime: object
    first: int                   # first byte, absolute
    end: int                     # exclusive byte end including NUL
    first_ns: int                # original producer arrival, never a dispatch stamp
    complete_ns: int
    message: dict                # strictly decoded and bounded by retained reader


@dataclass(frozen=True)
class End:
    lifetime: object
    offset: int
    ns: int                      # actual zero-byte read, after ACK


@dataclass(frozen=True)
class Custody:
    lifetime: object
    handles: Resources
    binding: tuple               # (host(pid,birth), ('127.0.0.1',8787,pid), Chrome owner)
    lost: bool


@dataclass(frozen=True)
class Snapshot:
    """Independent HTTP observation bracketed by the still-running CDP ingress ledger."""
    lifetime: object
    dispatcher: object
    begin_ns: int
    end_ns: int
    begin_offset: int           # absolute received octets, including partial records
    end_offset: int
    headers: object
    body: bytes


@dataclass(frozen=True)
class Witness:
    """Refers to exactly one private, original observation in the owner's journal."""
    name: str
    resource: object
    observed_ns: int
    record: object              # opaque owner record reference, never a truth flag


@dataclass(frozen=True)
class Settlement:
    lifetime: object
    shutdown: tuple              # two real (verb, host, exit_code, raw_stdout) CLI observations
    witnesses: tuple[Witness, ...]
    watchdog_record: object      # independent journal required even for ordinary settlement
    forced: bool | None          # unknown is never equivalent to normal


class NativePort(Protocol):
    """All calls bounded by their supplied absolute deadline, including joins and native entry.
    Any ambiguity raises, never retries.
    """

    def custody(self, until: int, closing: bool) -> Custody:
        """Verify retained references, process and endpoint ownership, and loss state.
        During intended close retain actual handles and original birth without requiring liveness."""
        ...

    def send(self, method: str, session: str | None, params: dict, until: int,
             *, exact_ingress: int | None) -> Cut:
        """Single atomic command on existing channel. Preserve byte, count and time budgets.
        Enforce exact_ingress BEFORE writing if supplied. Preserve all original race checks.
        No retry, extra reads, ID reset, implicit event drain or silent ingress race."""
        ...

    def receive(self, until: int, *, wait: bool) -> Received | End | None:
        """Deliver every frame once, with original span. None only for a nonblocking clean boundary.
        A partial frame, unread native suffix, overflow, timeout or error cannot produce None."""
        ...

    def verify_lifecycle(self, frame: Received, phase: str, cut: Cut, until: int,
                         *, during_capture: bool) -> None:
        """Validate all delivered Target/Inspector and auxiliary Page events against retained
        owner state, delivery phase, acquisition overlap, transition and byte watermarks.
        during_capture supplements delivery phase. It never authorizes a transition.
        Reject worker/foreign/unknown/ambiguous events. Never issue commands in this callback."""
        ...

    def inventory_params(self) -> dict:
        """The exact same-session discovery filter, unchanged for inventory."""
        ...

    def verify_sole(self, reply: dict, blank: Blank, url: str, until: int) -> None:
        """Apply the same qualified target/context, attachment and membership checks."""
        ...

    def snapshot(self, until: int) -> Snapshot:
        """One separately owned GET /snapshot on the bound loopback endpoint. Return headers, bytes.
        Sample both byte watermarks on the same continuously timestamped acquisition ledger.
        No stop, reset, overrun, re-stamping or reads by a second consumer. Fail on unknown
        coverage. Never route this request through the page."""
        ...


class NativeSupervisor(Protocol):
    """Authority belongs to the retained native owner, not the observation consumer.
    Enforce deadlines outside this interpreter, including entry, claim, send, snapshot,
    verification and cleanup. Forced retirement, loss or an expired watchdog blocks release.
    """

    def claim(self, prior: Admission, channel: NativePort) -> Blank:
        """Consume exactly once by atomic owner transition before any visual command.
        Check fresh owner-authorized integrated job, same
        executable, live PID/birth, job membership, profile, pipe endpoint pair, retained
        dispatcher and watchdog, exact empty byte fence, second blank target, PNG and host.
        No transferable token, spawn, reconstructed handles or fallback. Failure or a hang
        before successful transfer leaves cleanup entirely with the original owner."""
        ...

    def settle(self, blank: Blank, close_started: bool, normal_eof: bool) -> Settlement:
        """Run bounded owner cleanup exactly once, even on failure. Never repeat an ambiguous close.
        The absolute bound is blank.cleanup_end. Withhold retirement whenever ownership is unresolved.
        Close/EOF arguments describe intent and driver progress only, never native proof.
        Return only actual evidence, leaving unobserved checks absent. Preserve primary
        failure. Independently journal all forced, partial and failed releases."""
        ...

    def verify_watchdog(self, blank: Blank, settlement: Settlement) -> object:
        """Raise unless the independent outer record belongs to this lifetime, the owner
        completed within both bounds without force or loss, and its journal is sealed.
        Return the verified outer record itself. External veto on a later hang or force is mandatory even after this call."""
        ...

    def verify_witness(self, blank: Blank, settlement: Settlement, evidence: Witness) -> object:
        """Raise unless this exact private record proves the named predicate against
        the original resource, deadline, lifetime and journal. Bind actual shutdown CLI
        bytes to dashboard_stop/inactive. Return the verified original record.
        Do not derive success from absence of errors."""
        ...
