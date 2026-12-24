"""Inactive fixture checks. No paths opened, no commands run, no standalone verdict."""
from dataclasses import dataclass
from struct import Struct
from uuid import UUID
import hashlib
import re


class Incomplete(ValueError):
    """Stop the case. Review retained evidence before assigning a cause."""


def need(condition, why):
    if not condition:
        raise Incomplete(why)


# Windows SDK FILE_NOTIFY_EXTENDED_INFORMATION. Require native extended IDs,
# not a guess based on timing or the order of two independent directory streams.
EXPANDED = 4 * 32 * 1024**2
_HEADER = Struct("<II48xI4xQQI")
_STAGE = re.compile(r"\.uddl-projection-[0-9a-f]{32}\.stage")
_ADDED, _REMOVED, _OLD, _NEW = 1, 2, 4, 5


def decode(buffer):
    """One successful FILE_NAME|DIR_NAME completion. Retain original buffers upstream."""
    need(type(buffer) is bytes and 0 < len(buffer) <= 65536, "overflow or missing notification")
    at = 0
    while True:
        need(len(buffer) - at >= _HEADER.size, "short notification")
        offset, action, attr, fid, parent, size = _HEADER.unpack_from(buffer, at)
        need(action in (_ADDED, _REMOVED, _OLD, _NEW) and fid and parent and fid != parent,
             "unbound notification")
        need(size > 0 and size % 2 == 0 and not (attr & 0x400), "unsafe notification")
        first = at + _HEADER.size
        last = first + size
        limit = at + offset if offset else len(buffer)
        need(last <= limit <= len(buffer) and limit - last <= 7, "bad record span")
        if offset:
            need(offset % 4 == 0 and limit < len(buffer), "bad next record")
        try:
            parts = buffer[first:last].decode("utf-16-le").split("\\")
        except UnicodeError:
            raise Incomplete("invalid UTF-16") from None
        need(all(p not in ("", ".", "..") and not p.endswith((" ", ".")) and
                 not any(c in p for c in ("/", ":", "\x00")) for p in parts), "ambiguous path")
        yield action, fid, parent, bool(attr & 16), tuple(parts)
        if not offset:
            break
        at = limit


@dataclass(frozen=True)
class Roots:
    # Same NTFS volume, FileIndex from bound handles. ABI and scope checked externally.
    support: int
    stages: int
    image: int


def placement(data_id, roots, observed, final_images, *, replay_ids=None):
    """ABC replays once, DEF is the control. Before/after phases include initial
    reconstruction and clean close. Only 'cut' begins after both initial opens.
    observed is a sequence of (phase, original buffer) for one fenced subtree.
    This checks name transitions, never sufficiency of the external capture.
    """
    need(set(roots) == set(final_images) == {"ABC", "DEF"}, "paired roots required")
    ids = [data_id] + [n for r in roots.values() for n in (r.support, r.stages, r.image)]
    need(all(type(n) is int and n > 0 for n in ids) and len(set(ids)) == len(ids),
         "ambiguous root binding")
    phase_index = -1
    stage = moved = replacement = None
    retiring = False
    companions = set()
    seen_pairs = set()
    total = events = 0
    for phase, raw in observed:
        need(phase in ("open", "cut", "close"), "unknown interval")
        index = ("open", "cut", "close").index(phase)
        need(phase_index <= index, "interval regression")
        phase_index = index
        total += len(raw)
        # Derived records are streamed and shorter than their original frames.
        need(total <= EXPANDED, "capture budget")
        for action, fid, parent, directory, parts in decode(raw):
            events += 1
            need(events <= 200000, "event budget")
            top = parts[0]
            if retiring:
                # Only the next two data records, even across completion boundaries.
                if moved is None:
                    need(phase == "cut" and action == _REMOVED and not directory and
                         parts == ("ABC", ".uddl-wal-stages", stage[0]) and
                         parent == roots["ABC"].stages and fid == stage[1], "stage removal order")
                else:
                    need(phase == "cut" and action == _ADDED and not directory and
                         parts == ("ABC.DLDB",) and parent == data_id and fid == moved,
                         "image addition order")
            if len(parts) == 1:
                need(parent == data_id and not directory and top in ("ABC.DLDB", "DEF.DLDB"),
                     "unexpected sibling or root drift")
                if (phase == "cut" and top == "ABC.DLDB" and action == _REMOVED
                        and not retiring and moved is None and replacement is None):
                    need(stage is not None and not companions and fid == roots["ABC"].image and
                         replay_ids == (fid, stage[1]) and final_images["ABC"] == stage[1],
                         "replay predecessor")
                    retiring = True
                    continue
                if phase == "open":
                    try:
                        need(action in (_ADDED, _NEW) and fid == roots[top[:3]].image,
                             "initial image identity")
                    except Incomplete as error:
                        try:
                            expected = roots[top[:3]].image
                            error.transition = (action, len(companions), expected is not None,
                                                expected == fid, moved is not None, replacement is not None)
                        except BaseException:
                            pass  # Preserve the original rejection even if diagnostics fail.
                        raise
                else:
                    try:
                        need(phase == "cut" and top == "ABC.DLDB" and
                             action == (_ADDED if retiring else _NEW) and
                             moved == fid and replacement is None, "unexpected image change")
                    except Incomplete as error:
                        try:
                            expected = moved
                            error.transition = (action, len(companions), expected is not None,
                                                expected == fid, moved is not None, replacement is not None)
                        except BaseException:
                            pass  # Preserve the original rejection even if diagnostics fail.
                        raise
                    replacement = fid
                    retiring = False
                continue
            need(top in roots, "unknown target")
            root = roots[top]
            if len(parts) == 2:
                need(parent == root.support and parts[1] != ".uddl-wal-stages",
                     "support or staging root drift")
            leaf = parts[-1]
            if ".dldb" in leaf.lower():
                need(len(parts) == 2 and not directory and
                     leaf in tuple(top + ".DLDB-" + s for s in ("wal", "shm", "journal")),
                     "misplaced companion")
                if phase == "open" and action in (_ADDED, _NEW):
                    seen_pairs.add(leaf)
            if parts[1] != ".uddl-wal-stages":
                need(not leaf.casefold().endswith((".stage", ".stage-wal", ".stage-shm", ".stage-journal")),
                     "stage outside staging root")
                continue
            need(len(parts) == 3 and parent == root.stages and not directory, "stage location")
            if phase == "open":
                continue  # Startup can reconstruct either image. Separate live inventories fence the cut.
            need(phase == "cut" and top == "ABC" and moved is None, "unexpected staging activity")
            if stage is None:
                need(action == _ADDED and _STAGE.fullmatch(leaf) and fid not in ids, "stage creation")
                stage = leaf, fid
            elif (leaf, fid) == stage:
                try:
                    need(action == (_REMOVED if retiring else _OLD) and not companions,
                         "stage departure")
                except Incomplete as error:
                    try:
                        expected = stage[1]
                        error.transition = (action, len(companions), expected is not None,
                                            expected == fid, moved is not None, replacement is not None)
                    except BaseException:
                        pass  # Preserve the original rejection even if diagnostics fail.
                    raise
                moved = fid
            else:
                need(leaf in tuple(stage[0] + s for s in ("-wal", "-shm", "-journal")) and
                     fid != stage[1], "unknown stage entry")
                if action == _ADDED:
                    need(not any(leaf == n or fid == i for n, i in companions), "duplicate companion")
                    companions.add((leaf, fid))
                else:
                    need(action == _REMOVED and (leaf, fid) in companions, "unpaired companion")
                    companions.remove((leaf, fid))
    need(all(t + ".DLDB-" + s in seen_pairs for t in roots for s in ("wal", "shm")),
         "unobserved live companions")
    need(not retiring and replacement is not None and final_images == {"ABC": replacement, "DEF": roots["DEF"].image},
         "unverified final images")
    return events, replacement


def canonical_id(value):
    try:
        valid = type(value) is str and str(UUID(value)) == value and UUID(value).int != 0
    except ValueError:
        valid = False
    need(valid, "missing or invalid id")
    return value


def ready_cut(status, target):
    """Input is the authenticated status data, already validated by the owning controller."""
    need(status["target"] == target, "target changed")
    p = status["projection"]
    cp = p["applied_checkpoint"]
    need(p["state"] == "ready" and p["read_gate"] == {"state":"open", "reason":None}
         and type(cp) is dict and p["generation"] == cp["generation"], "no usable generation")
    count, revision = cp["applied_event_count"], cp["history_revision"]
    need(type(count) is int and count > 0 and type(p["applied_count"]) is int
         and p["applied_count"] == count and type(revision) is str and revision.isascii()
         and 1 <= len(revision) <= 128, "incomplete checkpoint")
    return canonical_id(cp["id"]), canonical_id(cp["generation"]), revision, count


def reconstruction(target, before, after, earlier, later):
    """Compare two already verified owner_preflight.verified_history() maps and statuses.
    Upstream binds original identity, verified absence, fresh process, loaded modules,
    physical image, receipt, rows, schema and shutdown. This is not signature verification.
    """
    need(type(earlier) is dict and type(later) is dict and len(earlier) > 1 and
         earlier == later and all(type(block) is bytes and block for block in earlier.values()),
         "different or missing original history")
    need(sum(hashlib.sha512(b).hexdigest() == target["genesis_sha512"]
             for b in earlier.values()) == 1, "genesis mismatch")
    old = ready_cut(before, target)
    new = ready_cut(after, target)
    need(new[0] != old[0] and new[1] != old[1] and new[2:] == old[2:],
         "stale checkpoint or different signed cut")
    return new
