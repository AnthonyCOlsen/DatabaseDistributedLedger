"""Read-only evidence sampler. No API to move, delete or create the main image."""
from dataclasses import dataclass
from pathlib import Path
from hashlib import sha512
from uuid import UUID
import os
import stat
import json
from binding import Hold, require, nonzero


class PresentBeforeOpen(Hold):
    """Observed path presence only. Classify recovery separately if validated."""


def stable(obj):
    return json.dumps(obj, sort_keys=True, separators=(",",":"), allow_nan=False)


def checkpoint(target, data):
    require(stable(data["target"]) == stable(target), "foreign target")
    p = data["projection"]
    cp = p["applied_checkpoint"]
    require(p["state"] == "ready" and p["read_gate"] == {"state":"open", "reason":None}
            and type(cp) is dict and cp["generation"] == p["generation"], "not validated")
    n, rev = cp["applied_event_count"], cp["history_revision"]
    require(type(n) is int and n > 0 and type(p["applied_count"]) is int
            and n == p["applied_count"] and type(rev) is str and rev.isascii() and
            1 <= len(rev) <= 128, "unknown history")
    return nonzero(cp["id"]), nonzero(cp["generation"]), rev, n


def originals(target, verified):
    # Always call pinned owner_preflight.verified_history first. No untrusted map input.
    require(len(verified) > 1 and sum(sha512(b).hexdigest() == target["genesis_sha512"]
            for b in verified.values()) == 1, "missing pinned genesis")
    return tuple(sorted((nonzero(g), bytes(b)) for g,b in verified.items()))


def identity(lease, checks):
    data = lease.base / "work" / "data"
    require(lease.root == data / "ABC" and lease.target["database_path"] == str(data / "ABC.DLDB")
            and lease.target["instance_root"] == str(lease.root) and
            str(UUID(lease.base.name[5:])) == str(lease.fixture.registry_id)
            and lease.base.name == "UDDL-" + UUID(lease.base.name[5:]).hex, "foreign job")
    ids = tuple(checks.inspect(p, True) for p in
                (lease.base, data, lease.root, lease.root/"BLK", lease.root/"eventlog",
                 lease.fixture.service, lease.fixture.checkpoint))
    require(len(set(ids)) == len(ids), "aliased roots")
    pins = lease.retain()
    pins.pop("host")  # explicitly require a new verified incarnation instead
    return stable([ids, lease.target, pins, lease.binding, lease.fixture.registry_id])


def no_companions(root, checks):
    stages = root / ".uddl-wal-stages"
    checks.inspect(stages, True)
    require(not list(stages.iterdir()), "unresolved stage")
    names = {p.name.lower() for p in root.iterdir()}
    require(not any(n.startswith("abc.dldb-") for n in names), "unresolved live sidecar")


def sample_work(work, checks):
    # Quiescent pre-restart comparison. No reading secrets, no names in summaries.
    seen, saved, stack = set(), {}, [work]
    while stack:
        item = stack.pop()
        st = item.lstat()
        directory = stat.S_ISDIR(st.st_mode)
        key = checks.inspect(item, directory)
        require(key[1] and key not in seen and len(seen) < 32768, "ambiguous inventory")
        seen.add(key)
        saved[str(item.relative_to(work))] = (key, directory, None if directory else
                                              (st.st_size, st.st_mtime_ns))
        if directory:
            for p in item.iterdir():
                require(len(stack)+len(seen) < 32768, "inventory limit")
                stack.append(p)
    return saved


def fingerprint(checks, path):
    fid = checks.inspect(path)
    digest = checks.digest(path)
    require(checks.inspect(path) == fid, "image changed during read")
    return fid, digest


def absent(main, checks):
    try:
        main.lstat()
    except FileNotFoundError as e:
        require(getattr(e, "winerror", None) == 2, "absence not established")
    else:
        checks.inspect(main)
        raise PresentBeforeOpen("image already present")
    require(set(main.parent.iterdir()) == {main.with_suffix("")}, "unexpected sibling")


@dataclass(frozen=True)
class Sealed:
    owner: str
    host: tuple
    cut: tuple
    blocks: tuple
    original: tuple
    custody_dir: tuple
    inventory: str


def seal(lease, checks, status, baseline_verified, graded_image_id):
    """After baseline clean stop and original controller.grade, before detachment."""
    main = lease.root.with_suffix(".DLDB")
    saved = lease.base / "reserve"
    custody_dir = checks.inspect(saved, True)
    require(not list(saved.iterdir()) and set(main.parent.iterdir()) == {lease.root,main},
            "unexpected baseline storage")
    no_companions(lease.root, checks)
    original = fingerprint(checks, main)
    require(original[0] == graded_image_id and custody_dir[0] == graded_image_id[0],
            "baseline image binding")
    verified = checks.verified_history(lease.root, lease.target, lease.verifier)
    blocks = originals(lease.target, verified)
    require(blocks == originals(lease.target,baseline_verified), "baseline changed at drain")
    rows = sample_work(lease.base/"work",checks)
    entry = rows.pop(str(main.relative_to(lease.base/"work")))
    require(entry[0] == graded_image_id and not entry[1], "unbound baseline")
    return Sealed(identity(lease,checks), (lease.pid,lease.incarnation,nonzero(lease.host_id)),
                  checkpoint(lease.target,status), blocks, original, custody_dir, stable(rows))


def continuity(lease, checks, before):
    reserve = lease.base / "reserve"
    saved = reserve / "ABC.DLDB"
    require(identity(lease,checks) == before.owner and
            checks.inspect(reserve,True) == before.custody_dir and set(reserve.iterdir()) == {saved}
            and fingerprint(checks,saved) == before.original, "owner or retained original changed")
    verified = checks.verified_history(lease.root, lease.target, lease.verifier)
    require(originals(lease.target,verified) == before.blocks, "signed originals changed")


def detached(lease, checks, before):
    """After separately supervised preservation of the closed image, still stopped."""
    continuity(lease,checks,before)
    no_companions(lease.root,checks)
    absent(lease.root.with_suffix(".DLDB"),checks)
    require(stable(sample_work(lease.base/"work",checks)) == before.inventory,
            "more than the main image changed")


def before_open(lease, checks, before):
    """After re-bound HOST, again while the authenticated controller owns the waiting child."""
    require(lease.pid > 0 and lease.incarnation and lease.incarnation != before.host[1] and
            nonzero(lease.host_id) != before.host[2], "stale service incarnation")
    continuity(lease,checks,before)
    absent(lease.root.with_suffix(".DLDB"),checks)
    no_companions(lease.root,checks)
    absent(lease.root.with_suffix(".DLDB"),checks)


def recovered(lease, checks, before, data, inventory, live):
    continuity(lease,checks,before)
    now = checkpoint(lease.target,data)
    require(now[0] != before.cut[0] and now[1] != before.cut[1] and now[2:] == before.cut[2:],
            "checkpoint, generation or cut")
    image = inventory(lease.root,live)
    require(image[0] == before.original[0][0] and image[1] and image != before.original[0],
            "no independent replacement")
    return now,image
