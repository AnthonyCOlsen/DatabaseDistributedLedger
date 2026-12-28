"""Binding types and exact executable pins from the reviewed Edge test."""
from dataclasses import dataclass
PIN = "16a60fd58dc3af1437acd28130f0b14e5bdeffb270ab2bebf2be5b40cdf7ff43"
VERSION = "159.0.4402.55"

class Hold(Exception):
    """Only fixed labels may leave the diagnostic."""


def need(ok, label):
    if not ok:
        raise Hold(label)


@dataclass(frozen=True)
class Plan:
    image: str
    root: str
    profile: str
    profile_key: tuple
    job: int
    child_read: int
    child_write: int
    parent_read: int
    parent_write: int
