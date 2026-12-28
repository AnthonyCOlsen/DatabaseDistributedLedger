"""One fixture-neutral read clock. Standard library only. No host or browser authority."""
from dataclasses import dataclass
from threading import Lock
from time import monotonic_ns


@dataclass(frozen=True)
class ReadTimes:
    pre_read: int
    acquisition: int
    post_read: int


class SingleReaderClock:
    """One instance for the entire reader lifetime. Share its callable for live samples.
    A saved interval is evidence about an earlier read, never a new clock observation.
    """
    def __init__(self,source=monotonic_ns,*,error=RuntimeError):
        self._source=source
        self._error=error
        self._samples=Lock()
        self._reading=Lock()
        self._high=0
        self._failed=False
        self.last_read=None

    def __call__(self):
        # Sample and advance together. Never take the queue lock or do I/O here.
        with self._samples:
            if self._failed:
                raise self._error('CLOCK_LOST')
            try:
                tick=self._source()
                if type(tick) is not int or tick<=0 or tick<self._high:
                    raise self._error('CLOCK_REGRESSION')
                self._high=tick
                return tick
            except BaseException:
                self._failed=True
                raise

    def _invalidate(self):
        with self._samples:
            self._failed=True

    def read(self,reader,limit,until):
        """Return the original bytes and immutable samples, including for zero-byte EOF.
        Reader.read must be the sole bounded unbuffered operation. Never re-stamp data.
        """
        if not self._reading.acquire(False):
            self._invalidate()
            raise self._error('READERS')
        try:
            pre=self()
            if type(until) is not int or pre>=until or type(limit) is not int or limit<=0:
                raise self._error('READ_LIMIT')
            data=reader.read(limit,until)
            at=self()
            post=self()
            if not pre<=at<=post<until:
                raise self._error('READ_CLOCK')
            if type(data) is not bytes or len(data)>limit:
                raise self._error('CHUNK')
            times=ReadTimes(pre,at,post)
            self.last_read=times
            return data,times
        except BaseException:
            self._invalidate()
            raise
        finally:
            self._reading.release()
