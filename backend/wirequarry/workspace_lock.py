import fcntl
import os
from contextlib import contextmanager


@contextmanager
def hold_workspace(directory):
    """Keep one live server responsible for recovery and writes in this directory."""
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open(directory / ".wirequarry.lock", flags, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Bu veri dizini başka bir WireQuarry süreci tarafından kullanılıyor.") from None
        yield
    finally:
        os.close(descriptor)
