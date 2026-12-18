"""Linux disposable-lab credential staging; never a production secret store."""
from contextlib import contextmanager
from pathlib import Path
import os
import re
import stat
import tempfile

from gate_core import GateError


@contextmanager
def memory_credentials():
    # No disk fallback: libpq still needs a private plaintext password file.
    # tmpfs may be swapped by the host; the CI runner must be isolated.
    try:
        mounts = Path("/proc/self/mountinfo").read_text().splitlines()
        matches = [line.split(" - ", 1) for line in mounts
                   if len(line.split()) > 5 and line.split()[4] == "/dev/shm"]
        if not matches or matches[-1][1].split()[0] != "tmpfs":
            raise GateError("Disposable credential tmpfs unavailable")
        with tempfile.TemporaryDirectory(prefix="agentic-credentials-", dir="/dev/shm") as root:
            yield Path(root)
    except (OSError, IndexError) as exc:
        raise GateError("Disposable credential staging failed") from exc


def private_pgpass(root, port, user, password):
    """Create the libpq file with private permissions before writing any bytes."""
    if not (re.fullmatch(r"[0-9]{1,5}", port) and 0 < int(port) <= 65535
            and re.fullmatch(r"[a-z_]{1,64}", user)
            and re.fullmatch(r"[0-9a-f]{48}", password)):
        raise GateError("Invalid disposable credential parameters")
    root = Path(root)
    status = root.lstat()
    if not stat.S_ISDIR(status.st_mode) or status.st_uid != os.getuid() or status.st_mode & 0o077:
        raise GateError("Credential directory not private")
    path = root / (user + ".pgpass")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as stream:
        stream.write(f"127.0.0.1:{port}:postgres:{user}:{password}\n")
    return path
