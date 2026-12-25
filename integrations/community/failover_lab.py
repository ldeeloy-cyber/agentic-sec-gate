"""Failure injection for disposable worker processes, never production services."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
import os
import signal
import time

from gate_core import GateError


def kill_after_claim(worker, invoke, read_state, *, deadline_seconds=3):
    """Require a committed CLAIMED state while the live request has no response.

    The caller uses a lab-only SQL completion delay scoped to one synthetic grant.
    Kill the independently started process group including any psql subprocess.
    A normal return, early completion or missing claim is failure, not evidence.
    """
    if worker.poll() is not None or os.getpgid(worker.pid) != worker.pid:
        raise GateError("Expected an isolated live worker process group")
    if not 0 < deadline_seconds <= 10:
        raise GateError("Invalid failover observation budget")
    with ThreadPoolExecutor(max_workers=1) as pool:
        request = pool.submit(invoke)
        deadline = time.monotonic() + deadline_seconds
        while time.monotonic() < deadline:
            if request.done() or worker.poll() is not None:
                raise GateError("Worker request ended before crash injection")
            if read_state() == "CLAIMED":
                break
            time.sleep(.05)
        else:
            raise GateError("Committed claim not observed within budget")
        if request.done() or worker.poll() is not None:
            raise GateError("Worker request ended before crash injection")
        os.killpg(worker.pid, signal.SIGKILL)
        worker.wait(timeout=5)
        if worker.returncode != -signal.SIGKILL:
            raise GateError("Expected abrupt worker termination")
        try:
            request.result(timeout=8)
        except TimeoutError as exc:
            raise GateError("Worker connection loss not observed") from exc
        except (OSError, HTTPException):
            return True
        raise GateError("In-flight request unexpectedly received a response")
