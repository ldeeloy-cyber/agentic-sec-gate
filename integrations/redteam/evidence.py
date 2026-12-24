"""Verify exact framework reports and lock identity without importing external engines."""
import hashlib
from pathlib import Path

from integrations.redteam.campaign import VERSIONS, validate
from governance import read_json, require

ROOT=Path(__file__).resolve().parent


def lock_digest(engine):
    require(engine in VERSIONS,"Unknown framework")
    return hashlib.sha256((ROOT/f"{engine}-linux-x86_64-py312.lock").read_bytes()).hexdigest()


def verify(directory,engine):
    path=Path(directory)/f"redteam-{engine}-report.json"
    checksum=Path(directory)/f"redteam-{engine}-report.sha256"
    require(path.stat().st_size<=65536 and checksum.stat().st_size<=256,"Framework report size")
    actual=hashlib.sha256(path.read_bytes()).hexdigest()
    require(checksum.read_text(encoding="ascii")==f"{actual}  {path.name}\n","Framework report digest")
    return validate(read_json(path),engine,lock_digest(engine))
